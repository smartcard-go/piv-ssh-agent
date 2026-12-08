// Package agent is an SSH agent whose keys are those of the PIV cards in the
// computer's readers, as SP 800-73-5 lays the cards out: it offers the keys
// of 9A, 9C and 9E whose certificates are on a card, and signs with them on
// the card.
//
// It follows the cards as they come and go. When one that has a key wanting
// the PIN arrives, it asks for the PIN, checks it with the card, and keeps it
// in memory of its own until the card leaves, the agent is locked, or a time
// limit passes. It connects to a card only to sign, and resets it when done,
// so that the PIN's verification does not outlast the signature for other
// programs to use.
package agent

import (
	"cmp"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"io"
	"log/slog"
	"net"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/smartcard-go/pcsc"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/smartcard-go/piv"

	"github.com/smartcard-go/piv-ssh-agent/internal/peer"
	"github.com/smartcard-go/piv-ssh-agent/internal/prompt"
)

// DefaultSlots are the slots whose keys sign: PIV authentication, digital
// signature and card authentication.
var DefaultSlots = []piv.Slot{piv.SlotAuthentication, piv.SlotSignature, piv.SlotCardAuthentication}

// Options configure an Agent.
type Options struct {
	// Prompter asks for PINs and confirmations. Without one, a key that
	// wants the PIN cannot sign.
	Prompter prompt.Prompter

	// Slots are the slots whose keys are offered; DefaultSlots where nil.
	Slots []piv.Slot

	// Reader narrows the cards to those in readers whose names hold it.
	Reader string

	// Confirm asks before every signature.
	Confirm bool

	// PINTimeout forgets a PIN that long after it was entered; zero keeps it
	// until the card leaves.
	PINTimeout time.Duration

	// CertDir holds OpenSSH certificates, *-cert.pub, for the cards' keys.
	CertDir string

	// Logger logs the cards and the signatures; slog.Default where nil.
	Logger *slog.Logger
}

// Agent is an SSH agent over PIV cards. It is safe for concurrent use.
type Agent struct {
	opts Options
	log  *slog.Logger

	mu     sync.Mutex
	cards  map[pcsc.Reader]*card
	locked []byte // the hash of the lock's passphrase; nil when unlocked
}

// New is an agent with no cards yet: Run finds them.
func New(opts Options) *Agent {
	if opts.Slots == nil {
		opts.Slots = DefaultSlots
	}
	log := cmp.Or(opts.Logger, slog.Default())
	return &Agent{opts: opts, log: log, cards: make(map[pcsc.Reader]*card)}
}

// Run follows the readers' cards until ctx ends: a PIV card arriving is read,
// and its PIN asked for where a key wants it; a card leaving is forgotten,
// its PIN with it. It returns once the prompts it started have ended.
func (a *Agent) Run(ctx context.Context) error {
	var prompts sync.WaitGroup
	defer prompts.Wait()
	for ev, err := range pcsc.Watch(ctx) {
		if err != nil {
			return err
		}
		if !a.wants(ev.Reader) {
			continue
		}
		a.forget(ev.Reader) // whatever it held is gone, or is a new card
		if !ev.Present() {
			continue
		}
		c, ok := a.add(ctx, ev.Reader)
		if !ok {
			continue
		}
		a.log.InfoContext(ctx, "card arrived", "reader", ev.Reader, "keys", len(c.keys))
		if c.wantsPIN() && a.opts.Prompter != nil {
			prompts.Go(func() { a.askPIN(ctx, c) })
		}
	}
	return ctx.Err()
}

// wants reports whether the agent uses the cards in reader: all, or those
// whose readers' names hold Options.Reader.
func (a *Agent) wants(reader pcsc.Reader) bool {
	return strings.Contains(string(reader), a.opts.Reader)
}

// add reads the card in reader and offers its keys, where it is a PIV card.
func (a *Agent) add(ctx context.Context, reader pcsc.Reader) (*card, bool) {
	c, err := a.load(ctx, reader)
	if err != nil {
		a.log.DebugContext(ctx, "no PIV card", "reader", reader, "err", err)
		return nil, false
	}
	a.mu.Lock()
	a.cards[reader] = c
	a.mu.Unlock()
	return c, true
}

// forget drops the card in reader and its PIN.
func (a *Agent) forget(reader pcsc.Reader) {
	a.mu.Lock()
	c, ok := a.cards[reader]
	delete(a.cards, reader)
	a.mu.Unlock()
	if ok {
		c.close()
		a.log.Info("card left", "reader", reader)
	}
}

// Serve speaks the agent protocol on conn until it closes. ctx bounds the
// card operations conn asks for. Each request is logged, with the process
// that sent it where conn is a Unix socket.
func (a *Agent) Serve(ctx context.Context, conn io.ReadWriter) error {
	s := &session{a: a, ctx: ctx, from: "unknown"}
	if uc, ok := conn.(*net.UnixConn); ok {
		if p, err := peer.Of(uc); err == nil {
			s.from = p.String()
		}
	}
	return agent.ServeAgent(s, conn)
}

// Listen serves each connection l accepts until ctx ends, then closes l and
// waits for the connections to end.
func (a *Agent) Listen(ctx context.Context, l net.Listener) error {
	var conns sync.WaitGroup
	defer conns.Wait()
	stop := context.AfterFunc(ctx, func() { _ = l.Close() })
	defer stop()
	for {
		conn, err := l.Accept()
		if err != nil {
			return cmp.Or(ctx.Err(), err)
		}
		context.AfterFunc(ctx, func() { _ = conn.Close() })
		conns.Go(func() {
			defer conn.Close()
			if err := a.Serve(ctx, conn); !errors.Is(err, io.EOF) { // it returns only when the connection ends
				a.log.DebugContext(ctx, "connection", "err", err)
			}
		})
	}
}

// Close forgets every card and PIN.
func (a *Agent) Close() {
	a.mu.Lock()
	cards := a.cards
	a.cards = make(map[pcsc.Reader]*card)
	a.mu.Unlock()
	for _, c := range cards {
		c.close()
	}
}

// keys are the keys offered, by reader then slot.
func (a *Agent) keys() []*key {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.locked != nil {
		return nil
	}
	readers := make([]pcsc.Reader, 0, len(a.cards))
	for r := range a.cards {
		readers = append(readers, r)
	}
	slices.Sort(readers)
	var out []*key
	for _, r := range readers {
		out = append(out, a.cards[r].keys...)
	}
	return out
}

func (a *Agent) isLocked() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.locked != nil
}

// List is the keys, and the OpenSSH certificates for them.
func (a *Agent) List() ([]*agent.Key, error) {
	var out []*agent.Key
	for _, k := range a.keys() {
		out = append(out, &agent.Key{Format: k.public.Type(), Blob: k.public.Marshal(), Comment: k.comment})
		for _, cert := range k.certs {
			out = append(out, &agent.Key{Format: cert.Type(), Blob: cert.Marshal(), Comment: k.comment + ", certificate " + cert.KeyId})
		}
	}
	return out, nil
}

// find is the key whose public key, or certificate, is blob.
func (a *Agent) find(blob []byte) *key {
	for _, k := range a.keys() {
		if subtle.ConstantTimeCompare(k.public.Marshal(), blob) == 1 {
			return k
		}
		for _, cert := range k.certs {
			if subtle.ConstantTimeCompare(cert.Marshal(), blob) == 1 {
				return k
			}
		}
	}
	return nil
}

// ErrPIVOnly is a key the agent was asked to add or remove: it holds the
// keys of PIV cards, which come and go with the cards.
var ErrPIVOnly = errors.New("agent: this agent holds the keys of PIV cards only")

// ErrLocked is a signature asked of a locked agent.
var ErrLocked = errors.New("agent: locked")

// Lock locks the agent: it offers no keys, signs nothing, and forgets every
// PIN, until unlocked with passphrase.
func (a *Agent) Lock(passphrase []byte) error {
	h := sha256.Sum256(passphrase)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.locked != nil {
		return ErrLocked
	}
	a.locked = h[:]
	for _, c := range a.cards {
		c.forgetPIN()
	}
	return nil
}

// Unlock undoes Lock, given its passphrase. The PINs are asked for again.
func (a *Agent) Unlock(passphrase []byte) error {
	h := sha256.Sum256(passphrase)
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.locked == nil || subtle.ConstantTimeCompare(a.locked, h[:]) != 1 {
		return errors.New("agent: not locked with that passphrase")
	}
	a.locked = nil
	return nil
}

// session is one connection's agent: the protocol's methods take no context,
// so it carries the one its operations run under, and who is asking.
type session struct {
	a    *Agent
	ctx  context.Context //nolint:containedctx // agent.ExtendedAgent's methods take none
	from string          // the process at the other end
}

// request logs a request and what came of it.
func (s *session) request(op string, err error, attrs ...any) {
	attrs = append([]any{"op", op, "from", s.from}, attrs...)
	if err != nil {
		s.a.log.WarnContext(s.ctx, "request", append(attrs, "err", err)...)
		return
	}
	s.a.log.InfoContext(s.ctx, "request", attrs...)
}

func (s *session) List() ([]*agent.Key, error) {
	keys, err := s.a.List()
	s.request("list", err, "keys", len(keys))
	return keys, err
}

func (s *session) Sign(k ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return s.SignWithFlags(k, data, 0)
}

func (s *session) SignWithFlags(k ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	key := ssh.FingerprintSHA256(k)
	if found := s.a.find(k.Marshal()); found != nil {
		key = found.comment
	}
	s.request("sign", nil, "key", key, "bytes", len(data))
	sig, err := s.a.Sign(s.ctx, k, data, flags)
	if err != nil {
		s.request("sign", err, "key", key)
	}
	return sig, err
}

func (s *session) Add(k agent.AddedKey) error {
	s.request("add", ErrPIVOnly, "comment", k.Comment)
	return ErrPIVOnly
}

func (s *session) Remove(k ssh.PublicKey) error {
	s.request("remove", ErrPIVOnly, "key", ssh.FingerprintSHA256(k))
	return ErrPIVOnly
}

func (s *session) RemoveAll() error {
	s.request("remove all", ErrPIVOnly)
	return ErrPIVOnly
}

func (s *session) Lock(passphrase []byte) error {
	err := s.a.Lock(passphrase)
	s.request("lock", err)
	return err
}

func (s *session) Unlock(passphrase []byte) error {
	err := s.a.Unlock(passphrase)
	s.request("unlock", err)
	return err
}

func (s *session) Signers() ([]ssh.Signer, error) { return nil, ErrPIVOnly }

func (s *session) Extension(name string, _ []byte) ([]byte, error) {
	s.a.log.DebugContext(s.ctx, "request", "op", "extension", "from", s.from, "extension", name, "answer", "unsupported")
	return nil, agent.ErrExtensionUnsupported
}

// Scan reads the PIV cards in the readers now, without following them or
// asking for any PIN: for listing the keys without an agent running.
func (a *Agent) Scan(ctx context.Context) error {
	readers, err := pcsc.Readers()
	if errors.Is(err, pcsc.ErrNoReadersAvailable) {
		return nil
	}
	if err != nil {
		return err
	}
	for _, r := range readers {
		if a.wants(r) {
			a.add(ctx, r)
		}
	}
	return nil
}
