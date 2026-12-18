// Package agent is an SSH agent whose keys are those of the PIV cards in the
// computer's readers, as SP 800-73-5 lays the cards out: it offers the keys
// of 9A, 9C and 9E whose certificates are on a card, and signs with them on
// the card.
//
// It follows the cards in every reader as they come and go. When one that has
// a key wanting the PIN arrives, it asks for the PIN, checks it with the card,
// and keeps it in memory of its own until the card leaves or the agent is
// locked. It connects to a card only to sign, and resets it when done,
// so that the PIN's verification does not outlast the signature for other
// programs to use.
package agent

import (
	"bytes"
	"cmp"
	"context"
	"errors"
	"io"
	"log/slog"
	"maps"
	"net"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/pcsc"
	"golang.org/x/crypto/ssh/agent"

	"github.com/smartcard-go/piv-ssh-agent/internal/peer"
	"github.com/smartcard-go/piv-ssh-agent/internal/prompt"
)

// Options configure an Agent.
type Options struct {
	// Reader restricts the agent to a single PC/SC reader matching this
	// exact name, 0-based index, or case-insensitive substring. Empty
	// monitors all readers.
	Reader string

	// PinnedReader locks the agent directly to an already-resolved exact
	// PC/SC reader name, skipping ResolveReader in Run. When set, Reader
	// is used only for logging if non-empty.
	PinnedReader pcsc.Reader

	// Prompter asks for PINs and confirmations. Without one, a key that
	// wants the PIN cannot sign.
	Prompter prompt.Prompter

	// Confirm asks before every signature.
	Confirm bool

	// Logger logs the cards and the signatures; slog.Default where nil.
	Logger *slog.Logger

	// RefreshInterval is the minimum time between lazy certificate refreshes
	// on List. Zero defaults to 2s; Reload always refreshes immediately.
	RefreshInterval time.Duration
}

const defaultRefreshInterval = 2 * time.Second

// Agent is an SSH agent over PIV cards. It is safe for concurrent use.
type Agent struct {
	opts            Options
	log             *slog.Logger
	refreshInterval time.Duration

	mu                 sync.Mutex
	cards              map[pcsc.Reader]*card
	locked             []byte // PBKDF2-SHA256 digest of the lock passphrase; nil when unlocked
	lockSalt           []byte // per-lock random salt
	unlockFails        int
	unlockBlockedUntil time.Time
	lockEpoch          uint64 // incremented on every lock
	nextOp             uint64
	onLock             map[uint64]context.CancelFunc
}

// New is an agent with no cards yet: Run finds them.
func New(opts Options) *Agent {
	log := cmp.Or(opts.Logger, slog.Default())
	return &Agent{
		opts:            opts,
		log:             log,
		refreshInterval: cmp.Or(opts.RefreshInterval, defaultRefreshInterval),
		cards:           make(map[pcsc.Reader]*card),
		onLock:          make(map[uint64]context.CancelFunc),
	}
}

// Run follows the readers' cards until ctx ends: a PIV card arriving is read,
// and its PIN asked for where a key wants it; a card leaving is forgotten,
// its PIN with it. It returns once the prompts it started have ended.
func (a *Agent) Run(ctx context.Context) error {
	selector := strings.TrimSpace(a.opts.Reader)
	pinned := a.opts.PinnedReader
	resolved := pinned != ""
	restricted := resolved || selector != ""
	switch {
	case resolved:
		if selector != "" {
			a.log.InfoContext(ctx, "pinned to reader", "reader", pinned, "selector", selector)
		} else {
			a.log.InfoContext(ctx, "pinned to reader", "reader", pinned)
		}
	case selector != "":
		var err error
		pinned, resolved, err = ResolveReader(ctx, selector)
		if err != nil {
			return err
		}
		if resolved {
			a.log.InfoContext(ctx, "pinned to reader", "reader", pinned, "selector", selector)
		} else {
			a.log.InfoContext(ctx, "waiting for reader", "selector", selector)
		}
	}

	var prompts sync.WaitGroup
	defer prompts.Wait()
	for ev, err := range pcsc.Watch(ctx) {
		if err != nil {
			return err
		}
		if restricted {
			if !resolved {
				if !cobrax.MatchReader(string(ev.Reader), selector, -1) {
					continue
				}
				pinned = ev.Reader
				resolved = true
				a.log.InfoContext(ctx, "pinned to reader", "reader", pinned, "selector", selector)
			} else if ev.Reader != pinned {
				continue
			}
		}
		a.forget(ev.Reader) // whatever it held is gone, or is a new card
		if !ev.Present() {
			continue
		}
		c, ok := a.add(ctx, ev.Reader)
		if !ok {
			continue
		}
		a.log.InfoContext(ctx, "card arrived", "reader", ev.Reader, "keys", len(c.currentKeys()))
		if c.wantsPIN() && a.opts.Prompter != nil && !a.isLocked() {
			prompts.Go(func() { a.askPIN(ctx, c) })
		}
	}
	return ctx.Err()
}

// add reads the card in reader and offers its keys, where it is a PIV card.
func (a *Agent) add(ctx context.Context, reader pcsc.Reader) (*card, bool) {
	c, err := a.load(ctx, reader)
	if err != nil {
		a.log.DebugContext(ctx, "no PIV card", "reader", reader, "err", err)
		return nil, false
	}
	c.present, c.leave = context.WithCancel(ctx)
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
			if p.HasUID && p.UID != os.Geteuid() {
				a.log.WarnContext(ctx, "refusing Unix peer with mismatched UID", "peer", p.String(), "uid", p.UID, "want", os.Geteuid())
				return errors.New("agent: peer UID mismatch")
			}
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
		conns.Go(func() {
			defer conn.Close()
			stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
			defer stop()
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

// Reload re-reads the certificates on every currently present card, ignoring
// the refresh cooldown. Cached PINs are kept when the card still carries at
// least one previously seen certificate, and forgotten otherwise.
func (a *Agent) Reload(ctx context.Context) {
	a.refresh(ctx, true)
}

func (a *Agent) refresh(ctx context.Context, force bool) {
	a.mu.Lock()
	if a.locked != nil {
		a.mu.Unlock()
		return
	}
	cards := slices.Collect(maps.Values(a.cards))
	a.mu.Unlock()
	for _, c := range cards {
		a.refreshCard(ctx, c, force)
	}
}

// keys are the keys offered, by reader then slot.
func (a *Agent) keys() []*key {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.locked != nil {
		return nil
	}
	var out []*key
	for _, r := range slices.Sorted(maps.Keys(a.cards)) {
		out = append(out, a.cards[r].currentKeys()...)
	}
	return out
}

func (a *Agent) isLocked() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.locked != nil
}

// find is the key whose public key is blob.
func (a *Agent) find(blob []byte) *key {
	for _, k := range a.keys() {
		if bytes.Equal(k.public.Marshal(), blob) {
			return k
		}
	}
	return nil
}
