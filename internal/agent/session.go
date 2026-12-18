package agent

import (
	"bytes"
	"context"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"errors"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

const (
	lockPBKDF2Iters = 210_000
	lockSaltSize    = 16
	unlockGrace     = 3
)

var (
	// errPIVOnly is a key the agent was asked to add or remove: it holds the
	// keys of PIV cards, which come and go with the cards.
	errPIVOnly = errors.New("agent: this agent holds the keys of PIV cards only")

	// errLocked is a signature asked of a locked agent, or a lock of one.
	errLocked = errors.New("agent: locked")
)

var _ agent.ExtendedAgent = (*session)(nil)

// session is one connection's agent: the protocol's methods take no context,
// so it carries the one its operations run under, and who is asking. Each
// request is logged.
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

// List is the keys of the cards in the readers; none while locked.
func (s *session) List() ([]*agent.Key, error) {
	s.a.refresh(s.ctx, false)
	keys := s.a.keys()
	out := make([]*agent.Key, 0, len(keys))
	for _, k := range keys {
		out = append(out, &agent.Key{Format: k.public.Type(), Blob: k.public.Marshal(), Comment: k.comment})
	}
	s.request("list", nil, "keys", len(out))
	return out, nil
}

func (s *session) Sign(k ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return s.SignWithFlags(k, data, 0)
}

// SignWithFlags signs data with the card key k, as Agent.sign does.
func (s *session) SignWithFlags(k ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	sig, found, err := s.a.sign(s.ctx, k, data, flags)
	key := ssh.FingerprintSHA256(k)
	if found != nil {
		key = found.comment
	}
	attrs := []any{"key", key, "bytes", len(data)}
	if sig != nil {
		attrs = append(attrs, "algorithm", sig.Format)
	}
	s.request("sign", err, attrs...)
	return sig, err
}

func (s *session) Add(k agent.AddedKey) error {
	s.request("add", errPIVOnly, "comment", k.Comment)
	return errPIVOnly
}

func (s *session) Remove(k ssh.PublicKey) error {
	s.request("remove", errPIVOnly, "key", ssh.FingerprintSHA256(k))
	return errPIVOnly
}

func (s *session) RemoveAll() error {
	s.request("remove all", errPIVOnly)
	return errPIVOnly
}

// Lock locks the agent: it offers no keys, signs nothing, and forgets every
// PIN, until unlocked with passphrase.
func (s *session) Lock(passphrase []byte) error {
	err := s.a.lock(passphrase)
	s.request("lock", err)
	return err
}

// Unlock undoes Lock, given its passphrase. The PINs are asked for again.
func (s *session) Unlock(passphrase []byte) error {
	err := s.a.unlock(passphrase)
	s.request("unlock", err)
	return err
}

func (*session) Signers() ([]ssh.Signer, error) { return nil, errPIVOnly }

func (s *session) Extension(name string, _ []byte) ([]byte, error) {
	s.a.log.DebugContext(s.ctx, "request", "op", "extension", "from", s.from, "extension", name, "answer", "unsupported")
	return nil, agent.ErrExtensionUnsupported
}

func (a *Agent) lock(passphrase []byte) error {
	defer clear(passphrase)
	if a.isLocked() {
		return errLocked
	}
	salt := make([]byte, lockSaltSize)
	if _, err := rand.Read(salt); err != nil {
		return err
	}
	h, err := pbkdf2.Key(sha256.New, string(passphrase), salt, lockPBKDF2Iters, sha256.Size)
	if err != nil {
		clear(salt)
		return err
	}
	a.mu.Lock()
	if a.locked != nil {
		a.mu.Unlock()
		clear(h)
		clear(salt)
		return errLocked
	}
	a.locked = h
	a.lockSalt = salt
	a.unlockFails = 0
	a.unlockBlockedUntil = time.Time{}
	a.lockEpoch++
	cancels := a.onLock
	a.onLock = make(map[uint64]context.CancelFunc)
	for _, c := range a.cards {
		c.forgetPIN()
	}
	a.mu.Unlock()
	for _, cancel := range cancels {
		cancel()
	}
	return nil
}

func (a *Agent) unlock(passphrase []byte) error {
	defer clear(passphrase)
	a.mu.Lock()
	if a.locked == nil {
		a.mu.Unlock()
		return errors.New("agent: not locked with that passphrase")
	}
	if time.Now().Before(a.unlockBlockedUntil) {
		a.mu.Unlock()
		return errors.New("agent: too many failed unlock attempts; try again later")
	}
	salt := bytes.Clone(a.lockSalt)
	a.mu.Unlock()
	defer clear(salt)

	h, err := pbkdf2.Key(sha256.New, string(passphrase), salt, lockPBKDF2Iters, sha256.Size)
	if err != nil {
		return err
	}
	defer clear(h)

	a.mu.Lock()
	defer a.mu.Unlock()
	if a.locked == nil || !bytes.Equal(a.lockSalt, salt) {
		return errors.New("agent: not locked with that passphrase")
	}
	if subtle.ConstantTimeCompare(a.locked, h) != 1 {
		a.unlockFails++
		if a.unlockFails >= unlockGrace {
			shift := min(a.unlockFails-unlockGrace, 7)
			delay := min(250*time.Millisecond<<shift, 30*time.Second)
			a.unlockBlockedUntil = time.Now().Add(delay)
		}
		return errors.New("agent: not locked with that passphrase")
	}
	clear(a.locked)
	clear(a.lockSalt)
	a.locked = nil
	a.lockSalt = nil
	a.unlockFails = 0
	a.unlockBlockedUntil = time.Time{}
	return nil
}

// whileUnlocked returns a context derived from ctx that is canceled if the
// agent is locked, along with the current lock epoch. It fails with errLocked
// if the agent is already locked.
func (a *Agent) whileUnlocked(ctx context.Context) (opCtx context.Context, epoch uint64, stop func(), err error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.locked != nil {
		return nil, 0, nil, errLocked
	}
	epoch = a.lockEpoch
	var cancel context.CancelFunc
	opCtx, cancel = context.WithCancel(ctx)
	a.nextOp++
	id := a.nextOp
	a.onLock[id] = cancel
	stop = func() {
		a.mu.Lock()
		delete(a.onLock, id)
		a.mu.Unlock()
		cancel()
	}
	return opCtx, epoch, stop, nil
}

func (a *Agent) lockedSince(epoch uint64) bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.locked != nil || a.lockEpoch != epoch
}
