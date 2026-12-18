package agent

import (
	"context"
	"crypto/x509"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"github.com/smartcard-go/pcsc"
	"golang.org/x/crypto/ssh"

	"github.com/smartcard-go/piv"

	"github.com/smartcard-go/piv-ssh-agent/internal/secret"
)

// slots are the slots whose keys are offered: PIV authentication, digital
// signature and card authentication, those that sign.
var slots = []piv.Slot{piv.SlotAuthentication, piv.SlotSignature, piv.SlotCardAuthentication}

// card is a PIV card in a reader: the keys it offers, and its PIN once given.
type card struct {
	reader pcsc.Reader
	pinRef piv.Reference // the PIN to ask for: the primary one (updated under busy)

	busy sync.Mutex // held while the card is used, refreshed, or its PIN asked for: one at a time

	present context.Context //nolint:containedctx // ends when the card leaves, and the prompts for its PIN with it
	leave   context.CancelFunc

	mu       sync.Mutex
	keys     []*key
	loadedAt time.Time
	pin      *secret.PIN
	gone     bool
}

// key is a key on a card, offered to SSH.
type key struct {
	card    *card
	slot    piv.Slot
	cert    *x509.Certificate
	public  ssh.PublicKey
	comment string
}

// load reads the card in reader: the slots' certificates, which name their
// keys, and the PIN the cardholder is asked for.
func (a *Agent) load(ctx context.Context, reader pcsc.Reader) (*card, error) {
	c := &card{reader: reader}
	keys, pinRef, err := a.readCard(ctx, c)
	if err != nil {
		return nil, err
	}
	c.keys = keys
	c.pinRef = pinRef
	c.loadedAt = time.Now()
	return c, nil
}

// readCard reads the offered slots' certificates and primary PIN reference for
// c without holding c.mu.
func (a *Agent) readCard(ctx context.Context, c *card) ([]*key, piv.Reference, error) {
	var (
		keys   []*key
		pinRef piv.Reference
	)
	err := onCard(ctx, c.reader, false, func(p *piv.Card) error {
		var err error
		if pinRef, err = p.PrimaryPIN(ctx); err != nil {
			return err
		}
		for sc, err := range p.Certificates(ctx) {
			if err != nil {
				return err
			}
			if !slices.Contains(slots, sc.Slot) {
				continue
			}
			k, err := newKey(c, sc.Slot, sc.Certificate)
			if err != nil {
				a.log.WarnContext(ctx, "a key SSH does not take", "reader", c.reader, "slot", sc.Slot, "err", err)
				continue
			}
			keys = append(keys, k)
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	return keys, pinRef, nil
}

// refreshCard re-reads c's certificates in place when force is true or the
// refresh cooldown has elapsed. It skips silently if c is currently busy or
// unreadable, and drops the cached PIN unless at least one certificate matches.
func (a *Agent) refreshCard(ctx context.Context, c *card, force bool) {
	if !force && time.Since(c.lastLoaded()) < a.refreshInterval {
		return
	}
	if !c.busy.TryLock() {
		return
	}
	defer c.busy.Unlock()
	if (!force && time.Since(c.lastLoaded()) < a.refreshInterval) || c.isGone() {
		return
	}
	keys, pinRef, err := a.readCard(ctx, c)
	if err != nil {
		a.log.DebugContext(ctx, "refreshing card", "reader", c.reader, "err", err)
		return
	}
	changed, pinKept := c.replaceKeys(keys, pinRef, time.Now())
	if changed {
		a.log.InfoContext(ctx, "card reloaded", "reader", c.reader, "keys", len(keys), "pin_kept", pinKept)
	}
}

func newKey(c *card, s piv.Slot, cert *x509.Certificate) (*key, error) {
	public, err := ssh.NewPublicKey(cert.PublicKey)
	if err != nil {
		return nil, err
	}
	who := cert.Subject.CommonName
	if who == "" {
		who = cert.Subject.String()
	}
	return &key{
		card:    c,
		slot:    s,
		cert:    cert,
		public:  public,
		comment: fmt.Sprintf("%s, %s, in %s", sanitizeText(who), s, sanitizeText(string(c.reader))),
	}, nil
}

// sanitizeText removes terminal control characters and Unicode bidi overrides
// from untrusted card or reader strings before displaying them in prompts or
// SSH key comments.
func sanitizeText(s string) string {
	return strings.Map(func(r rune) rune {
		switch {
		case r < 0x20 || (r >= 0x7f && r <= 0x9f):
			return -1
		case (r >= 0x202a && r <= 0x202e) || (r >= 0x2066 && r <= 0x2069):
			return -1
		default:
			return r
		}
	}, s)
}

// wantsPIN reports whether a key of the card needs the PIN to sign: all but
// the card authentication key's.
func (c *card) wantsPIN() bool {
	return slices.ContainsFunc(c.currentKeys(), func(k *key) bool { return k.slot != piv.SlotCardAuthentication })
}

func (c *card) currentKeys() []*key {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.keys)
}

func (c *card) lastLoaded() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.loadedAt
}

func (c *card) isGone() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.gone
}

// replaceKeys updates c's cached keys and load timestamp. Caller must hold
// c.busy. If no certificate matches the previous set (e.g. a card was swapped
// in place), the cached PIN is dropped so it can never be sent to another card.
func (c *card) replaceKeys(updated []*key, pinRef piv.Reference, now time.Time) (changed, pinKept bool) {
	c.pinRef = pinRef
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gone {
		return false, false
	}
	same := sameCard(c.keys, updated)
	if !same {
		c.forgetPINLocked()
	}
	changed = !keysEqual(c.keys, updated)
	c.keys = updated
	c.loadedAt = now
	return changed, same && c.pin != nil
}

func sameCard(prev, updated []*key) bool {
	for _, o := range prev {
		for _, u := range updated {
			if o.slot == u.slot && o.cert.Equal(u.cert) {
				return true
			}
		}
	}
	return false
}

func keysEqual(a, b []*key) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i].slot != b[i].slot || !a[i].cert.Equal(b[i].cert) {
			return false
		}
	}
	return true
}

// keptPIN is a copy of the PIN kept for the card, which the caller clears, or
// nil.
func (c *card) keptPIN() []byte {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.pin == nil {
		return nil
	}
	pin, err := c.pin.Copy()
	if err != nil {
		return nil
	}
	return pin
}

// keepPIN keeps pin on c until the card leaves or the agent is locked,
// refusing to store it if the agent was locked during or since epoch.
func (a *Agent) keepPIN(c *card, epoch uint64, pin []byte) error {
	s, err := secret.New(pin)
	if err != nil {
		return err
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.locked != nil || a.lockEpoch != epoch {
		s.Forget()
		return errLocked
	}
	c.setPIN(s)
	return nil
}

func (c *card) setPIN(s *secret.PIN) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gone {
		s.Forget()
		return
	}
	c.forgetPINLocked()
	c.pin = s
}

func (c *card) forgetPIN() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.forgetPINLocked()
}

func (c *card) forgetPINLocked() {
	if c.pin != nil {
		c.pin.Forget()
		c.pin = nil
	}
}

// close forgets the PIN for good: the card has left.
func (c *card) close() {
	c.leave()
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gone = true
	c.forgetPINLocked()
}

// whilePresent is ctx, ending also when the card leaves: a prompt for its
// PIN ends with it.
func (c *card) whilePresent(ctx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ctx)
	stop := context.AfterFunc(c.present, cancel)
	return ctx, func() { stop(); cancel() }
}

// onCard runs fn on the PIV application of the card in reader, in one
// transaction. With reset, the card is reset after, which ends any PIN's
// verification with fn.
func onCard(ctx context.Context, reader pcsc.Reader, reset bool, fn func(*piv.Card) error) error {
	var opts []pcsc.Option
	if reset {
		opts = append(opts, pcsc.WithEndDisposition(pcsc.Reset), pcsc.WithCloseDisposition(pcsc.Reset))
	}
	conn, err := reader.Connect(ctx, opts...)
	if err != nil {
		return err
	}
	defer conn.Close()
	_, err = piv.Do(ctx, conn, func(p *piv.Card) (struct{}, error) {
		return struct{}{}, fn(p)
	})
	return err
}
