package agent

import (
	"context"
	"crypto/x509"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/smartcard-go/pcsc"
	"golang.org/x/crypto/ssh"

	"github.com/smartcard-go/piv"

	"github.com/smartcard-go/piv-ssh-agent/internal/secret"
)

// card is a PIV card in a reader: the keys it offers, and its PIN once given.
type card struct {
	reader pcsc.Reader
	keys   []*key
	pinRef piv.Reference // the PIN to ask for: the primary one

	asking sync.Mutex // held while the PIN is asked for: one prompt at a time

	mu    sync.Mutex
	pin   *secret.PIN
	timer *time.Timer
	gone  bool
}

// key is a key on a card, offered to SSH.
type key struct {
	card    *card
	slot    piv.Slot
	cert    *x509.Certificate
	public  ssh.PublicKey
	comment string
	certs   []*ssh.Certificate // OpenSSH certificates for it
}

// load reads the card in reader: the slots' certificates, which name their
// keys, and the PIN the cardholder is asked for.
func (a *Agent) load(ctx context.Context, reader pcsc.Reader) (*card, error) {
	c := &card{reader: reader}
	_, err := onCard(ctx, reader, false, func(p *piv.Card) (struct{}, error) {
		var err error
		if c.pinRef, err = p.PrimaryPIN(ctx); err != nil {
			return struct{}{}, err
		}
		for sc, err := range p.Certificates(ctx) {
			if err != nil {
				return struct{}{}, err
			}
			if !slices.Contains(a.opts.Slots, sc.Slot) {
				continue
			}
			k, err := newKey(c, sc.Slot, sc.Certificate)
			if err != nil {
				a.log.WarnContext(ctx, "a key SSH does not take", "reader", reader, "slot", sc.Slot, "err", err)
				continue
			}
			c.keys = append(c.keys, k)
		}
		return struct{}{}, nil
	})
	if err != nil {
		return nil, err
	}
	a.attachCertificates(ctx, c)
	return c, nil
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
		comment: fmt.Sprintf("%s, %s, in %s", who, s, c.reader),
	}, nil
}

// wantsPIN reports whether a key of the card needs the PIN to sign: all but
// the card authentication key's.
func (c *card) wantsPIN() bool {
	return slices.ContainsFunc(c.keys, func(k *key) bool { return k.slot != piv.SlotCardAuthentication })
}

// hasPIN reports whether a PIN is kept for the card.
func (c *card) hasPIN() bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pin != nil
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

// keepPIN keeps pin, which the caller clears, until the card leaves, or
// timeout passes where it is not zero.
func (c *card) keepPIN(pin []byte, timeout time.Duration) error {
	s, err := secret.New(pin)
	if err != nil {
		return err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.gone {
		s.Forget()
		return nil
	}
	c.forgetPINLocked()
	c.pin = s
	if timeout > 0 {
		c.timer = time.AfterFunc(timeout, c.forgetPIN)
	}
	return nil
}

func (c *card) forgetPIN() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.forgetPINLocked()
}

func (c *card) forgetPINLocked() {
	if c.timer != nil {
		c.timer.Stop()
		c.timer = nil
	}
	if c.pin != nil {
		c.pin.Forget()
		c.pin = nil
	}
}

// close forgets the PIN for good: the card has left.
func (c *card) close() {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.gone = true
	c.forgetPINLocked()
}
