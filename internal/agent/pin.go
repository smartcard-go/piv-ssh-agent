package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/smartcard-go/piv"

	"github.com/smartcard-go/piv-ssh-agent/internal/prompt"
)

// errNoPIN is a key that wants the PIN, which the agent has not got and
// cannot ask for.
var errNoPIN = errors.New("agent: the card wants its PIN, and no PIN was given")

// errCardLeft is an operation, or a prompt for the PIN, that the card's
// leaving ended.
var errCardLeft = errors.New("agent: the card left")

// pinFunc gives the card the PIN it wants, as piv.WithPIN calls it.
type pinFunc = func(piv.Reference) ([]byte, error)

// askPIN asks for the card's PIN as it arrives, and keeps it once the card
// takes it, as withPIN does. The prompt is open before the card is connected
// to, so that the card is not held while the person types. A canceled prompt
// is asked again at the first signature that needs the PIN.
func (a *Agent) askPIN(ctx context.Context, c *card) {
	err := a.withPIN(ctx, c, func(ctx context.Context, pin pinFunc) error {
		b, err := pin(c.pinRef)
		if err != nil {
			return err
		}
		defer clear(b)
		return onCard(ctx, c.reader, true, func(p *piv.Card) error {
			if keys := c.currentKeys(); len(keys) > 0 {
				if err := verifyCard(ctx, p, keys[0].slot, keys[0].cert); err != nil {
					return err
				}
			}
			return p.VerifyPIN(ctx, c.pinRef, b)
		})
	})
	if err != nil && !errors.Is(err, prompt.ErrCanceled) && !errors.Is(err, errCardLeft) && !errors.Is(err, errLocked) {
		a.log.WarnContext(ctx, "asking for the PIN", "reader", c.reader, "err", err)
	}
}

// withPIN runs op, which uses the card, with pin giving the PIN the card
// wants: the one kept, or one the person types, kept once the card takes it.
// A typed PIN the card refuses is asked for again, saying why, until the
// person cancels; the kept one, refused, is forgotten and never presented
// again, so that the agent cannot block the card. One operation uses the card
// at a time, so that a prompt already open, as at the card's arrival, is
// waited for rather than opened twice. The card leaving ends a prompt open
// for it, with errCardLeft; locking the agent ends it with errLocked.
func (a *Agent) withPIN(ctx context.Context, c *card, op func(ctx context.Context, pin pinFunc) error) error {
	unlocked, epoch, stopUnlock, err := a.whileUnlocked(ctx)
	if err != nil {
		return err
	}
	defer stopUnlock()
	present, stopPresent := c.whilePresent(unlocked)
	defer stopPresent()
	for why := ""; ; {
		src := &pinSource{a: a, c: c, ctx: present, epoch: epoch, why: why}
		c.busy.Lock()
		err := op(present, src.pin)
		src.done(err == nil)
		c.busy.Unlock()
		if err == nil {
			return nil
		}
		if c.present.Err() != nil {
			return errCardLeft
		}
		if a.lockedSince(epoch) {
			return errLocked
		}
		if errors.Is(err, errCardChanged) {
			c.forgetPIN()
			return err
		}
		reason, blocked := refusal(err)
		switch {
		case blocked:
			c.forgetPIN()
			return fmt.Errorf("agent: the PIN is blocked: unblock it with the PUK: %w", err)
		case reason == "":
			return err
		case src.kept:
			c.forgetPIN() // changed elsewhere: never presented again
			a.log.WarnContext(ctx, "the kept PIN is wrong, and forgotten", "reader", c.reader)
			why = "The PIN kept for this card is no longer right. " + reason
		default:
			why = reason
		}
	}
}

// promptPIN asks the person for the card's PIN, why saying what was wrong
// with the last one.
func (a *Agent) promptPIN(ctx context.Context, c *card, why string) ([]byte, error) {
	if a.opts.Prompter == nil {
		return nil, errNoPIN
	}
	name := "PIN"
	if c.pinRef == piv.GlobalPIN {
		name = "Global PIN"
	}
	return a.opts.Prompter.PIN(ctx, prompt.Request{
		Description: fmt.Sprintf("Enter the %s of the PIV card in %s, for SSH.", name, sanitizeText(string(c.reader))),
		Prompt:      name + ":",
		Error:       why,
	})
}

// pinSource gives the card the PIN it wants for one try of an operation: the
// one kept, or one the person types, and remembers which.
type pinSource struct {
	a     *Agent
	c     *card
	ctx   context.Context //nolint:containedctx // piv.WithPIN's callback takes none
	epoch uint64
	why   string // what was wrong with the last PIN, for the prompt

	kept    bool   // the PIN given was the one kept
	entered []byte // the PIN typed, kept once the card takes it
}

func (s *pinSource) pin(piv.Reference) ([]byte, error) {
	if p := s.c.keptPIN(); p != nil {
		s.kept = true
		return p, nil
	}
	p, err := s.a.promptPIN(s.ctx, s.c, s.why)
	if err != nil {
		return nil, err
	}
	s.entered = bytes.Clone(p)
	return p, nil
}

// done keeps the PIN typed, where the card took it, and clears it.
func (s *pinSource) done(taken bool) {
	if taken && s.entered != nil {
		if err := s.a.keepPIN(s.c, s.epoch, s.entered); err != nil {
			if !errors.Is(err, errLocked) {
				s.a.log.WarnContext(s.ctx, "keeping the PIN", "reader", s.c.reader, "err", err)
			}
		} else {
			s.a.log.InfoContext(s.ctx, "PIN verified and kept", "reader", s.c.reader)
		}
	}
	clear(s.entered)
}

// refusal says what err means of a PIN: why to ask for it again, where the
// card refused it and tries are left, or that it is blocked. Both are zero
// where err is not the card refusing a PIN.
func refusal(err error) (why string, blocked bool) {
	if errors.Is(err, piv.ErrReferenceData) {
		return "A PIN is 6 to 8 digits.", false // the card was not asked: no try spent
	}
	r, ok := piv.VerificationStatusOf(err)
	switch {
	case !ok:
		return "", false
	case r.Blocked:
		return "", true
	case r.Retries == 1:
		return "Wrong PIN: 1 try left. One more wrong PIN blocks the card.", false
	}
	return fmt.Sprintf("Wrong PIN: %d tries left.", r.Retries), false
}
