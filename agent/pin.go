package agent

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/smartcard-go/iso7816"

	"github.com/smartcard-go/piv"

	"github.com/smartcard-go/piv-ssh-agent/internal/prompt"
)

// ErrNoPIN is a key that wants the PIN, which the agent has not got and
// cannot ask for.
var ErrNoPIN = errors.New("agent: the card wants its PIN, and no PIN was given")

// askPIN asks for the card's PIN as it arrives, and keeps it once the card
// takes it. A PIN the card refuses is asked for again, saying why; a canceled
// prompt is asked again at the first signature that needs the PIN.
func (a *Agent) askPIN(ctx context.Context, c *card) {
	c.asking.Lock()
	defer c.asking.Unlock()
	for why := ""; !c.hasPIN(); {
		pin, err := a.promptPIN(ctx, c, why)
		if err != nil {
			if !errors.Is(err, prompt.ErrCanceled) {
				a.log.WarnContext(ctx, "asking for the PIN", "reader", c.reader, "err", err)
			}
			return
		}
		_, err = onCard(ctx, c.reader, true, func(p *piv.Card) (struct{}, error) {
			return struct{}{}, p.Verify(ctx, c.pinRef, pin)
		})
		if err == nil {
			err = c.keepPIN(pin, a.opts.PINTimeout)
		}
		clear(pin)
		if err == nil {
			a.log.InfoContext(ctx, "PIN verified and kept", "reader", c.reader)
			return
		}
		if why, _ = refusal(err); why == "" {
			a.log.WarnContext(ctx, "verifying the PIN", "reader", c.reader, "err", err)
			return
		}
	}
}

// promptPIN asks the person for the card's PIN, why saying what was wrong
// with the last one.
func (a *Agent) promptPIN(ctx context.Context, c *card, why string) ([]byte, error) {
	if a.opts.Prompter == nil {
		return nil, ErrNoPIN
	}
	name := "PIN"
	if c.pinRef == piv.GlobalPIN {
		name = "Global PIN"
	}
	return a.opts.Prompter.PIN(ctx, prompt.Request{
		Title:       "PIV card",
		Description: fmt.Sprintf("Enter the %s of the PIV card in %s, for SSH.", name, c.reader),
		Prompt:      name + ":",
		Error:       why,
	})
}

// pinSource gives the card the PIN it wants for one signature, as
// piv.WithPIN asks: the one kept, or one the person types, and remembers
// which.
type pinSource struct {
	a   *Agent
	c   *card
	ctx context.Context //nolint:containedctx // piv.WithPIN's callback takes none
	why string          // what was wrong with the last PIN, for the prompt

	kept    bool   // the PIN given was the one kept
	entered []byte // the PIN typed, kept once the card takes it
}

func (s *pinSource) pin(piv.Reference) ([]byte, error) {
	s.c.asking.Lock() // a prompt already open, at the card's arrival, is waited for
	defer s.c.asking.Unlock()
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
		if err := s.c.keepPIN(s.entered, s.a.opts.PINTimeout); err != nil {
			s.a.log.WarnContext(s.ctx, "keeping the PIN", "err", err)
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
	if errors.Is(err, iso7816.ErrAuthenticationBlocked) {
		return "", true
	}
	s, ok := errors.AsType[iso7816.Status](err)
	n, failed := s.RetriesLeft()
	switch {
	case !ok || !failed:
		return "", false
	case n == 0:
		return "", true
	case n == 1:
		return "Wrong PIN: 1 try left. One more wrong PIN blocks the card.", false
	}
	return fmt.Sprintf("Wrong PIN: %d tries left.", n), false
}
