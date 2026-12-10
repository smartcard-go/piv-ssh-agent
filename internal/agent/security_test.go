package agent_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"
	"time"

	"github.com/smartcard-go/pcsc"
	"github.com/smartcard-go/pcsc/pcsctest"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"

	"github.com/smartcard-go/piv-ssh-agent/internal/agent"
	"github.com/smartcard-go/piv-ssh-agent/internal/prompt"
)

// TestLockCancelsActivePrompt verifies that locking the agent cancels an
// in-flight PIN prompt rather than letting it complete and cache a PIN while
// locked.
func TestLockCancelsActivePrompt(t *testing.T) {
	w := &waiter{asked: make(chan struct{}, 1), ended: make(chan error, 1)}
	f := newFixture(t, agent.Options{Prompter: w})
	select {
	case <-w.asked:
	case <-time.After(2 * time.Second):
		t.Fatal("the PIN was not asked for")
	}
	if err := f.client.Lock([]byte("secret")); err != nil {
		t.Fatal(err)
	}
	select {
	case err := <-w.ended:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("the prompt ended with %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the prompt outlived Lock")
	}
}

// TestLockedAgentDoesNotPromptOnCardArrival verifies that arriving cards do
// not trigger a PIN prompt while the agent is locked.
func TestLockedAgentDoesNotPromptOnCardArrival(t *testing.T) {
	f := newFixture(t, agent.Options{}, "123456")
	eventually(t, "initial prompt", func() bool { return len(f.p.prompts()) == 1 })
	eventually(t, "initial keys", func() bool { return len(f.keys(t)) == 2 })

	if err := f.client.Lock([]byte("secret")); err != nil {
		t.Fatal(err)
	}
	f.svc.SetCard(reader, nil)
	time.Sleep(30 * time.Millisecond)
	f.p.give("123456")
	f.insert()
	time.Sleep(100 * time.Millisecond)

	if n := len(f.p.prompts()); n != 1 {
		t.Errorf("prompted %d times while locked, want 1", n)
	}
}

// TestSwappedCardDoesNotReceiveCachedPIN verifies that if a different card is
// present in the reader before Watch notices, signing fails and does not
// present the old card's cached PIN to the new card.
func TestSwappedCardDoesNotReceiveCachedPIN(t *testing.T) {
	f := newFixture(t, agent.Options{}, "123456")
	eventually(t, "initial prompt", func() bool { return len(f.p.prompts()) == 1 })
	eventually(t, "initial keys", func() bool { return len(f.keys(t)) == 2 })
	keys := f.keys(t)

	// Prepare a different card with a different PIN and certificate.
	other := pivtest.NewCard()
	other.SetPIN("654321", 3)
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other.SetKey(piv.SlotAuthentication, otherKey)
	other.SetCertificate(piv.SlotAuthentication, selfSigned(t, otherKey, "Other Person"))

	// Swap the underlying responder in place without removing the card so the
	// agent still believes the original card is present.
	f.svc.SetCard(reader, &pcsctest.Card{ATR: "\x3B\xFD", Respond: other.Respond})

	if err := f.sign(t, keys[0], 0); err == nil {
		t.Fatal("signed with a swapped card")
	}
	if retries := other.Retries(piv.ApplicationPIN); retries != 3 {
		t.Errorf("swapped card has %d retries left, want 3 (cached PIN must not be sent)", retries)
	}
}

// blockingPrompter pauses on the second prompt until release is closed.
type blockingPrompter struct {
	count   int
	asked   chan struct{}
	release chan struct{}
	pin     string
}

func (b *blockingPrompter) PIN(ctx context.Context, _ prompt.Request) ([]byte, error) {
	b.count++
	if b.count == 1 {
		return nil, prompt.ErrCanceled // cancel initial arrival prompt
	}
	b.asked <- struct{}{}
	select {
	case <-b.release:
		return []byte(b.pin), nil
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (b *blockingPrompter) Confirm(context.Context, prompt.Request) (bool, error) { return true, nil }

// TestSignPromptsWithoutHoldingCard verifies that sign does not hold a PC/SC
// transaction on the reader while waiting for the user to enter the PIN.
func TestSignPromptsWithoutHoldingCard(t *testing.T) {
	bp := &blockingPrompter{
		asked:   make(chan struct{}, 1),
		release: make(chan struct{}),
		pin:     "123456",
	}
	f := newFixture(t, agent.Options{Prompter: bp})
	eventually(t, "keys", func() bool { return len(f.keys(t)) == 2 })
	keys := f.keys(t)

	signDone := make(chan error, 1)
	go func() {
		signDone <- f.sign(t, keys[0], 0)
	}()

	select {
	case <-bp.asked:
	case <-time.After(2 * time.Second):
		t.Fatal("sign did not prompt for PIN")
	}

	// While the PIN prompt is open, another PC/SC transaction on the same reader
	// must succeed immediately without blocking.
	txCtx, cancel := context.WithTimeout(t.Context(), 500*time.Millisecond)
	defer cancel()
	conn, err := pcsc.Reader(reader).Connect(txCtx)
	if err != nil {
		close(bp.release)
		t.Fatalf("Connect while prompting failed: %v", err)
	}
	_, err = conn.Do(txCtx, func(tx *pcsc.Tx) (struct{}, error) {
		_, err := piv.Select(txCtx, tx)
		return struct{}{}, err
	})
	_ = conn.Close()
	if err != nil {
		close(bp.release)
		t.Fatalf("PC/SC transaction blocked while prompting: %v", err)
	}

	close(bp.release)
	if err := <-signDone; err != nil {
		t.Fatalf("sign failed: %v", err)
	}
}
