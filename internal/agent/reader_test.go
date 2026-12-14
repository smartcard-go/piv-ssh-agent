package agent_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"log/slog"
	"net"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/pcsc/pcsctest"
	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"
	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"

	"github.com/smartcard-go/piv-ssh-agent/internal/agent"
)

func newCountingCard(t *testing.T, cn string) (*pivtest.Card, *pcsctest.Card, *atomic.Int64) {
	t.Helper()
	c := pivtest.NewCard()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	c.SetKey(piv.SlotAuthentication, key)
	c.SetCertificate(piv.SlotAuthentication, selfSigned(t, key, cn))
	var apdus atomic.Int64
	pc := &pcsctest.Card{
		ATR: "\x3B\xFD",
		Respond: func(cmd []byte) ([]byte, error) {
			apdus.Add(1)
			return c.Respond(cmd)
		},
	}
	return c, pc, &apdus
}

func startPinnedAgent(t *testing.T, opts agent.Options) (*agent.Agent, sshagent.ExtendedAgent, <-chan error) {
	t.Helper()
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	ag := agent.New(opts)
	ctx := t.Context()
	done := make(chan error, 1)
	go func() {
		done <- ag.Run(ctx)
	}()
	t.Cleanup(func() {
		if err := <-done; err != nil && !errors.Is(err, context.Canceled) {
			t.Logf("agent.Run: %v", err)
		}
	})

	server, conn := net.Pipe()
	t.Cleanup(func() {
		_ = conn.Close()
		_ = server.Close()
	})
	go func() { _ = ag.Serve(ctx, server) }()
	return ag, sshagent.NewClient(conn), done
}

func resetCardPIN(t *testing.T, c *pivtest.Card) {
	t.Helper()
	if _, err := c.Respond([]byte{0x00, 0x20, 0xFF, 0x80}); err != nil {
		t.Fatal(err)
	}
}

func signAndVerify(t *testing.T, client sshagent.ExtendedAgent, k *sshagent.Key) {
	t.Helper()
	pub, err := ssh.ParsePublicKey(k.Blob)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("pinned-reader-sign")
	sig, err := client.Sign(pub, data)
	if err != nil {
		t.Fatalf("sign %s: %v", k.Comment, err)
	}
	if err := pub.Verify(data, sig); err != nil {
		t.Fatalf("verify %s: %v", k.Comment, err)
	}
}

func TestPinnedReaderIgnoresOtherReaders(t *testing.T) {
	svc := pcsctest.Use(t)
	cardA, pcA, _ := newCountingCard(t, "Card A")
	_, pcB, bAPDUs := newCountingCard(t, "Card B")
	_, pcB2, b2APDUs := newCountingCard(t, "Card B2")
	_, pcC, cAPDUs := newCountingCard(t, "Card C")

	svc.AddReader("Reader A", pcA)
	svc.AddReader("Reader B", pcB)

	p := &prompter{pins: []string{"123456"}}
	_, client, _ := startPinnedAgent(t, agent.Options{Reader: "Reader A", Prompter: p})

	eventually(t, "card A key", func() bool {
		keys, err := client.List()
		return err == nil && len(keys) == 1
	})
	eventually(t, "card A PIN prompt", func() bool { return len(p.prompts()) == 1 })

	keys, err := client.List()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(keys[0].Comment, "Card A") || !strings.Contains(keys[0].Comment, "Reader A") {
		t.Fatalf("unexpected key comment: %q", keys[0].Comment)
	}
	if got := bAPDUs.Load(); got != 0 {
		t.Fatalf("Reader B received %d APDUs before churn, want 0", got)
	}

	resetCardPIN(t, cardA)
	signAndVerify(t, client, keys[0])

	// Disturb Reader B (remove, reinsert, swap) and hotplug/remove Reader C.
	svc.SetCard("Reader B", nil)
	time.Sleep(15 * time.Millisecond)
	svc.SetCard("Reader B", pcB)
	time.Sleep(15 * time.Millisecond)
	svc.SetCard("Reader B", pcB2)
	svc.AddReader("Reader C", pcC)
	time.Sleep(15 * time.Millisecond)
	svc.SetCard("Reader C", nil)
	svc.RemoveReader("Reader C")
	time.Sleep(50 * time.Millisecond)

	if got := bAPDUs.Load(); got != 0 {
		t.Errorf("Reader B (card B) received %d APDUs, want 0", got)
	}
	if got := b2APDUs.Load(); got != 0 {
		t.Errorf("Reader B (card B2) received %d APDUs, want 0", got)
	}
	if got := cAPDUs.Load(); got != 0 {
		t.Errorf("Reader C received %d APDUs, want 0", got)
	}
	if n := len(p.prompts()); n != 1 {
		t.Errorf("prompt count = %d, want 1", n)
	}

	keys, err = client.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || !strings.Contains(keys[0].Comment, "Card A") {
		t.Fatalf("keys after other-reader churn = %v", keys)
	}

	// Card A's cached PIN must remain intact and sign without re-prompting.
	resetCardPIN(t, cardA)
	signAndVerify(t, client, keys[0])
	if n := len(p.prompts()); n != 1 {
		t.Errorf("prompt count after signing = %d, want 1", n)
	}
}

func TestPinnedReaderActivePromptUndisturbedByOtherReaders(t *testing.T) {
	svc := pcsctest.Use(t)
	_, pcA, _ := newCountingCard(t, "Card A")
	_, pcB, bAPDUs := newCountingCard(t, "Card B")
	_, pcC, cAPDUs := newCountingCard(t, "Card C")

	svc.AddReader("Reader A", pcA)
	svc.AddReader("Reader B", nil)

	w := &waiter{asked: make(chan struct{}, 4), ended: make(chan error, 4)}
	startPinnedAgent(t, agent.Options{Reader: "Reader A", Prompter: w})

	select {
	case <-w.asked:
	case <-time.After(2 * time.Second):
		t.Fatal("PIN was not asked for Reader A")
	}

	// Churn other readers while Reader A's prompt is open.
	svc.SetCard("Reader B", pcB)
	time.Sleep(15 * time.Millisecond)
	svc.SetCard("Reader B", nil)
	svc.AddReader("Reader C", pcC)
	time.Sleep(15 * time.Millisecond)
	svc.RemoveReader("Reader C")

	select {
	case err := <-w.ended:
		t.Fatalf("Reader A prompt ended prematurely due to other-reader events: %v", err)
	case <-w.asked:
		t.Fatal("unexpected extra PIN prompt triggered by other-reader events")
	case <-time.After(80 * time.Millisecond):
	}

	if got := bAPDUs.Load(); got != 0 {
		t.Errorf("Reader B received %d APDUs, want 0", got)
	}
	if got := cAPDUs.Load(); got != 0 {
		t.Errorf("Reader C received %d APDUs, want 0", got)
	}

	// Removing the pinned card itself must cancel the prompt immediately.
	svc.SetCard("Reader A", nil)
	select {
	case err := <-w.ended:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("prompt ended with %v, want context.Canceled", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("prompt outlived pinned card removal")
	}
}

func TestPinnedReaderSubstringDoesNotGrabSecondReader(t *testing.T) {
	svc := pcsctest.Use(t)
	_, pcA, _ := newCountingCard(t, "Key 00")
	_, pcB, bAPDUs := newCountingCard(t, "Key 01")

	svc.AddReader("Yubico YubiKey FIDO+CCID 00 00", pcA)

	p := &prompter{pins: []string{"123456"}}
	_, client, _ := startPinnedAgent(t, agent.Options{Reader: "yubikey", Prompter: p})

	eventually(t, "first YubiKey key", func() bool {
		keys, err := client.List()
		return err == nil && len(keys) == 1
	})
	eventually(t, "first YubiKey PIN prompt", func() bool { return len(p.prompts()) == 1 })

	// Attach a second YubiKey matching the same original substring.
	svc.AddReader("Yubico YubiKey FIDO+CCID 01 00", pcB)
	time.Sleep(60 * time.Millisecond)

	if got := bAPDUs.Load(); got != 0 {
		t.Errorf("second YubiKey received %d APDUs, want 0", got)
	}
	if n := len(p.prompts()); n != 1 {
		t.Errorf("prompt count = %d, want 1", n)
	}
	keys, err := client.List()
	if err != nil {
		t.Fatal(err)
	}
	if len(keys) != 1 || !strings.Contains(keys[0].Comment, "Yubico YubiKey FIDO+CCID 00 00") {
		t.Fatalf("unexpected keys after second YubiKey attach: %v", keys)
	}
}

func TestPinnedReaderNumericIndexDoesNotShiftOnRemoval(t *testing.T) {
	svc := pcsctest.Use(t)
	card0, pc0, _ := newCountingCard(t, "Card 0")
	_, pc1, r1APDUs := newCountingCard(t, "Card 1")

	svc.AddReader("Reader 0", pc0)
	svc.AddReader("Reader 1", pc1)

	p := &prompter{pins: []string{"123456"}}
	_, client, _ := startPinnedAgent(t, agent.Options{Reader: "0", Prompter: p})

	eventually(t, "Reader 0 key", func() bool {
		keys, err := client.List()
		return err == nil && len(keys) == 1
	})
	eventually(t, "Reader 0 PIN prompt", func() bool { return len(p.prompts()) == 1 })

	// Remove Reader 0 so Reader 1 becomes index 0.
	svc.RemoveReader("Reader 0")
	eventually(t, "keys cleared on Reader 0 removal", func() bool {
		keys, err := client.List()
		return err == nil && len(keys) == 0
	})

	// Churn card in Reader 1 (now at index 0).
	svc.SetCard("Reader 1", nil)
	time.Sleep(15 * time.Millisecond)
	svc.SetCard("Reader 1", pc1)
	time.Sleep(60 * time.Millisecond)

	if got := r1APDUs.Load(); got != 0 {
		t.Errorf("Reader 1 received %d APDUs after index shift, want 0", got)
	}
	if keys, err := client.List(); err != nil || len(keys) != 0 {
		t.Errorf("keys after Reader 0 removal = %v, %v; want 0", keys, err)
	}
	if n := len(p.prompts()); n != 1 {
		t.Errorf("prompt count = %d, want 1", n)
	}

	// Re-attach Reader 0 and verify it resumes cleanly.
	p.give("123456")
	svc.AddReader("Reader 0", pc0)
	eventually(t, "Reader 0 key returned", func() bool {
		keys, err := client.List()
		return err == nil && len(keys) == 1
	})
	eventually(t, "Reader 0 re-prompted", func() bool { return len(p.prompts()) == 2 })

	keys, err := client.List()
	if err != nil {
		t.Fatal(err)
	}
	resetCardPIN(t, card0)
	signAndVerify(t, client, keys[0])
	if got := r1APDUs.Load(); got != 0 {
		t.Errorf("Reader 1 received %d APDUs after Reader 0 re-attach, want 0", got)
	}
}

func TestPinnedReaderHotplugArrivalAfterStartup(t *testing.T) {
	svc := pcsctest.Use(t)
	_, pcOther, otherAPDUs := newCountingCard(t, "Other Card")
	cardA, pcA, _ := newCountingCard(t, "YubiKey 00")
	_, pcB, bAPDUs := newCountingCard(t, "YubiKey 01")

	svc.AddReader("Other Reader", pcOther)

	p := &prompter{pins: []string{"123456"}}
	_, client, _ := startPinnedAgent(t, agent.Options{Reader: "YubiKey", Prompter: p})

	time.Sleep(60 * time.Millisecond)
	if got := otherAPDUs.Load(); got != 0 {
		t.Fatalf("Other Reader received %d APDUs, want 0", got)
	}
	if keys, err := client.List(); err != nil || len(keys) != 0 {
		t.Fatalf("keys before hotplug = %v, %v; want 0", keys, err)
	}

	// Plug in matching YubiKey 00 -> pins, loads, signs.
	svc.AddReader("Yubico YubiKey 00 00", pcA)
	eventually(t, "hotplugged YubiKey 00 key", func() bool {
		keys, err := client.List()
		return err == nil && len(keys) == 1
	})
	eventually(t, "hotplugged YubiKey 00 PIN prompt", func() bool { return len(p.prompts()) == 1 })

	keys, err := client.List()
	if err != nil {
		t.Fatal(err)
	}
	resetCardPIN(t, cardA)
	signAndVerify(t, client, keys[0])

	// Plug in a second matching reader -> ignored because agent already locked on.
	svc.AddReader("Yubico YubiKey 01 00", pcB)
	time.Sleep(60 * time.Millisecond)

	if got := bAPDUs.Load(); got != 0 {
		t.Errorf("second hotplugged YubiKey received %d APDUs, want 0", got)
	}
	if got := otherAPDUs.Load(); got != 0 {
		t.Errorf("Other Reader received %d APDUs, want 0", got)
	}
	if keys, err := client.List(); err != nil || len(keys) != 1 || !strings.Contains(keys[0].Comment, "Yubico YubiKey 00 00") {
		t.Errorf("keys = %v, %v; want only YubiKey 00", keys, err)
	}
	if n := len(p.prompts()); n != 1 {
		t.Errorf("prompt count = %d, want 1", n)
	}
}

func TestPinnedReaderErrors(t *testing.T) {
	t.Run("ambiguous substring", func(t *testing.T) {
		svc := pcsctest.Use(t)
		svc.AddReader("Reader 0", nil)
		svc.AddReader("Reader 1", nil)

		_, _, err := agent.ResolveReader(t.Context(), "Reader")
		if err == nil {
			t.Fatal("expected error for ambiguous substring, got nil")
		}
		if code := clierr.ExitCode(err); code != clierr.ExitUsage {
			t.Errorf("ExitCode(%v) = %d, want %d", err, code, clierr.ExitUsage)
		}

		ag := agent.New(agent.Options{Reader: "Reader", Logger: slog.New(slog.DiscardHandler)})
		runErr := ag.Run(t.Context())
		if code := clierr.ExitCode(runErr); code != clierr.ExitUsage {
			t.Errorf("Agent.Run ExitCode(%v) = %d, want %d", runErr, code, clierr.ExitUsage)
		}
	})

	t.Run("out of range, negative, and overflowing numeric index", func(t *testing.T) {
		svc := pcsctest.Use(t)
		svc.AddReader("Reader 0", nil)
		svc.AddReader("Reader 1", nil)

		for _, sel := range []string{"5", "-1", "99999999999999999999999", "-99999999999999999999999", "9223372036854775808"} {
			_, _, err := agent.ResolveReader(t.Context(), sel)
			if err == nil {
				t.Errorf("ResolveReader(%q) = nil, want error", sel)
				continue
			}
			if code := clierr.ExitCode(err); code != clierr.ExitUsage {
				t.Errorf("ResolveReader(%q) ExitCode = %d, want %d (err: %v)", sel, code, clierr.ExitUsage, err)
			}
		}
	})

	t.Run("overflowing numeric literal exact match wins", func(t *testing.T) {
		svc := pcsctest.Use(t)
		const literal = "99999999999999999999999"
		svc.AddReader("Reader 0", nil)
		svc.AddReader(literal, nil)

		pinned, resolved, err := agent.ResolveReader(t.Context(), literal)
		if err != nil {
			t.Fatalf("ResolveReader(%q) unexpected error: %v", literal, err)
		}
		if !resolved || string(pinned) != literal {
			t.Errorf("ResolveReader(%q) = (%q, %v), want (%q, true)", literal, pinned, resolved, literal)
		}
	})

	t.Run("numeric and overflowing index with zero readers", func(t *testing.T) {
		pcsctest.Use(t)

		for _, sel := range []string{"0", "99999999999999999999999", "-99999999999999999999999"} {
			_, _, err := agent.ResolveReader(t.Context(), sel)
			if err == nil {
				t.Errorf("ResolveReader(%q) = nil, want error", sel)
				continue
			}
			if code := clierr.ExitCode(err); code != clierr.ExitNoCard {
				t.Errorf("ResolveReader(%q) ExitCode = %d, want %d (err: %v)", sel, code, clierr.ExitNoCard, err)
			}
		}
	})
}

func TestPrePinnedReaderSkipsReResolution(t *testing.T) {
	for _, tc := range []struct {
		name   string
		reader string
	}{
		{name: "PinnedReader only", reader: ""},
		{name: "PinnedReader with original selector", reader: "0"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			svc := pcsctest.Use(t)
			cardPinned, pcPinned, _ := newCountingCard(t, "Exact YubiKey")
			_, pcOther, otherAPDUs := newCountingCard(t, "Other YubiKey")

			// Only "YubiKey 01" is present when Run starts; the pre-pinned
			// "YubiKey" is absent (simulating detach between preflight and Run).
			svc.AddReader("YubiKey 01", pcOther)

			p := &prompter{pins: []string{"123456"}}
			_, client, _ := startPinnedAgent(t, agent.Options{
				Reader:       tc.reader,
				PinnedReader: "YubiKey",
				Prompter:     p,
			})

			time.Sleep(60 * time.Millisecond)
			if got := otherAPDUs.Load(); got != 0 {
				t.Fatalf("YubiKey 01 received %d APDUs while pinned to YubiKey, want 0", got)
			}
			if keys, err := client.List(); err != nil || len(keys) != 0 {
				t.Fatalf("keys before YubiKey attaches = %v, %v; want 0", keys, err)
			}
			if n := len(p.prompts()); n != 0 {
				t.Fatalf("prompt count before YubiKey attaches = %d, want 0", n)
			}

			// Attach the pre-pinned "YubiKey" reader; agent connects and signs cleanly.
			svc.AddReader("YubiKey", pcPinned)
			eventually(t, "pre-pinned YubiKey key", func() bool {
				keys, err := client.List()
				return err == nil && len(keys) == 1
			})
			eventually(t, "pre-pinned YubiKey PIN prompt", func() bool { return len(p.prompts()) == 1 })

			keys, err := client.List()
			if err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(keys[0].Comment, "Exact YubiKey") {
				t.Fatalf("unexpected key comment: %q", keys[0].Comment)
			}
			resetCardPIN(t, cardPinned)
			signAndVerify(t, client, keys[0])

			if got := otherAPDUs.Load(); got != 0 {
				t.Errorf("YubiKey 01 received %d APDUs after YubiKey attached, want 0", got)
			}
		})
	}
}

func TestPinnedReaderCardRemoveAndReinsert(t *testing.T) {
	svc := pcsctest.Use(t)
	cardA, pcA, _ := newCountingCard(t, "Card A")
	_, pcB, bAPDUs := newCountingCard(t, "Card B")

	svc.AddReader("Reader A", pcA)
	svc.AddReader("Reader B", pcB)

	p := &prompter{pins: []string{"123456"}}
	_, client, _ := startPinnedAgent(t, agent.Options{Reader: "Reader A", Prompter: p})

	eventually(t, "card A key", func() bool {
		keys, err := client.List()
		return err == nil && len(keys) == 1
	})
	eventually(t, "first PIN prompt", func() bool { return len(p.prompts()) == 1 })

	// Remove card from pinned Reader A -> keys cleared and PIN forgotten.
	svc.SetCard("Reader A", nil)
	eventually(t, "keys cleared on card removal", func() bool {
		keys, err := client.List()
		return err == nil && len(keys) == 0
	})

	// Reinsert card into pinned Reader A -> keys return and PIN is re-prompted.
	p.give("123456")
	svc.SetCard("Reader A", pcA)
	eventually(t, "card A key returned", func() bool {
		keys, err := client.List()
		return err == nil && len(keys) == 1
	})
	eventually(t, "second PIN prompt", func() bool { return len(p.prompts()) == 2 })

	keys, err := client.List()
	if err != nil {
		t.Fatal(err)
	}
	resetCardPIN(t, cardA)
	signAndVerify(t, client, keys[0])

	if got := bAPDUs.Load(); got != 0 {
		t.Errorf("Reader B received %d APDUs, want 0", got)
	}
}
