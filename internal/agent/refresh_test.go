package agent_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"strings"
	"testing"
	"time"

	"github.com/smartcard-go/pcsc/pcsctest"
	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"

	"github.com/smartcard-go/piv-ssh-agent/internal/agent"
)

func TestListRefreshesNewCertAndKeepsPIN(t *testing.T) {
	f := newFixture(t, agent.Options{RefreshInterval: 50 * time.Millisecond}, "123456")
	eventually(t, "initial keys", func() bool { return len(f.keys(t)) == 2 })
	eventually(t, "initial PIN prompt", func() bool { return len(f.p.prompts()) == 1 })
	// Wait until the initial PIN verification finishes so the card is idle.
	time.Sleep(80 * time.Millisecond)

	sigKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.card.SetKey(piv.SlotSignature, sigKey)
	f.card.SetCertificate(piv.SlotSignature, selfSigned(t, sigKey, "Git Sign"))

	eventually(t, "refreshed keys", func() bool { return len(f.keys(t)) == 3 })
	keys := f.keys(t)
	var found bool
	for _, k := range keys {
		if strings.Contains(k.Comment, "Git Sign") {
			found = true
			if err := f.sign(t, k, 0); err != nil {
				t.Fatalf("signing with newly loaded 9C key: %v", err)
			}
		}
	}
	if !found {
		t.Fatalf("9C key missing after refresh: %v", keys)
	}
	if n := len(f.p.prompts()); n != 1 {
		t.Errorf("prompted %d times, want 1 (PIN should be kept)", n)
	}
}

func TestReloadIgnoresCooldown(t *testing.T) {
	f := newFixture(t, agent.Options{RefreshInterval: time.Hour}, "123456")
	eventually(t, "initial keys", func() bool { return len(f.keys(t)) == 2 })
	eventually(t, "initial PIN prompt", func() bool { return len(f.p.prompts()) == 1 })
	// Let the initial askPIN finish.
	eventually(t, "card unlocked", func() bool { return f.sign(t, f.keys(t)[0], 0) == nil })

	sigKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	f.card.SetKey(piv.SlotSignature, sigKey)
	f.card.SetCertificate(piv.SlotSignature, selfSigned(t, sigKey, "Git Sign"))

	if n := len(f.keys(t)); n != 2 {
		t.Fatalf("List refreshed before cooldown: got %d keys", n)
	}
	f.agent.Reload(t.Context())
	if n := len(f.keys(t)); n != 3 {
		t.Fatalf("Reload did not pick up 9C key: got %d keys", n)
	}
	if n := len(f.p.prompts()); n != 1 {
		t.Errorf("prompted %d times, want 1 (PIN should be kept)", n)
	}
}

func TestReloadDropsPINOnSwappedCard(t *testing.T) {
	f := newFixture(t, agent.Options{RefreshInterval: time.Hour}, "123456")
	eventually(t, "initial keys", func() bool { return len(f.keys(t)) == 2 })
	eventually(t, "initial PIN prompt", func() bool { return len(f.p.prompts()) == 1 })
	eventually(t, "card unlocked", func() bool { return f.sign(t, f.keys(t)[0], 0) == nil })

	other := pivtest.NewCard()
	other.SetPIN("654321", 3)
	otherKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	other.SetKey(piv.SlotAuthentication, otherKey)
	other.SetCertificate(piv.SlotAuthentication, selfSigned(t, otherKey, "Other Person"))
	f.svc.SetCard(reader, &pcsctest.Card{ATR: "\x3B\xFD", Respond: other.Respond})

	f.agent.Reload(t.Context())
	keys := f.keys(t)
	if len(keys) != 1 || !strings.Contains(keys[0].Comment, "Other Person") {
		t.Fatalf("expected swapped card key after Reload, got %v", keys)
	}
	// Signing must fail (no new PIN queued) and must NOT decrement retries on other.
	if err := f.sign(t, keys[0], 0); err == nil {
		t.Fatal("signed on swapped card without prompting for its PIN")
	}
	if retries := other.Retries(piv.ApplicationPIN); retries != 3 {
		t.Errorf("swapped card retries = %d, want 3 (old PIN must be dropped)", retries)
	}
}
