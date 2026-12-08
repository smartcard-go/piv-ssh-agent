package agent_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"log/slog"
	"math/big"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/smartcard-go/pcsc/pcsctest"
	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"

	"github.com/smartcard-go/piv-ssh-agent/internal/agent"
	"github.com/smartcard-go/piv-ssh-agent/internal/prompt"
)

const reader = "Reader 0"

// prompter answers PIN prompts from a queue, and confirmations with confirm.
type prompter struct {
	mu      sync.Mutex
	pins    []string
	asked   []prompt.Request
	confirm bool
}

func (p *prompter) PIN(_ context.Context, r prompt.Request) ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.asked = append(p.asked, r)
	if len(p.pins) == 0 {
		return nil, prompt.ErrCanceled
	}
	pin := p.pins[0]
	p.pins = p.pins[1:]
	return []byte(pin), nil
}

func (p *prompter) Confirm(context.Context, prompt.Request) (bool, error) { return p.confirm, nil }

func (p *prompter) prompts() []prompt.Request {
	p.mu.Lock()
	defer p.mu.Unlock()
	return append([]prompt.Request(nil), p.asked...)
}

func (p *prompter) give(pins ...string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.pins = append(p.pins, pins...)
}

func selfSigned(t *testing.T, key crypto.Signer, name string) *x509.Certificate {
	t.Helper()
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: name},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// fixture is a card with an ECDSA key in 9A, which wants the PIN, and an RSA
// key in 9E, which does not, an agent watching it, and a client of the agent.
type fixture struct {
	svc    *pcsctest.Service
	card   *pivtest.Card
	ec     *ecdsa.PrivateKey
	agent  *agent.Agent
	client sshagent.ExtendedAgent
	p      *prompter
}

func newFixture(t *testing.T, opts agent.Options, pins ...string) *fixture {
	t.Helper()
	f := &fixture{svc: pcsctest.Use(t), card: pivtest.NewCard(), p: &prompter{pins: pins}}
	var err error
	if f.ec, err = ecdsa.GenerateKey(elliptic.P256(), rand.Reader); err != nil {
		t.Fatal(err)
	}
	f.card.SetKey(piv.SlotAuthentication, f.ec)
	f.card.SetCertificate(piv.SlotAuthentication, selfSigned(t, f.ec, "A. Person"))
	rk, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	f.card.SetKey(piv.SlotCardAuthentication, rk)
	f.card.SetCertificate(piv.SlotCardAuthentication, selfSigned(t, rk, "Card"))
	f.svc.AddReader(reader, nil)
	f.insert()

	if opts.Prompter == nil {
		opts.Prompter = f.p
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.DiscardHandler)
	}
	f.agent = agent.New(opts)
	ctx := t.Context()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = f.agent.Run(ctx)
	}()
	t.Cleanup(func() { <-done }) // before pcsctest's own, which takes the service away
	server, conn := net.Pipe()
	t.Cleanup(func() { _ = conn.Close(); _ = server.Close() })
	go func() { _ = f.agent.Serve(ctx, server) }()
	f.client = sshagent.NewClient(conn)
	return f
}

func (f *fixture) insert() {
	f.svc.SetCard(reader, &pcsctest.Card{ATR: "\x3B\xFD", Respond: f.card.Respond})
}

// resetPIN clears the card's PIN status, as the agent's reset of the card
// does on a real one.
func (f *fixture) resetPIN(t *testing.T) {
	t.Helper()
	if _, err := f.card.Respond([]byte{0x00, 0x20, 0xFF, 0x80}); err != nil {
		t.Fatal(err)
	}
}

// eventually waits for cond.
func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	for range 400 {
		if cond() {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("waited for %s", what)
}

func (f *fixture) keys(t *testing.T) []*sshagent.Key {
	t.Helper()
	keys, err := f.client.List()
	if err != nil {
		t.Fatal(err)
	}
	return keys
}

func (f *fixture) sign(t *testing.T, k *sshagent.Key, flags sshagent.SignatureFlags) error {
	t.Helper()
	pub, err := ssh.ParsePublicKey(k.Blob)
	if err != nil {
		t.Fatal(err)
	}
	data := []byte("session to sign")
	sig, err := f.client.SignWithFlags(pub, data, flags)
	if err != nil {
		return err
	}
	if cert, ok := pub.(*ssh.Certificate); ok {
		pub = cert.Key
	}
	if err := pub.Verify(data, sig); err != nil {
		t.Errorf("the signature of %s does not verify: %v", k.Comment, err)
	}
	return nil
}

func TestTheCardIsOfferedAndThePINAskedAtOnce(t *testing.T) {
	f := newFixture(t, agent.Options{}, "123456")
	eventually(t, "the keys", func() bool { return len(f.keys(t)) == 2 })
	eventually(t, "the PIN asked for", func() bool { return len(f.p.prompts()) == 1 })
	keys := f.keys(t)
	if !strings.Contains(keys[0].Comment, "A. Person, 9A (PIV authentication), in Reader 0") {
		t.Errorf("comment %q", keys[0].Comment)
	}
	if keys[0].Format != ssh.KeyAlgoECDSA256 || keys[1].Format != ssh.KeyAlgoRSA {
		t.Errorf("formats %s, %s", keys[0].Format, keys[1].Format)
	}

	// Each signature verifies the kept PIN again, the card having been
	// reset; no prompt.
	for range 3 {
		f.resetPIN(t)
		if err := f.sign(t, keys[0], 0); err != nil {
			t.Fatal(err)
		}
	}
	if n := len(f.p.prompts()); n != 1 {
		t.Errorf("asked %d times, not once", n)
	}
	if err := f.sign(t, keys[1], sshagent.SignatureFlagRsaSha256); err != nil {
		t.Errorf("RSA with SHA-256: %v", err)
	}
	if err := f.sign(t, keys[1], sshagent.SignatureFlagRsaSha512); err != nil {
		t.Errorf("RSA with SHA-512: %v", err)
	}
	if err := f.sign(t, keys[1], 0); err == nil {
		t.Error("RSA with SHA-1 signed")
	}
}

func TestAWrongPINIsAskedAgainWithTheTriesLeft(t *testing.T) {
	f := newFixture(t, agent.Options{}, "000000", "123456")
	eventually(t, "two prompts", func() bool { return len(f.p.prompts()) == 2 })
	if why := f.p.prompts()[1].Error; why != "Wrong PIN: 2 tries left." {
		t.Errorf("second prompt says %q", why)
	}
	f.resetPIN(t)
	keys := f.keys(t)
	if err := f.sign(t, keys[0], 0); err != nil {
		t.Fatal(err)
	}
	if n := len(f.p.prompts()); n != 2 {
		t.Errorf("asked %d times", n)
	}
}

// Two signatures that want the PIN at once ask for it once: the second waits
// for the first, and signs with the PIN it kept.
func TestSignaturesAtOnceAskForThePINOnce(t *testing.T) {
	f := newFixture(t, agent.Options{}) // the prompt at the card's arrival is canceled
	eventually(t, "the PIN asked for", func() bool { return len(f.p.prompts()) == 1 })
	eventually(t, "the keys", func() bool { return len(f.keys(t)) == 2 })
	pub, err := ssh.ParsePublicKey(f.keys(t)[0].Blob)
	if err != nil {
		t.Fatal(err)
	}
	f.p.give("123456")
	var wg sync.WaitGroup
	errs := make([]error, 2)
	for i := range errs {
		server, conn := net.Pipe()
		t.Cleanup(func() { _ = conn.Close(); _ = server.Close() })
		go func() { _ = f.agent.Serve(t.Context(), server) }()
		wg.Go(func() { _, errs[i] = sshagent.NewClient(conn).Sign(pub, []byte("data")) })
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			t.Error(err)
		}
	}
	if n := len(f.p.prompts()); n != 2 {
		t.Errorf("asked %d times, not twice: at the arrival, then once for both", n)
	}
}

// waiter asks for a PIN that nobody gives: each prompt waits for its context
// to end.
type waiter struct {
	asked chan struct{}
	ended chan error
}

func (w *waiter) PIN(ctx context.Context, _ prompt.Request) ([]byte, error) {
	w.asked <- struct{}{}
	<-ctx.Done()
	w.ended <- ctx.Err()
	return nil, ctx.Err()
}

func (w *waiter) Confirm(context.Context, prompt.Request) (bool, error) { return false, nil }

// The card leaving ends the prompt for its PIN, rather than leaving it open
// for a card that is gone.
func TestTheCardLeavingEndsItsPrompt(t *testing.T) {
	w := &waiter{asked: make(chan struct{}, 1), ended: make(chan error, 1)}
	f := newFixture(t, agent.Options{Prompter: w})
	select {
	case <-w.asked:
	case <-time.After(2 * time.Second):
		t.Fatal("the PIN was not asked for")
	}
	f.svc.SetCard(reader, nil)
	select {
	case err := <-w.ended:
		if !errors.Is(err, context.Canceled) {
			t.Errorf("the prompt ended with %v", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("the prompt outlived the card")
	}
}

func TestTheCardLeavingForgetsThePIN(t *testing.T) {
	f := newFixture(t, agent.Options{}, "123456")
	eventually(t, "the PIN asked for", func() bool { return len(f.p.prompts()) == 1 })
	f.svc.SetCard(reader, nil)
	eventually(t, "the keys gone", func() bool { return len(f.keys(t)) == 0 })
	f.p.give("123456")
	f.insert()
	eventually(t, "the PIN asked again", func() bool { return len(f.p.prompts()) == 2 })
}

func TestAKeptPINThatIsWrongIsForgottenNotRetried(t *testing.T) {
	f := newFixture(t, agent.Options{}, "123456")
	eventually(t, "the PIN asked for", func() bool { return len(f.p.prompts()) == 1 })
	eventually(t, "the keys", func() bool { return len(f.keys(t)) == 2 })
	f.card.SetPIN("654321", 3) // changed elsewhere
	f.p.give("654321")
	if err := f.sign(t, f.keys(t)[0], 0); err != nil {
		t.Fatal(err)
	}
	asked := f.p.prompts()
	if len(asked) != 2 || !strings.Contains(asked[1].Error, "no longer right") {
		t.Errorf("prompts %+v", asked)
	}
	if n := f.card.Retries(piv.ApplicationPIN); n != 3 {
		t.Errorf("%d tries left: the kept PIN was presented more than once", n)
	}
}

func TestLockForgetsThePIN(t *testing.T) {
	f := newFixture(t, agent.Options{}, "123456")
	eventually(t, "the PIN asked for", func() bool { return len(f.p.prompts()) == 1 })
	eventually(t, "the keys", func() bool { return len(f.keys(t)) == 2 })
	keys := f.keys(t)
	if err := f.client.Lock([]byte("secret")); err != nil {
		t.Fatal(err)
	}
	if len(f.keys(t)) != 0 {
		t.Error("a locked agent lists keys")
	}
	if err := f.sign(t, keys[0], 0); err == nil {
		t.Error("a locked agent signed")
	}
	if err := f.client.Unlock([]byte("wrong")); err == nil {
		t.Error("unlocked with the wrong passphrase")
	}
	if err := f.client.Unlock([]byte("secret")); err != nil {
		t.Fatal(err)
	}
	f.resetPIN(t)
	f.p.give("123456")
	if err := f.sign(t, keys[0], 0); err != nil {
		t.Fatal(err)
	}
	if n := len(f.p.prompts()); n != 2 {
		t.Errorf("asked %d times: the lock did not forget the PIN", n)
	}
}

func TestConfirm(t *testing.T) {
	f := newFixture(t, agent.Options{Confirm: true}, "123456")
	eventually(t, "the keys", func() bool { return len(f.keys(t)) == 2 })
	if err := f.sign(t, f.keys(t)[1], sshagent.SignatureFlagRsaSha256); err == nil {
		t.Error("signed without confirmation")
	}
	f.p.mu.Lock()
	f.p.confirm = true
	f.p.mu.Unlock()
	if err := f.sign(t, f.keys(t)[1], sshagent.SignatureFlagRsaSha256); err != nil {
		t.Error(err)
	}
}

func TestOtherKeysAreRefused(t *testing.T) {
	f := newFixture(t, agent.Options{})
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err := f.client.Add(sshagent.AddedKey{PrivateKey: k}); err == nil {
		t.Error("a software key was added")
	}
}

// TestRequestsAreLogged is each request in the log: what was asked, of which
// key, and what came of it.
func TestRequestsAreLogged(t *testing.T) {
	var log syncBuffer
	f := newFixture(t, agent.Options{Logger: slog.New(slog.NewTextHandler(&log, nil))}, "123456")
	eventually(t, "the keys", func() bool { return len(f.keys(t)) == 2 })
	f.resetPIN(t)
	if err := f.sign(t, f.keys(t)[0], 0); err != nil {
		t.Fatal(err)
	}
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	_ = f.client.Add(sshagent.AddedKey{PrivateKey: k, Comment: "a file's"})
	for _, want := range []string{
		`msg=request op=list from=unknown keys=2`,
		`msg=request op=sign from=unknown key="A. Person, 9A (PIV authentication), in Reader 0" bytes=15`,
		`level=WARN msg=request op=add from=unknown`,
	} {
		if !strings.Contains(log.String(), want) {
			t.Errorf("the log lacks %q:\n%s", want, log.String())
		}
	}
}

// syncBuffer is a buffer the agent's goroutines may log to at once.
type syncBuffer struct {
	mu sync.Mutex
	b  strings.Builder
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.b.String()
}
