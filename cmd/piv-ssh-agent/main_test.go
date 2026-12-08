package main

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/smartcard-go/pcsc/pcsctest"
	"github.com/urfave/cli/v3"
	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"

	"github.com/smartcard-go/piv"
	"github.com/smartcard-go/piv/pivtest"
)

// card puts a PIV card with an ECDSA key and certificate in 9E, which wants
// no PIN, in "Reader 0".
func card(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	svc := pcsctest.Use(t)
	c := pivtest.NewCard()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "Card"},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: time.Now().Add(time.Hour),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	c.SetKey(piv.SlotCardAuthentication, key)
	c.SetCertificate(piv.SlotCardAuthentication, cert)
	svc.AddReader("Reader 0", &pcsctest.Card{ATR: "\x3B\xFD", Respond: c.Respond})
	return key
}

func execute(ctx context.Context, t *testing.T, args ...string) (string, error) {
	t.Helper()
	var out bytes.Buffer
	app := newApp()
	app.Writer, app.ErrWriter = &out, &out
	err := app.Run(ctx, append([]string{"piv-ssh-agent"}, args...))
	return out.String(), err
}

func TestList(t *testing.T) {
	key := card(t)
	out, err := execute(t.Context(), t, "list")
	if err != nil {
		t.Fatal(err)
	}
	pub, err := ssh.NewPublicKey(&key.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(pub)), "\n") + " Card, 9E (card authentication), in Reader 0\n"
	if out != want {
		t.Errorf("list = %q, want %q", out, want)
	}
}

func TestForegroundAgent(t *testing.T) {
	card(t)
	t.Setenv("SHELL", "/bin/zsh")
	// A short path: macOS takes 104 bytes at most for a socket's, which
	// t.TempDir's can pass.
	dir, err := os.MkdirTemp("", "psa") //nolint:usetesting // t.TempDir's path is too long for a socket on macOS
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	socket := filepath.Join(dir, "agent.sock")
	if l, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", socket); err != nil {
		if errors.Is(err, syscall.EPERM) {
			t.Skipf("binding a Unix socket is not permitted here: %v", err)
		}
		t.Fatal(err)
	} else {
		_ = l.Close()
		_ = os.Remove(socket)
	}
	ctx, cancel := context.WithCancel(t.Context())
	done := make(chan error, 1)
	var out bytes.Buffer
	go func() {
		app := newApp()
		app.Writer, app.ErrWriter = &out, &bytes.Buffer{}
		done <- app.Run(ctx, []string{"piv-ssh-agent", "-D", "-a", socket, "--pinentry", "/bin/false", "--certs", ""})
	}()
	var conn net.Conn
	for range 200 {
		var err error
		if conn, err = (&net.Dialer{}).DialContext(t.Context(), "unix", socket); err == nil {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if conn == nil {
		cancel()
		t.Fatalf("the agent did not listen: %v", <-done)
	}
	defer conn.Close()
	if fi, err := os.Stat(socket); err != nil || fi.Mode().Perm() != 0o600 {
		t.Errorf("the socket's mode: %v, %v", fi.Mode(), err)
	}
	client := sshagent.NewClient(conn)
	var keys []*sshagent.Key
	for range 200 {
		keys, _ = client.List()
		if len(keys) > 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(keys) != 1 {
		t.Fatalf("%d keys", len(keys))
	}
	pub, _ := ssh.ParsePublicKey(keys[0].Blob)
	sig, err := client.Sign(pub, []byte("data"))
	if err != nil {
		t.Fatal(err)
	}
	if err := pub.Verify([]byte("data"), sig); err != nil {
		t.Error(err)
	}
	cancel()
	if err := <-done; err != nil {
		t.Errorf("the agent stopped with %v", err)
	}
	if _, err := os.Stat(socket); !os.IsNotExist(err) {
		t.Error("the socket outlived the agent")
	}
	if !strings.HasPrefix(out.String(), "SSH_AUTH_SOCK="+socket+"; export SSH_AUTH_SOCK;") {
		t.Errorf("the environment: %q", out.String())
	}
}

func TestEnvironmentForCsh(t *testing.T) {
	t.Setenv("SHELL", "/bin/tcsh")
	app := newApp()
	if err := app.Run(t.Context(), []string{"piv-ssh-agent", "-k"}); err == nil {
		t.Error("-k without SSH_AGENT_PID")
	}
	got := ""
	app.Action = func(_ context.Context, cmd *cli.Command) error { got = environment(cmd, "/s", 7); return nil }
	if err := app.Run(t.Context(), []string{"piv-ssh-agent"}); err != nil {
		t.Fatal(err)
	}
	if got != "setenv SSH_AUTH_SOCK /s;\nsetenv SSH_AGENT_PID 7;\necho Agent pid 7;\n" {
		t.Errorf("csh: %q", got)
	}
}
