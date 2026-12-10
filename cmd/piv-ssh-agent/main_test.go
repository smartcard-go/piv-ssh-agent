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

func TestAgent(t *testing.T) {
	card(t)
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
	t.Setenv("SSH_ASKPASS", "/bin/false")
	go func() { done <- serve(ctx, config{socket: socket}, &bytes.Buffer{}) }()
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
}

func TestTheSocketDefaults(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", dir)
	path, err := socketPath("")
	if err != nil || path != filepath.Join(dir, "piv-ssh-agent", "agent.sock") {
		t.Errorf("socketPath = %q, %v", path, err)
	}
	if fi, err := os.Stat(filepath.Dir(path)); err != nil || fi.Mode().Perm() != 0o700 {
		t.Errorf("its directory: %v, %v", fi, err)
	}

	home := t.TempDir()
	t.Setenv("XDG_RUNTIME_DIR", "")
	t.Setenv("HOME", home)
	if path, err := socketPath(""); err != nil || path != filepath.Join(home, ".piv-ssh-agent.sock") {
		t.Errorf("without XDG_RUNTIME_DIR, socketPath = %q, %v", path, err)
	}
	if path, err := socketPath(filepath.Join(home, "s")); err != nil || path != filepath.Join(home, "s") {
		t.Errorf("named, socketPath = %q, %v", path, err)
	}
}

func TestFlags(t *testing.T) {
	var out bytes.Buffer
	for _, args := range [][]string{{"-a", "/s", "-d", "-confirm"}, {"--socket", "/s", "--debug", "--confirm"}} {
		c, err := parse(args, &out)
		if err != nil || c != (config{socket: "/s", debug: true, confirm: true}) {
			t.Errorf("parse(%q) = %+v, %v", args, c, err)
		}
	}
	if _, err := parse([]string{"list"}, &out); err == nil {
		t.Error("an argument was taken")
	}
	if code := run([]string{"-h"}, &out, &out); code != 0 || !strings.Contains(out.String(), "usage: piv-ssh-agent") {
		t.Errorf("-h exits %d, writing %q", code, out.String())
	}
	if code := run([]string{"-slots", "9a"}, &out, &out); code != 2 {
		t.Errorf("an unknown flag exits %d", code)
	}
	out.Reset()
	if code := run([]string{"-version"}, &out, &out); code != 0 || !strings.HasPrefix(out.String(), "piv-ssh-agent ") {
		t.Errorf("-version exits %d, writing %q", code, out.String())
	}
}

func TestRefusesToRemoveNonSocketFile(t *testing.T) {
	dir := t.TempDir()
	target := filepath.Join(dir, "important.txt")
	if err := os.WriteFile(target, []byte("keep me"), 0o600); err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	if code := run([]string{"-a", target}, &out, &out); code == 0 {
		t.Fatalf("expected failure when -a points to regular file, got exit 0")
	}
	got, err := os.ReadFile(target)
	if err != nil || string(got) != "keep me" {
		t.Fatalf("regular file at -a path was modified or deleted: %q, %v", got, err)
	}
}
