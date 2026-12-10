package peer_test

import (
	"errors"
	"net"
	"os"
	"path/filepath"
	"syscall"
	"testing"

	"github.com/smartcard-go/piv-ssh-agent/internal/peer"
)

func TestProcessString(t *testing.T) {
	t.Parallel()
	if got := (peer.Process{PID: 42, Name: "ssh"}).String(); got != "ssh (pid 42)" {
		t.Errorf("got %q, want %q", got, "ssh (pid 42)")
	}
	if got := (peer.Process{PID: 42}).String(); got != "pid 42" {
		t.Errorf("got %q, want %q", got, "pid 42")
	}
}

func TestOfUnixSocket(t *testing.T) {
	t.Parallel()
	dir, err := os.MkdirTemp("", "peer") //nolint:usetesting // short path for macOS Unix socket limit
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	sock := filepath.Join(dir, "test.sock")

	l, err := (&net.ListenConfig{}).Listen(t.Context(), "unix", sock)
	if err != nil {
		if errors.Is(err, syscall.EPERM) {
			t.Skipf("Unix socket listen not permitted: %v", err)
		}
		t.Fatal(err)
	}
	defer l.Close()

	accepted := make(chan *net.UnixConn, 1)
	go func() {
		conn, err := l.Accept()
		if err != nil {
			return
		}
		accepted <- conn.(*net.UnixConn)
	}()

	client, err := (&net.Dialer{}).DialContext(t.Context(), "unix", sock)
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()

	server := <-accepted
	defer server.Close()

	proc, err := peer.Of(server)
	if err != nil {
		t.Fatalf("peer.Of: %v", err)
	}
	if proc.PID != os.Getpid() {
		t.Errorf("PID = %d, want %d", proc.PID, os.Getpid())
	}
	if !proc.HasUID || proc.UID != os.Geteuid() {
		t.Errorf("UID = (%d, %v), want (%d, true)", proc.UID, proc.HasUID, os.Geteuid())
	}
}
