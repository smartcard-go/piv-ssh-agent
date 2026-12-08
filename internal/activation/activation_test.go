package activation

import (
	"net"
	"os"
	"strconv"
	"syscall"
	"testing"
)

// A process not started by a service manager has no sockets of its own.
func TestNoneWithoutAServiceManager(t *testing.T) {
	t.Setenv("LISTEN_PID", "")
	t.Setenv("LISTEN_FDS", "")
	ls, err := Listeners()
	if err != nil || len(ls) != 0 {
		t.Errorf("Listeners = %v, %v", ls, err)
	}
}

func TestSystemd(t *testing.T) {
	l, err := (&net.ListenConfig{}).Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Skipf("listening is not permitted here: %v", err)
	}
	defer l.Close()
	f, err := l.(*net.TCPListener).File()
	if err != nil {
		t.Fatal(err)
	}
	fd, err := syscall.Dup(int(f.Fd())) // the descriptor systemd would pass, which no *os.File owns
	_ = f.Close()
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("LISTEN_FDNAMES", "agent")

	// Variables meant for another process are passed over, and unset.
	t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()+1))
	t.Setenv("LISTEN_FDS", "1")
	if ls, err := systemd(fd); err != nil || len(ls) != 0 {
		t.Errorf("for another process: %v, %v", ls, err)
	}
	for _, v := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"} {
		if _, ok := os.LookupEnv(v); ok {
			t.Errorf("%s is still set", v)
		}
	}

	t.Setenv("LISTEN_PID", strconv.Itoa(os.Getpid()))
	t.Setenv("LISTEN_FDS", "1")
	ls, err := systemd(fd) // closes fd
	if err != nil || len(ls) != 1 {
		t.Fatalf("systemd = %v, %v", ls, err)
	}
	defer ls[0].Close()
	if ls[0].Addr().String() != l.Addr().String() {
		t.Errorf("listens on %v, not %v", ls[0].Addr(), l.Addr())
	}
}
