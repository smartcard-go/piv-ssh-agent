// Package activation is the sockets systemd opened for the agent, as it
// starts it, passed as LISTEN_FDS says. systemd owns them: it makes them
// before the agent starts, keeps them while it restarts, and removes them.
// Elsewhere there are none, and the agent opens its own.
package activation

import (
	"errors"
	"net"
	"os"
	"strconv"
)

// Listeners are the sockets systemd opened for the agent, or none where it
// opened none, the agent being started otherwise, or not on Linux.
func Listeners() ([]net.Listener, error) {
	return listeners()
}

// systemd is the sockets systemd passed, as sd_listen_fds(3) takes them: the
// LISTEN_FDS descriptors from first, where LISTEN_PID is this process. It
// unsets the variables, so that the programs the agent runs do not take
// them for theirs.
func systemd(first int) ([]net.Listener, error) {
	pid, n := os.Getenv("LISTEN_PID"), os.Getenv("LISTEN_FDS")
	for _, v := range []string{"LISTEN_PID", "LISTEN_FDS", "LISTEN_FDNAMES"} {
		_ = os.Unsetenv(v)
	}
	if pid == "" || pid != strconv.Itoa(os.Getpid()) {
		return nil, nil
	}
	count, err := strconv.Atoi(n)
	if err != nil || count < 0 {
		return nil, errors.New("activation: LISTEN_FDS is not a count: " + n)
	}
	fds := make([]int, count)
	for i := range fds {
		fds[i] = first + i
	}
	return listenersOf(fds)
}

// listenersOf are the listening sockets fds, which it closes, the listeners
// holding copies.
func listenersOf(fds []int) ([]net.Listener, error) {
	var out []net.Listener
	var errs []error
	for _, fd := range fds {
		f := os.NewFile(uintptr(fd), "activated socket "+strconv.Itoa(fd))
		l, err := net.FileListener(f)
		_ = f.Close()
		if err != nil {
			errs = append(errs, err)
			continue
		}
		out = append(out, l)
	}
	if err := errors.Join(errs...); err != nil {
		for _, l := range out {
			_ = l.Close()
		}
		return nil, err
	}
	return out, nil
}
