//go:build linux || darwin

package prompt

import (
	"errors"
	"os"

	"golang.org/x/sys/unix"
)

// OpenTerminal is the controlling terminal, /dev/tty, where the agent has
// one: it runs in a terminal, not under systemd or launchd.
func OpenTerminal() (*Terminal, error) {
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	fd := int(f.Fd())
	if _, err := unix.IoctlGetTermios(fd, getTermios); err != nil {
		_ = f.Close()
		return nil, errors.New("prompt: /dev/tty is not a terminal")
	}
	t := newTerminal(f, f, fd)
	t.closer = f
	return t, nil
}

func settleTermios(fd int, echo bool) (func(), error) {
	old, err := unix.IoctlGetTermios(fd, getTermios)
	if err != nil {
		return nil, err
	}
	set := *old
	if !echo {
		set.Lflag &^= unix.ECHO
		set.Lflag |= unix.ICANON | unix.ISIG
		set.Iflag |= unix.ICRNL
	}
	if err := unix.IoctlSetTermios(fd, setTermiosFlush, &set); err != nil {
		return nil, err
	}
	return func() { _ = unix.IoctlSetTermios(fd, setTermios, old) }, nil
}
