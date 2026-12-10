package prompt

import (
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

// Terminal asks at the agent's controlling terminal, as ssh does where it is
// given no askpass program: a PIN typed without echo, and a confirmation
// answered y or n. It asks one question at a time.
//
// One goroutine reads the terminal's lines for as long as the agent runs, and
// hands each to the question waiting for it: a line typed while none waits,
// an Enter pressed between prompts, is dropped, and so is anything typed
// before a question is written. A question can end, at the agent's shutdown
// or as its card leaves, without leaving a read behind to swallow the next
// answer.
type Terminal struct {
	mu        sync.Mutex // one question at a time
	w         io.Writer
	fd        int        // the terminal's descriptor, for its echo and input queue; -1 for none
	lines     chan input // from the reading goroutine
	closer    io.Closer
	closeOnce sync.Once
	closeErr  error
}

// input is a line read from the terminal, its newline cut, or why none was.
type input struct {
	line []byte
	err  error
}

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

// Close releases the underlying terminal file descriptor and stops the reading
// goroutine. It is safe to call more than once.
func (t *Terminal) Close() error {
	t.closeOnce.Do(func() {
		if t.closer != nil {
			t.closeErr = t.closer.Close()
		}
	})
	return t.closeErr
}

// newTerminal is a Terminal reading r and writing w, and starts its reading
// goroutine. fd is r's descriptor where r is a terminal, else -1.
func newTerminal(r io.Reader, w io.Writer, fd int) *Terminal {
	t := &Terminal{w: w, fd: fd, lines: make(chan input)}
	go t.readLines(r)
	return t
}

const maxTerminalLine = 256

// readLines reads the terminal's lines, and hands each to t.lines. It reads
// a byte at a time, so that it holds no more than the line it is on: the
// rest stays in the terminal's input queue, for settle to discard.
// At the end of a terminal's input, Ctrl-D, it goes on reading; at the end
// of any other input, or an error, it stops.
func (t *Terminal) readLines(r io.Reader) {
	line := make([]byte, 0, 64)
	defer func() { clear(line) }()
	var b [1]byte
	for {
		n, err := r.Read(b[:])
		switch {
		case n == 1 && b[0] == '\n':
			t.lines <- input{line: bytes.TrimRight(line, "\r")}
			line = make([]byte, 0, 64)
		case n == 1:
			if len(line) < maxTerminalLine {
				line = append(line, b[0])
			}
		case len(line) > 0 && errors.Is(err, io.EOF): // Ctrl-D after some of a line
			t.lines <- input{line: line}
			line = make([]byte, 0, 64)
		case errors.Is(err, io.EOF) && t.fd >= 0:
			t.lines <- input{err: io.EOF}
		case err != nil:
			close(t.lines)
			return
		}
	}
}

// PIN writes the question, and reads the PIN without echo. An empty line, or
// Ctrl-D, cancels.
func (t *Terminal) PIN(ctx context.Context, r Request) ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	restore, err := t.settle(false)
	if err != nil {
		return nil, err
	}
	defer restore()
	if _, err := io.WriteString(t.w, "\n"+text(r)+" "); err != nil {
		return nil, err
	}
	pin, err := t.read(ctx)
	_, _ = io.WriteString(t.w, "\n") // the newline typed was not echoed
	switch {
	case errors.Is(err, io.EOF), err == nil && len(pin) == 0:
		return nil, ErrCanceled
	case err != nil:
		return nil, err
	}
	return pin, nil
}

// Confirm writes the question, and is yes where the answer is y or yes.
func (t *Terminal) Confirm(ctx context.Context, r Request) (bool, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	restore, err := t.settle(true)
	if err != nil {
		return false, err
	}
	defer restore()
	if _, err := io.WriteString(t.w, "\n"+text(r)+" [y/N] "); err != nil {
		return false, err
	}
	answer, err := t.read(ctx)
	if errors.Is(err, io.EOF) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	a := strings.TrimSpace(string(answer))
	return strings.EqualFold(a, "y") || strings.EqualFold(a, "yes"), nil
}

// read is the next line typed, or ctx's error where it ends first.
func (t *Terminal) read(ctx context.Context) ([]byte, error) {
	select {
	case in, ok := <-t.lines:
		if !ok {
			return nil, io.EOF
		}
		return in.line, in.err
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

// settle readies the terminal for a question, as readpassphrase(3) does:
// its echo on or off, and what was typed before the question discarded, both
// what the terminal holds, with TCSAFLUSH, and a line the reading goroutine
// holds. It is what restores the terminal after.
func (t *Terminal) settle(echo bool) (restore func(), err error) {
	restore = func() {}
	if t.fd >= 0 {
		old, err := unix.IoctlGetTermios(t.fd, getTermios)
		if err != nil {
			return nil, err
		}
		set := *old
		if !echo {
			set.Lflag &^= unix.ECHO
			set.Lflag |= unix.ICANON | unix.ISIG
			set.Iflag |= unix.ICRNL
		}
		if err := unix.IoctlSetTermios(t.fd, setTermiosFlush, &set); err != nil {
			return nil, err
		}
		restore = func() { _ = unix.IoctlSetTermios(t.fd, setTermios, old) }
	}
	for {
		select {
		case in, ok := <-t.lines:
			if !ok {
				return restore, nil
			}
			clear(in.line)
		default:
			return restore, nil
		}
	}
}
