package prompt

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"os"
	"strings"
	"sync"

	"golang.org/x/term"
)

// Terminal asks at the agent's controlling terminal, as ssh does where it is
// given no askpass program: a PIN typed without echo, and a confirmation
// answered y or n. It asks one question at a time.
type Terminal struct {
	mu sync.Mutex
	rw io.ReadWriter // the terminal
	fd int           // its descriptor, to read a PIN without echo; -1 to read a line
	r  *bufio.Reader
}

// OpenTerminal is the controlling terminal, /dev/tty, where the agent has
// one: it runs in a terminal, not under systemd or launchd.
func OpenTerminal() (*Terminal, error) {
	f, err := os.OpenFile("/dev/tty", os.O_RDWR, 0)
	if err != nil {
		return nil, err
	}
	fd := int(f.Fd())
	if !term.IsTerminal(fd) {
		_ = f.Close()
		return nil, errors.New("prompt: /dev/tty is not a terminal")
	}
	return &Terminal{rw: f, fd: fd, r: bufio.NewReader(f)}, nil
}

// PIN writes the question, and reads the PIN without echo. An empty line
// cancels.
func (t *Terminal) PIN(ctx context.Context, r Request) ([]byte, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, err := io.WriteString(t.rw, "\n"+text(r)+" "); err != nil {
		return nil, err
	}
	pin, err := t.read(ctx, true)
	_, _ = io.WriteString(t.rw, "\n") // the newline typed was not echoed
	switch {
	case err != nil:
		return nil, err
	case len(pin) == 0:
		return nil, ErrCanceled
	}
	return pin, nil
}

// Confirm writes the question, and is yes where the answer is y or yes.
func (t *Terminal) Confirm(ctx context.Context, r Request) (bool, error) {
	t.mu.Lock()
	defer t.mu.Unlock()
	if _, err := io.WriteString(t.rw, "\n"+text(r)+" [y/N] "); err != nil {
		return false, err
	}
	answer, err := t.read(ctx, false)
	if err != nil {
		return false, err
	}
	a := strings.TrimSpace(string(answer))
	return strings.EqualFold(a, "y") || strings.EqualFold(a, "yes"), nil
}

// read reads a line, without echo where secret, until ctx ends. A read that
// ctx cuts short is left to end with the process, the terminal's echo turned
// back on.
func (t *Terminal) read(ctx context.Context, secret bool) ([]byte, error) {
	var state *term.State
	if secret && t.fd >= 0 {
		var err error
		if state, err = term.GetState(t.fd); err != nil {
			return nil, err
		}
	}
	type result struct {
		b   []byte
		err error
	}
	done := make(chan result, 1)
	go func() {
		if state != nil {
			b, err := term.ReadPassword(t.fd)
			done <- result{b, err}
			return
		}
		line, err := t.r.ReadBytes('\n')
		if err == io.EOF && len(line) > 0 {
			err = nil
		}
		done <- result{bytes.TrimRight(line, "\r\n"), err}
	}()
	select {
	case res := <-done:
		return res.b, res.err
	case <-ctx.Done():
		if state != nil {
			_ = term.Restore(t.fd, state)
		}
		return nil, ctx.Err()
	}
}
