// Package prompt asks the person at the computer for a PIN, or to allow a
// signature, through a program of the desktop's: GnuPG's pinentry, which
// speaks the Assuan protocol, or OpenSSH's SSH_ASKPASS.
package prompt

import (
	"bufio"
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// ErrCanceled is a prompt the person dismissed.
var ErrCanceled = errors.New("prompt: canceled")

// Request is what a prompt shows.
type Request struct {
	Title       string
	Description string
	Prompt      string // the entry's label, as "PIN:"
	Error       string // why it is asked again, as "Wrong PIN: 2 tries left"
}

// Prompter asks for a PIN, or for a yes.
type Prompter interface {
	// PIN is what the person typed, which the caller clears, or ErrCanceled.
	PIN(ctx context.Context, r Request) ([]byte, error)

	// Confirm reports whether the person allowed what r describes.
	Confirm(ctx context.Context, r Request) (bool, error)
}

// Find is the prompter program names: a pinentry where its name says so,
// else an askpass program. Without one, it is the pinentry on PATH,
// pinentry-mac first on macOS, else SSH_ASKPASS.
func Find(program string) (Prompter, error) {
	if program != "" {
		path, err := exec.LookPath(program)
		if err != nil {
			return nil, err
		}
		if strings.HasPrefix(filepath.Base(path), "pinentry") {
			return Pinentry{Program: path}, nil
		}
		return Askpass{Program: path}, nil
	}
	names := []string{"pinentry"}
	if runtime.GOOS == "darwin" {
		names = []string{"pinentry-mac", "pinentry"}
	}
	for _, name := range names {
		if path, err := exec.LookPath(name); err == nil {
			return Pinentry{Program: path}, nil
		}
	}
	if path := os.Getenv("SSH_ASKPASS"); path != "" {
		return Askpass{Program: path}, nil
	}
	return nil, errors.New("prompt: no pinentry on PATH and no SSH_ASKPASS: install one, or name it with --pinentry")
}

// Pinentry is GnuPG's pinentry, spoken to in the Assuan protocol.
type Pinentry struct {
	Program string
}

// PIN asks with GETPIN.
func (p Pinentry) PIN(ctx context.Context, r Request) ([]byte, error) {
	var pin []byte
	err := p.run(ctx, r, func(s *session) error {
		var err error
		pin, err = s.command("GETPIN")
		return err
	})
	return pin, err
}

// Confirm asks with CONFIRM.
func (p Pinentry) Confirm(ctx context.Context, r Request) (bool, error) {
	err := p.run(ctx, r, func(s *session) error {
		_, err := s.command("CONFIRM")
		return err
	})
	if errors.Is(err, ErrCanceled) {
		return false, nil
	}
	return err == nil, err
}

func (p Pinentry) run(ctx context.Context, r Request, ask func(*session) error) error {
	cmd := exec.CommandContext(ctx, p.Program)
	in, err := cmd.StdinPipe()
	if err != nil {
		return err
	}
	out, err := cmd.StdoutPipe()
	if err != nil {
		return err
	}
	if err := cmd.Start(); err != nil {
		return err
	}
	s := &session{w: in, r: bufio.NewReader(out)}
	err = s.greeting()
	for _, set := range []struct{ command, value string }{
		{"SETTITLE", r.Title}, {"SETDESC", r.Description}, {"SETPROMPT", r.Prompt}, {"SETERROR", r.Error},
	} {
		if err == nil && set.value != "" {
			_, err = s.command(set.command + " " + escape(set.value))
		}
	}
	if err == nil {
		err = ask(s)
	}
	_, _ = io.WriteString(in, "BYE\n")
	_ = in.Close()
	return errors.Join(err, ignoreExit(cmd.Wait()))
}

func ignoreExit(err error) error {
	if _, ok := errors.AsType[*exec.ExitError](err); ok {
		return nil
	}
	return err
}

// session is one Assuan conversation with a pinentry.
type session struct {
	w io.Writer
	r *bufio.Reader
}

func (s *session) greeting() error {
	_, err := s.response()
	return err
}

// command sends one command and returns the data its answer carries.
func (s *session) command(line string) ([]byte, error) {
	if _, err := io.WriteString(s.w, line+"\n"); err != nil {
		return nil, err
	}
	return s.response()
}

// response reads lines up to OK or ERR: the data of its D lines, unescaped.
func (s *session) response() ([]byte, error) {
	var data []byte
	for {
		line, err := s.r.ReadString('\n')
		if err != nil {
			clear(data)
			return nil, fmt.Errorf("prompt: the pinentry: %w", err)
		}
		line = strings.TrimSuffix(line, "\n")
		switch {
		case line == "OK" || strings.HasPrefix(line, "OK "):
			return data, nil
		case strings.HasPrefix(line, "ERR "):
			clear(data)
			if isCancel(line) {
				return nil, ErrCanceled
			}
			return nil, fmt.Errorf("prompt: the pinentry: %s", strings.TrimPrefix(line, "ERR "))
		case strings.HasPrefix(line, "D "):
			data = append(data, unescape(line[2:])...)
		}
		// S status lines, # comments and INQUIREs are passed over.
	}
}

// isCancel reports whether an ERR line is the person canceling: GnuPG's
// GPG_ERR_CANCELED, 99, or "not confirmed", 114, in the pinentry's source.
func isCancel(line string) bool {
	var code uint32
	if _, err := fmt.Sscanf(line, "ERR %d", &code); err != nil {
		return false
	}
	switch code & 0xFFFF {
	case 99, 114:
		return true
	}
	return false
}

// escape percent-escapes what an Assuan line cannot carry.
func escape(s string) string {
	var b strings.Builder
	for _, c := range []byte(s) {
		switch c {
		case '%', '\n', '\r':
			fmt.Fprintf(&b, "%%%02X", c)
		default:
			b.WriteByte(c)
		}
	}
	return b.String()
}

func unescape(s string) []byte {
	out := make([]byte, 0, len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			var c byte
			if _, err := fmt.Sscanf(s[i+1:i+3], "%02X", &c); err == nil {
				out = append(out, c)
				i += 2
				continue
			}
		}
		out = append(out, s[i])
	}
	return out
}

// Askpass is OpenSSH's SSH_ASKPASS program: run with the prompt as its
// argument, it writes what was typed; with SSH_ASKPASS_PROMPT=confirm, its
// exit status is the answer.
type Askpass struct {
	Program string
}

// PIN runs the program with the description and the prompt.
func (a Askpass) PIN(ctx context.Context, r Request) ([]byte, error) {
	cmd := exec.CommandContext(ctx, a.Program, text(r))
	out, err := cmd.Output()
	if err != nil {
		clear(out)
		if _, ok := errors.AsType[*exec.ExitError](err); ok {
			return nil, ErrCanceled
		}
		return nil, err
	}
	n := len(out)
	for n > 0 && (out[n-1] == '\n' || out[n-1] == '\r') {
		n--
	}
	pin := append([]byte(nil), out[:n]...)
	clear(out)
	return pin, nil
}

// Confirm runs the program to ask yes or no.
func (a Askpass) Confirm(ctx context.Context, r Request) (bool, error) {
	cmd := exec.CommandContext(ctx, a.Program, text(r))
	cmd.Env = append(os.Environ(), "SSH_ASKPASS_PROMPT=confirm")
	err := cmd.Run()
	if _, ok := errors.AsType[*exec.ExitError](err); ok {
		return false, nil
	}
	return err == nil, err
}

func text(r Request) string {
	parts := []string{}
	for _, s := range []string{r.Error, r.Description, r.Prompt} {
		if s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, "\n")
}
