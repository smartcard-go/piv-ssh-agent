// Package prompt asks the person at the computer for a PIN, or to allow a
// signature: through an SSH_ASKPASS program, spoken to as OpenSSH's ssh-agent
// speaks to it, or at the agent's terminal. An askpass program's question is
// its argument; a PIN is what it writes; a confirmation is asked with
// SSH_ASKPASS_PROMPT=confirm, and allowed where it exits 0 writing "yes" or
// nothing.
package prompt

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"time"
)

// ErrCanceled is a prompt the person dismissed.
var ErrCanceled = errors.New("prompt: canceled")

// Request is what a prompt shows.
type Request struct {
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

// openTerminal is OpenTerminal; tests replace it.
var openTerminal = func() (Prompter, error) { return OpenTerminal() }

// Find is how to ask: SMARTCARD_ASKPASS or SSH_ASKPASS; else the agent's
// terminal, where it runs in one; else smartcard-askpass or ssh-askpass on PATH.
func Find() (Prompter, error) {
	return FindWith("")
}

// FindWith resolves an askpass program with precedence: explicit (flag/config),
// SMARTCARD_ASKPASS, SSH_ASKPASS, the controlling terminal, smartcard-askpass
// on PATH, and finally ssh-askpass on PATH.
func FindWith(explicit string) (Prompter, error) {
	for _, program := range []string{
		strings.TrimSpace(explicit),
		strings.TrimSpace(os.Getenv("SMARTCARD_ASKPASS")),
		strings.TrimSpace(os.Getenv("SSH_ASKPASS")),
	} {
		if program != "" {
			return askpass(program)
		}
	}
	if t, err := openTerminal(); err == nil {
		return t, nil
	}
	if p, err := askpass("smartcard-askpass"); err == nil {
		return p, nil
	}
	p, err := askpass("ssh-askpass")
	if err != nil {
		return nil, fmt.Errorf("%w: set --askpass, SMARTCARD_ASKPASS, SSH_ASKPASS, run the agent in a terminal, or put smartcard-askpass/ssh-askpass on PATH", err)
	}
	return p, nil
}

func askpass(program string) (Prompter, error) {
	path, err := exec.LookPath(program)
	if err != nil {
		return nil, fmt.Errorf("prompt: no askpass program %q: %w", program, err)
	}
	return Askpass{Program: path}, nil
}

// Askpass is an SSH_ASKPASS program.
type Askpass struct {
	Program string
}

// PIN runs the program with the question as its argument, and
// SSH_ASKPASS_PROMPT unset, and is the first line it writes. A program that
// exits other than 0, or writes nothing, was canceled.
func (a Askpass) PIN(ctx context.Context, r Request) ([]byte, error) {
	out, err := a.run(ctx, r, "")
	if err != nil {
		return nil, err
	}
	defer clear(out)
	if len(firstLine(out)) == 0 {
		return nil, ErrCanceled // as an empty line at the terminal
	}
	return bytes.Clone(firstLine(out)), nil
}

// Confirm runs the program with SSH_ASKPASS_PROMPT=confirm: the answer is
// yes where it exits 0 writing "yes", in any case, or nothing, as OpenSSH's
// ask_permission takes it.
func (a Askpass) Confirm(ctx context.Context, r Request) (bool, error) {
	out, err := a.run(ctx, r, "confirm")
	if errors.Is(err, ErrCanceled) {
		return false, nil
	}
	if err != nil {
		return false, err
	}
	answer := string(firstLine(out))
	return answer == "" || strings.EqualFold(answer, "yes"), nil
}

// closeGrace is how long a program asked to close, as its question ends, has
// before it is killed.
const closeGrace = 2 * time.Second

// run runs the program for r, with SSH_ASKPASS_PROMPT set to hint where it is
// not empty, and is what it wrote. Where ctx ends first, as at the agent's
// shutdown or as the card leaves, the program is asked to close, with
// SIGTERM, then killed, and the error is ctx's.
func (a Askpass) run(ctx context.Context, r Request, hint string) ([]byte, error) {
	cmd := exec.CommandContext(ctx, a.Program, text(r))
	cmd.Env = environ(hint)
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	cmd.WaitDelay = closeGrace
	out, err := cmd.Output()
	if err != nil {
		clear(out)
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		if _, ok := errors.AsType[*exec.ExitError](err); ok {
			return nil, ErrCanceled
		}
		return nil, err
	}
	return out, nil
}

// environ is the agent's environment, with SSH_ASKPASS_PROMPT set to hint, or
// unset where hint is empty.
func environ(hint string) []string {
	env := make([]string, 0, len(os.Environ())+1)
	for _, kv := range os.Environ() {
		if !strings.HasPrefix(kv, "SSH_ASKPASS_PROMPT=") {
			env = append(env, kv)
		}
	}
	if hint != "" {
		env = append(env, "SSH_ASKPASS_PROMPT="+hint)
	}
	return env
}

// firstLine is out up to its first CR or LF, as OpenSSH reads an answer.
func firstLine(out []byte) []byte {
	if i := bytes.IndexAny(out, "\r\n"); i >= 0 {
		return out[:i]
	}
	return out
}

// text is the question: why it is asked again, what is asked, and the
// entry's label, a line each.
func text(r Request) string {
	parts := []string{}
	for _, s := range []string{r.Error, r.Description, r.Prompt} {
		if s != "" {
			parts = append(parts, s)
		}
	}
	return strings.Join(parts, "\n")
}
