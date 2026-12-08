package prompt

import (
	"bytes"
	"context"
	"errors"
	"io"
	"sync"
	"testing"
	"time"
)

// person sits at a fake terminal: each question written to it, which ends in
// a space, it answers with the next of its answers, as typed after the
// question shows. The answer eof closes its input, as Ctrl-D does.
type person struct {
	mu      sync.Mutex
	shown   bytes.Buffer
	typing  *io.PipeWriter
	answers []string
}

const eof = "\x04"

func (p *person) Write(b []byte) (int, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.shown.Write(b)
	if bytes.HasSuffix(b, []byte(" ")) && len(p.answers) > 0 {
		a := p.answers[0]
		p.answers = p.answers[1:]
		go func() {
			if a == eof {
				_ = p.typing.Close()
				return
			}
			_, _ = io.WriteString(p.typing, a)
		}()
	}
	return len(b), nil
}

func (p *person) screen() string {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.shown.String()
}

// terminal is a Terminal that p answers, with no descriptor: no echo to turn
// off, no input queue to flush.
func terminal(t *testing.T, answers ...string) (*Terminal, *person, *io.PipeWriter) {
	t.Helper()
	r, w := io.Pipe()
	t.Cleanup(func() { _ = w.Close() })
	p := &person{typing: w, answers: answers}
	return newTerminal(r, p, -1), p, w
}

func TestTerminalPIN(t *testing.T) {
	tty, p, _ := terminal(t, "123456\r\n")
	pin, err := tty.PIN(t.Context(), Request{Error: "Wrong PIN.", Description: "Enter the PIN.", Prompt: "PIN:"})
	if err != nil || string(pin) != "123456" {
		t.Errorf("PIN = %q, %v", pin, err)
	}
	if want := "\nWrong PIN.\nEnter the PIN.\nPIN: \n"; p.screen() != want {
		t.Errorf("wrote %q, want %q", p.screen(), want)
	}
}

func TestTerminalEmptyPINOrEOFCancels(t *testing.T) {
	for _, answer := range []string{"\n", eof} {
		tty, _, _ := terminal(t, answer)
		if _, err := tty.PIN(t.Context(), Request{Prompt: "PIN:"}); !errors.Is(err, ErrCanceled) {
			t.Errorf("PIN answered %q: %v", answer, err)
		}
	}
}

// What is typed before a question, an Enter pressed between prompts, does
// not answer it.
func TestTerminalDropsTypeAhead(t *testing.T) {
	tty, _, typing := terminal(t, "123456\n")
	// The Enter the reading goroutine holds; on a terminal, the rest stays
	// in its input queue, which the question flushes.
	if _, err := io.WriteString(typing, "\n"); err != nil {
		t.Fatal(err)
	}
	time.Sleep(20 * time.Millisecond) // for the reading goroutine to hold the line
	pin, err := tty.PIN(t.Context(), Request{Prompt: "PIN:"})
	if err != nil || string(pin) != "123456" {
		t.Errorf("PIN after type-ahead = %q, %v", pin, err)
	}
}

func TestTerminalConfirm(t *testing.T) {
	for answer, want := range map[string]bool{"y\n": true, "YES\n": true, " yes \r\n": true, "\n": false, "n\n": false, "no\n": false, "sure\n": false, eof: false} {
		tty, p, _ := terminal(t, answer)
		ok, err := tty.Confirm(t.Context(), Request{Description: "Allow?"})
		if ok != want || err != nil {
			t.Errorf("Confirm answered %q = %v, %v; want %v", answer, ok, err, want)
		}
		if p.screen() != "\nAllow? [y/N] " {
			t.Errorf("asked %q", p.screen())
		}
	}
}

// A question nobody answers ends with its context, as at the agent's
// shutdown or as its card leaves, and leaves no read behind: the next
// question gets the next answer.
func TestTerminalEndsWithTheContext(t *testing.T) {
	tty, p, _ := terminal(t)
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := tty.PIN(ctx, Request{Prompt: "PIN:"}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("PIN unanswered: %v", err)
	}
	p.mu.Lock()
	p.answers = []string{"654321\n"}
	p.mu.Unlock()
	if pin, err := tty.PIN(t.Context(), Request{Prompt: "PIN:"}); err != nil || string(pin) != "654321" {
		t.Errorf("the next PIN = %q, %v", pin, err)
	}
}
