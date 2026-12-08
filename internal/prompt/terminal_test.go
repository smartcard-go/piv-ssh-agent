package prompt

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"io"
	"strings"
	"testing"
	"time"
)

// newTerminal is a Terminal reading in and writing out, with no descriptor:
// a PIN is read as a line.
func newTerminal(in io.Reader, out io.Writer) *Terminal {
	rw := struct {
		io.Reader
		io.Writer
	}{in, out}
	return &Terminal{rw: rw, fd: -1, r: bufio.NewReader(rw)}
}

func TestTerminalPIN(t *testing.T) {
	var out bytes.Buffer
	tty := newTerminal(strings.NewReader("123456\r\n"), &out)
	pin, err := tty.PIN(t.Context(), Request{Error: "Wrong PIN.", Description: "Enter the PIN.", Prompt: "PIN:"})
	if err != nil || string(pin) != "123456" {
		t.Errorf("PIN = %q, %v", pin, err)
	}
	if want := "\nWrong PIN.\nEnter the PIN.\nPIN: \n"; out.String() != want {
		t.Errorf("wrote %q, want %q", out.String(), want)
	}
}

func TestTerminalEmptyPINCancels(t *testing.T) {
	tty := newTerminal(strings.NewReader("\n"), io.Discard)
	if _, err := tty.PIN(t.Context(), Request{Prompt: "PIN:"}); !errors.Is(err, ErrCanceled) {
		t.Errorf("an empty PIN: %v", err)
	}
}

func TestTerminalConfirm(t *testing.T) {
	for answer, want := range map[string]bool{"y\n": true, "YES\n": true, " yes \r\n": true, "\n": false, "n\n": false, "no\n": false, "sure\n": false} {
		var out bytes.Buffer
		ok, err := newTerminal(strings.NewReader(answer), &out).Confirm(t.Context(), Request{Description: "Allow?"})
		if ok != want || err != nil {
			t.Errorf("Confirm answered %q = %v, %v; want %v", answer, ok, err, want)
		}
		if out.String() != "\nAllow? [y/N] " {
			t.Errorf("asked %q", out.String())
		}
	}
}

// A question nobody answers ends with its context, as at the agent's
// shutdown.
func TestTerminalEndsWithTheContext(t *testing.T) {
	r, w := io.Pipe()
	defer w.Close()
	ctx, cancel := context.WithTimeout(t.Context(), 50*time.Millisecond)
	defer cancel()
	if _, err := newTerminal(r, io.Discard).PIN(ctx, Request{Prompt: "PIN:"}); !errors.Is(err, context.DeadlineExceeded) {
		t.Errorf("PIN unanswered: %v", err)
	}
}
