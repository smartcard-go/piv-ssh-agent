package prompt

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// script writes an executable shell script and returns its path.
func script(t *testing.T, name, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte("#!/bin/sh\n"+body), 0o700); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestAskpassPIN(t *testing.T) {
	t.Setenv("SSH_ASKPASS_PROMPT", "confirm") // left over in the agent's environment: not passed on
	got := filepath.Join(t.TempDir(), "question")
	program := script(t, "askpass", `
printf '%s' "$1" > `+got+`
if [ -n "$SSH_ASKPASS_PROMPT" ]; then exit 1; fi
printf '654321\r\nmore\n'`)
	pin, err := Askpass{Program: program}.PIN(t.Context(), Request{Error: "Wrong PIN.", Description: "Enter the PIN.", Prompt: "PIN:"})
	if err != nil || string(pin) != "654321" {
		t.Errorf("PIN = %q, %v", pin, err)
	}
	if b, _ := os.ReadFile(got); string(b) != "Wrong PIN.\nEnter the PIN.\nPIN:" {
		t.Errorf("asked %q", b)
	}
}

func TestAskpassCanceled(t *testing.T) {
	program := script(t, "askpass", `exit 1`)
	if _, err := (Askpass{Program: program}).PIN(t.Context(), Request{}); !errors.Is(err, ErrCanceled) {
		t.Errorf("PIN of a canceled prompt: %v", err)
	}
	if ok, err := (Askpass{Program: program}).Confirm(t.Context(), Request{}); ok || err != nil {
		t.Errorf("Confirm of a canceled prompt = %v, %v", ok, err)
	}
}

// A confirmation is yes only where the program exits 0 writing "yes" or
// nothing: one that writes "no" and exits 0, as many do, refused.
func TestAskpassConfirm(t *testing.T) {
	for answer, want := range map[string]bool{"yes": true, "YES": true, "": true, "no": false, "maybe": false} {
		program := script(t, "askpass", `
if [ "$SSH_ASKPASS_PROMPT" != confirm ]; then exit 1; fi
echo '`+answer+`'`)
		if ok, err := (Askpass{Program: program}).Confirm(t.Context(), Request{}); ok != want || err != nil {
			t.Errorf("Confirm answered %q = %v, %v; want %v", answer, ok, err, want)
		}
	}
}

func TestFind(t *testing.T) {
	tty := &Terminal{}
	withTerminal := func() (Prompter, error) { return tty, nil }
	noTerminal := func() (Prompter, error) { return nil, errors.New("no terminal") }
	defer func(f func() (Prompter, error)) { openTerminal = f }(openTerminal)

	// SSH_ASKPASS first, even in a terminal.
	program := script(t, "my-askpass", `exit 0`)
	t.Setenv("SSH_ASKPASS", program)
	openTerminal = withTerminal
	if p, err := Find(); err != nil || p != Prompter(Askpass{Program: program}) {
		t.Errorf("Find with SSH_ASKPASS = %+v, %v", p, err)
	}

	// Else the terminal, ahead of ssh-askpass on PATH.
	t.Setenv("SSH_ASKPASS", "")
	if err := os.Rename(program, filepath.Join(filepath.Dir(program), "ssh-askpass")); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", filepath.Dir(program))
	if p, err := Find(); err != nil || p != Prompter(tty) {
		t.Errorf("Find in a terminal = %+v, %v", p, err)
	}

	// Else ssh-askpass on PATH.
	openTerminal = noTerminal
	if p, err := Find(); err != nil || filepath.Base(p.(Askpass).Program) != "ssh-askpass" {
		t.Errorf("Find of ssh-askpass on PATH = %+v, %v", p, err)
	}

	// Else nothing.
	t.Setenv("PATH", t.TempDir())
	if p, err := Find(); err == nil || p != nil {
		t.Errorf("Find with no way to ask = %+v, %v", p, err)
	}
}
