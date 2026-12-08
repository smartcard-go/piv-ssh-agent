package prompt

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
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

// fakePinentry answers as a pinentry does, logging the commands it was sent.
func fakePinentry(t *testing.T, getpin string) (program, log string) {
	t.Helper()
	log = filepath.Join(t.TempDir(), "log")
	program = script(t, "pinentry", `
echo "OK Pleased to meet you"
while read -r line; do
	echo "$line" >> `+log+`
	case "$line" in
	GETPIN) `+getpin+` ;;
	CONFIRM) echo "ERR 83886194 Not confirmed <Pinentry>" ;;
	BYE) echo OK; exit 0 ;;
	*) echo OK ;;
	esac
done
`)
	return program, log
}

func TestPinentryPIN(t *testing.T) {
	program, log := fakePinentry(t, `echo "D 12%2534"; echo OK`)
	pin, err := Pinentry{Program: program}.PIN(t.Context(), Request{Description: "100%\nsure", Prompt: "PIN:"})
	if err != nil {
		t.Fatal(err)
	}
	if string(pin) != "12%34" {
		t.Errorf("PIN = %q", pin)
	}
	b, _ := os.ReadFile(log)
	if !strings.Contains(string(b), "SETDESC 100%25%0Asure") || !strings.Contains(string(b), "SETPROMPT PIN:") {
		t.Errorf("sent:\n%s", b)
	}
}

func TestPinentryCanceled(t *testing.T) {
	program, _ := fakePinentry(t, `echo "ERR 83886179 Operation cancelled <Pinentry>"`)
	if _, err := (Pinentry{Program: program}).PIN(t.Context(), Request{}); !errors.Is(err, ErrCanceled) {
		t.Errorf("canceled: %v", err)
	}
	if ok, err := (Pinentry{Program: program}).Confirm(t.Context(), Request{}); ok || err != nil {
		t.Errorf("not confirmed: %v, %v", ok, err)
	}
}

func TestAskpass(t *testing.T) {
	program := script(t, "askpass", `
if [ "$SSH_ASKPASS_PROMPT" = confirm ]; then exit 1; fi
echo 654321`)
	pin, err := Askpass{Program: program}.PIN(t.Context(), Request{Prompt: "PIN:"})
	if err != nil || string(pin) != "654321" {
		t.Errorf("PIN = %q, %v", pin, err)
	}
	if ok, err := (Askpass{Program: program}).Confirm(t.Context(), Request{}); ok || err != nil {
		t.Errorf("Confirm = %v, %v", ok, err)
	}
}
