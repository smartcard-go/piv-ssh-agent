//go:build unix

package secret

import (
	"errors"
	"testing"
)

func TestPIN(t *testing.T) {
	in := []byte("123456")
	p, err := New(in)
	if err != nil {
		t.Fatal(err)
	}
	clear(in)
	got, err := p.Copy()
	if err != nil || string(got) != "123456" {
		t.Fatalf("Copy = %q, %v", got, err)
	}
	p.Forget()
	p.Forget()
	if _, err := p.Copy(); !errors.Is(err, ErrForgotten) {
		t.Errorf("after Forget: %v", err)
	}
}
