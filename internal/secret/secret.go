// Package secret holds a PIN in memory, with memguard: sealed in an encrypted
// enclave, decrypted into locked, guarded memory only to be copied for one
// use, and dropped when it is forgotten. memguard.Purge, at exit, destroys
// the key every enclave is sealed with.
package secret

import (
	"bytes"
	"errors"
	"sync"

	"github.com/awnumar/memguard"
)

// ErrForgotten is a PIN used after it was forgotten.
var ErrForgotten = errors.New("secret: forgotten")

// PIN is a PIN kept in memory. It is safe for concurrent use.
type PIN struct {
	mu sync.Mutex
	e  *memguard.Enclave // nil once forgotten
}

// New keeps a copy of b, which the caller clears.
func New(b []byte) (*PIN, error) {
	e := memguard.NewEnclave(bytes.Clone(b)) // wipes the copy it seals
	if e == nil {
		return nil, errors.New("secret: an empty PIN")
	}
	return &PIN{e: e}, nil
}

// Copy is a copy of the PIN for one use, which the caller clears.
func (p *PIN) Copy() ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.e == nil {
		return nil, ErrForgotten
	}
	b, err := p.e.Open()
	if err != nil {
		return nil, err
	}
	defer b.Destroy()
	return bytes.Clone(b.Bytes()), nil
}

// Forget drops the PIN: what is left of it is ciphertext whose key Purge
// destroys. It may be called more than once.
func (p *PIN) Forget() {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.e = nil
}
