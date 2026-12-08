//go:build unix

// Package secret holds a PIN in memory the agent keeps it in alone: a page of
// its own, locked so that it is not swapped to disk, read only to be copied for
// one use, and cleared and unmapped when it is forgotten.
package secret

import (
	"errors"
	"sync"

	"golang.org/x/sys/unix"
)

// ErrForgotten is a PIN used after it was forgotten.
var ErrForgotten = errors.New("secret: forgotten")

// PIN is a PIN kept in memory. It is safe for concurrent use.
type PIN struct {
	mu   sync.Mutex
	page []byte // the mapped page; nil once forgotten
	n    int    // the PIN's length, at the page's start
}

// New keeps a copy of b, which the caller clears. Where the page cannot be
// locked, as where RLIMIT_MEMLOCK allows none, it is kept unlocked.
func New(b []byte) (*PIN, error) {
	size := unix.Getpagesize()
	if len(b) > size {
		return nil, errors.New("secret: longer than a page")
	}
	page, err := unix.Mmap(-1, 0, size, unix.PROT_READ|unix.PROT_WRITE, unix.MAP_ANON|unix.MAP_PRIVATE)
	if err != nil {
		return nil, err
	}
	_ = unix.Mlock(page) // best effort: a page left unlocked may be swapped
	copy(page, b)
	return &PIN{page: page, n: len(b)}, nil
}

// Copy is a copy of the PIN for one use, which the caller clears.
func (p *PIN) Copy() ([]byte, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.page == nil {
		return nil, ErrForgotten
	}
	return append([]byte(nil), p.page[:p.n]...), nil
}

// Forget clears the PIN and gives its page back. It may be called more than
// once.
func (p *PIN) Forget() {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.page == nil {
		return
	}
	clear(p.page)
	_ = unix.Munlock(p.page)
	_ = unix.Munmap(p.page)
	p.page = nil
}
