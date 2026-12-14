//go:build !linux && !darwin

package prompt

import "errors"

var errTerminalUnsupported = errors.New("prompt: controlling terminal unsupported on this platform")

// OpenTerminal is unsupported on this platform.
func OpenTerminal() (*Terminal, error) {
	return nil, errTerminalUnsupported
}

func settleTermios(_ int, _ bool) (func(), error) {
	return func() {}, nil
}
