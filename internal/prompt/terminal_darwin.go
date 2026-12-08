package prompt

import "golang.org/x/sys/unix"

// The terminal's settings are read with getTermios, set with setTermios, and
// set with what was typed and not yet read discarded, TCSAFLUSH, with
// setTermiosFlush.
const (
	getTermios      = unix.TIOCGETA
	setTermios      = unix.TIOCSETA
	setTermiosFlush = unix.TIOCSETAF
)
