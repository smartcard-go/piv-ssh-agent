//go:build !linux && !darwin

package peer

import "errors"

var errUnsupported = errors.New("peer: credentials unsupported on this platform")

func peerCred(_ int) (pid, uid int, hasUID bool, err error) {
	return 0, 0, false, errUnsupported
}

func name(_ int) string {
	return ""
}
