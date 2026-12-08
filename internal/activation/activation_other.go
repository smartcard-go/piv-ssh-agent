//go:build !linux

package activation

import "net"

// listeners are none: only systemd passes the agent its sockets.
func listeners() ([]net.Listener, error) { return nil, nil }
