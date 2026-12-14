//go:build !unix

package cli

import (
	"context"
	"errors"
	"net"
)

var errUnixSocketsUnsupported = errors.New("unix domain sockets are not supported on this platform")

func listenUnix(_ context.Context, _ string) (net.Listener, error) {
	return nil, errUnixSocketsUnsupported
}
