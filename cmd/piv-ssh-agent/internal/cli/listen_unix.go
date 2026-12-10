//go:build unix

package cli

import (
	"context"
	"net"
	"os"
	"syscall"
)

func listenUnix(ctx context.Context, socket string) (net.Listener, error) {
	oldMask := syscall.Umask(0o177)
	l, err := (&net.ListenConfig{}).Listen(ctx, "unix", socket)
	syscall.Umask(oldMask)
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(socket, 0o600); err != nil {
		_ = l.Close()
		return nil, err
	}
	return l, nil
}
