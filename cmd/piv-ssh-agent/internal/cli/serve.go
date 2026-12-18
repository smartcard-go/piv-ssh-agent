package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"

	"golang.org/x/sync/errgroup"

	"github.com/smartcard-go/piv-ssh-agent/internal/activation"
	"github.com/smartcard-go/piv-ssh-agent/internal/agent"
	"github.com/smartcard-go/piv-ssh-agent/internal/prompt"
)

// serve runs the agent on its sockets until ctx ends.
func (a *App) serve(ctx context.Context) error {
	level := slog.LevelInfo
	if a.Debug {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(a.Err, &slog.HandlerOptions{Level: level}))
	opts := agent.Options{Confirm: a.Confirm, Logger: log}

	// Preflight reader selection before opening or touching any socket file,
	// and pass the exact resolved reader via PinnedReader so Agent.Run skips
	// re-resolution and cannot race with a reader detach or index shift.
	if selector := strings.TrimSpace(a.Reader); selector != "" {
		pinned, resolved, err := agent.ResolveReader(ctx, selector)
		if err != nil {
			return err
		}
		opts.Reader = selector
		if resolved {
			opts.PinnedReader = pinned
		}
	}

	if p, err := prompt.FindWith(a.Askpass); err != nil {
		log.WarnContext(ctx, "no way to ask for a PIN: keys that want one will not sign", "err", err)
	} else {
		opts.Prompter = p
		if c, ok := p.(io.Closer); ok {
			defer func() { _ = c.Close() }()
		}
	}
	ls, err := listeners(ctx, a.Socket, log)
	if err != nil {
		return err
	}
	for _, l := range ls {
		log.InfoContext(ctx, "listening", "socket", l.Addr().String())
	}
	ag := agent.New(opts)
	defer ag.Close()

	// Following the cards and serving the sockets end together: when ctx
	// ends, or any fails.
	g, ctx := errgroup.WithContext(ctx)
	g.Go(func() error { return ag.Run(ctx) })
	g.Go(func() error {
		hup := make(chan os.Signal, 1)
		signal.Notify(hup, syscall.SIGHUP)
		defer signal.Stop(hup)
		for {
			select {
			case <-ctx.Done():
				return nil
			case <-hup:
				log.InfoContext(ctx, "reloading cards", "signal", "SIGHUP")
				ag.Reload(ctx)
			}
		}
	})
	for _, l := range ls {
		g.Go(func() error { return ag.Listen(ctx, l) })
	}
	if err := g.Wait(); !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}

// listeners are the sockets systemd opened for the agent, or else the one it
// listens on itself, named or the default, which closing removes.
func listeners(ctx context.Context, named string, log *slog.Logger) ([]net.Listener, error) {
	ls, err := activation.Listeners()
	if err != nil || len(ls) > 0 {
		if named != "" {
			log.WarnContext(ctx, "systemd opened the sockets: -a is passed over")
		}
		return ls, err
	}
	socket, err := socketPath(named)
	if err != nil {
		return nil, err
	}
	if conn, err := (&net.Dialer{}).DialContext(ctx, "unix", socket); err == nil {
		_ = conn.Close()
		return nil, fmt.Errorf("an agent already listens on %s", socket)
	}
	if fi, err := os.Lstat(socket); err == nil {
		if fi.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("%s exists and is not a Unix socket", socket)
		}
		_ = os.Remove(socket) // a stale one
	}
	l, err := listenUnix(ctx, socket)
	if err != nil {
		return nil, err
	}
	return []net.Listener{l}, nil
}

// defaultSocketPath returns the default socket path without creating any
// directories: $XDG_RUNTIME_DIR/piv-ssh-agent/agent.sock, else
// ~/.piv-ssh-agent.sock.
func defaultSocketPath() (string, error) {
	if dir := os.Getenv("XDG_RUNTIME_DIR"); dir != "" {
		return filepath.Join(dir, "piv-ssh-agent", "agent.sock"), nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", fmt.Errorf("no XDG_RUNTIME_DIR, nor a home directory: name the socket with -a: %w", err)
	}
	return filepath.Join(home, ".piv-ssh-agent.sock"), nil
}

// socketPath is the socket to listen on: the one named, or else
// $XDG_RUNTIME_DIR/piv-ssh-agent/agent.sock, or else ~/.piv-ssh-agent.sock.
// Its directory is made where it is missing.
func socketPath(named string) (string, error) {
	path := named
	if path == "" {
		var err error
		path, err = defaultSocketPath()
		if err != nil {
			return "", err
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	return path, nil
}
