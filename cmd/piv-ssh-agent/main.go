// Command piv-ssh-agent is an SSH agent for the keys on PIV cards: it offers
// ssh, git and anything else that speaks to SSH_AUTH_SOCK the keys of 9A, 9C
// and 9E on the cards in the computer's readers, asks for a card's PIN when
// the card arrives, and signs on the card. It runs in the foreground, under
// systemd, launchd or a terminal.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"syscall"

	"github.com/awnumar/memguard"
	"golang.org/x/sync/errgroup"

	"github.com/smartcard-go/piv-ssh-agent/internal/activation"
	"github.com/smartcard-go/piv-ssh-agent/internal/agent"
	"github.com/smartcard-go/piv-ssh-agent/internal/prompt"
)

const about = `piv-ssh-agent is an SSH agent for the keys on PIV cards. It listens on a
Unix socket, to be named in SSH_AUTH_SOCK, and runs in the foreground, under
systemd, launchd or a terminal. It offers the keys of 9A, 9C and 9E whose
certificates are on the PIV cards in the readers, follows the cards as they
come and go, asks for a card's PIN as it arrives, through SSH_ASKPASS or
else at its terminal, and keeps it until the card leaves. It connects to a
card only to sign, and resets it after.`

func main() { os.Exit(run(os.Args[1:], os.Stdout, os.Stderr)) }

func run(args []string, stdout, stderr io.Writer) int {
	defer memguard.Purge() // the kept PINs' key, and so the PINs
	c, err := parse(args, stderr)
	switch {
	case errors.Is(err, flag.ErrHelp):
		return 0
	case err != nil:
		return 2 // parse has said why
	case c.version:
		_, _ = fmt.Fprintln(stdout, "piv-ssh-agent", version())
		return 0
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	if err := serve(ctx, c, stderr); err != nil {
		_, _ = fmt.Fprintln(stderr, "piv-ssh-agent:", err)
		return 1
	}
	return 0
}

// config is what the command line asks for.
type config struct {
	socket  string // the socket to listen on; empty for the default
	debug   bool   // log in detail
	confirm bool   // ask before every signature
	version bool   // write the version, and do nothing else
}

// parse reads the command line, writing to out what is wrong with it, or the
// usage where it asks for help.
func parse(args []string, out io.Writer) (config, error) {
	var c config
	fs := flag.NewFlagSet("piv-ssh-agent", flag.ContinueOnError)
	fs.SetOutput(out)
	fs.Usage = func() {
		_, _ = fmt.Fprintf(out, "usage: piv-ssh-agent [-a socket] [-d] [-confirm]\n\n%s\n\n", about)
		fs.PrintDefaults()
	}
	fs.StringVar(&c.socket, "a", "", "listen on the Unix socket `path`: by default $XDG_RUNTIME_DIR/piv-ssh-agent/agent.sock, else ~/.piv-ssh-agent.sock")
	fs.StringVar(&c.socket, "socket", "", "the same as -a")
	fs.BoolVar(&c.debug, "d", false, "log the cards and signatures in detail")
	fs.BoolVar(&c.debug, "debug", false, "the same as -d")
	fs.BoolVar(&c.confirm, "confirm", false, "ask before every signature")
	fs.BoolVar(&c.version, "version", false, "write the version")
	if err := fs.Parse(args); err != nil {
		return c, err
	}
	if fs.NArg() > 0 {
		err := fmt.Errorf("piv-ssh-agent takes no arguments: %q", fs.Arg(0))
		_, _ = fmt.Fprintln(out, err)
		return c, err
	}
	return c, nil
}

func version() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok || bi.Main.Version == "" || bi.Main.Version == "(devel)" {
		return "devel"
	}
	return bi.Main.Version
}

// serve runs the agent on its sockets until ctx ends.
func serve(ctx context.Context, c config, stderr io.Writer) error {
	level := slog.LevelInfo
	if c.debug {
		level = slog.LevelDebug
	}
	log := slog.New(slog.NewTextHandler(stderr, &slog.HandlerOptions{Level: level}))
	opts := agent.Options{Confirm: c.confirm, Logger: log}
	if p, err := prompt.Find(); err != nil {
		log.WarnContext(ctx, "no way to ask for a PIN: keys that want one will not sign", "err", err)
	} else {
		opts.Prompter = p
		if c, ok := p.(io.Closer); ok {
			defer func() { _ = c.Close() }()
		}
	}
	ls, err := listeners(ctx, c.socket, log)
	if err != nil {
		return err
	}
	for _, l := range ls {
		log.InfoContext(ctx, "listening", "socket", l.Addr().String())
	}
	a := agent.New(opts)
	defer a.Close()
	// Following the cards and serving the sockets end together: when ctx
	// ends, or any fails.
	g, ctx := errgroup.WithContext(ctx)
	g.Go(func() error { return a.Run(ctx) })
	for _, l := range ls {
		g.Go(func() error { return a.Listen(ctx, l) })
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
	return []net.Listener{l}, nil
}

// socketPath is the socket to listen on: the one named, or else
// $XDG_RUNTIME_DIR/piv-ssh-agent/agent.sock, or else ~/.piv-ssh-agent.sock.
// Its directory is made where it is missing.
func socketPath(named string) (string, error) {
	path := named
	if path == "" {
		if dir := os.Getenv("XDG_RUNTIME_DIR"); dir != "" {
			path = filepath.Join(dir, "piv-ssh-agent", "agent.sock")
		} else {
			home, err := os.UserHomeDir()
			if err != nil {
				return "", fmt.Errorf("no XDG_RUNTIME_DIR, nor a home directory: name the socket with -a: %w", err)
			}
			path = filepath.Join(home, ".piv-ssh-agent.sock")
		}
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return "", err
	}
	return path, nil
}
