// Command piv-ssh-agent is an SSH agent for the keys on PIV cards: started as
// ssh-agent is, with eval "$(piv-ssh-agent)", it offers ssh, git and anything
// else that speaks to SSH_AUTH_SOCK the keys of 9A, 9C and 9E on the cards in
// the computer's readers, asks for a card's PIN when the card arrives, and
// signs on the card.
package main

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"os/exec"
	"os/signal"
	"path/filepath"
	"runtime/debug"
	"strconv"
	"strings"
	"syscall"
	"time"

	"github.com/awnumar/memguard"
	"github.com/urfave/cli/v3"
	"golang.org/x/crypto/ssh"
	"golang.org/x/sync/errgroup"

	"github.com/smartcard-go/piv"

	"github.com/smartcard-go/piv-ssh-agent/agent"
	"github.com/smartcard-go/piv-ssh-agent/internal/prompt"
)

func main() { os.Exit(run()) }

func run() int {
	defer memguard.Purge() // the kept PINs' key, and so the PINs
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM, syscall.SIGHUP)
	defer stop()
	if err := newApp().Run(ctx, os.Args); err != nil {
		_, _ = fmt.Fprintln(os.Stderr, "piv-ssh-agent:", err)
		return 1
	}
	return 0
}

// daemonFlag is the hidden flag the background agent is started with.
const daemonFlag = "daemon"

func newApp() *cli.Command {
	return &cli.Command{
		Name:  "piv-ssh-agent",
		Usage: "an SSH agent for the keys on PIV cards",
		Description: "Start it as ssh-agent is started: eval \"$(piv-ssh-agent)\". It offers the keys of 9A, 9C and 9E " +
			"whose certificates are on the PIV cards in the readers, follows the cards as they come and go, asks for a " +
			"card's PIN as it arrives, through pinentry or SSH_ASKPASS, and keeps it until the card leaves. It connects " +
			"to a card only to sign, and resets it after.",
		Version:               version(),
		EnableShellCompletion: true,
		Flags: []cli.Flag{
			&cli.BoolFlag{Name: "foreground", Aliases: []string{"D"}, Usage: "stay in the foreground"},
			&cli.BoolFlag{Name: "debug", Aliases: []string{"d"}, Usage: "stay in the foreground, and log the cards and signatures in detail"},
			&cli.StringFlag{Name: "log", Usage: "write the log, each request with the process that sent it, to `FILE`, in the background too"},
			&cli.StringFlag{Name: "socket", Aliases: []string{"a"}, Usage: "listen on the Unix socket `PATH`"},
			&cli.BoolFlag{Name: "sh", Aliases: []string{"s"}, Usage: "write the environment as sh commands"},
			&cli.BoolFlag{Name: "csh", Aliases: []string{"c"}, Usage: "write the environment as csh commands"},
			&cli.BoolFlag{Name: "kill", Aliases: []string{"k"}, Usage: "stop the agent SSH_AGENT_PID names"},
			&cli.BoolFlag{Name: "confirm", Usage: "ask before every signature"},
			&cli.DurationFlag{Name: "pin-timeout", Usage: "forget a PIN this `DURATION` after it was entered; by default, when its card leaves"},
			&cli.StringSliceFlag{Name: "slots", Usage: "offer the keys of these `SLOT`s: 9a, 9c, 9e", Value: []string{"9a", "9c", "9e"}},
			&cli.StringFlag{Name: "reader", Aliases: []string{"r"}, Usage: "use only the readers whose `NAME`s hold this", Sources: cli.EnvVars("PIV_READER")},
			&cli.StringFlag{Name: "pinentry", Usage: "ask with this `PROGRAM`: a pinentry, or an askpass program", Sources: cli.EnvVars("PIV_PINENTRY")},
			&cli.StringFlag{Name: "certs", Usage: "offer the OpenSSH certificates, *-cert.pub, in `DIR`", Value: defaultCertDir()},
			&cli.BoolFlag{Name: daemonFlag, Hidden: true},
		},
		Commands: []*cli.Command{{
			Name:   "list",
			Usage:  "write the cards' public keys as authorized_keys lines, without an agent",
			Action: list,
		}},
		Action: start,
	}
}

func version() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok || bi.Main.Version == "" || bi.Main.Version == "(devel)" {
		return "devel"
	}
	return bi.Main.Version
}

func defaultCertDir() string {
	if dir := os.Getenv("XDG_CONFIG_HOME"); dir != "" {
		return filepath.Join(dir, "piv-ssh-agent")
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return ""
	}
	return filepath.Join(home, ".config", "piv-ssh-agent")
}

func slots(cmd *cli.Command) ([]piv.Slot, error) {
	var out []piv.Slot
	for _, name := range cmd.StringSlice("slots") {
		var s piv.Slot
		if err := s.UnmarshalText([]byte(name)); err != nil {
			return nil, err
		}
		out = append(out, s)
	}
	return out, nil
}

func options(cmd *cli.Command, log *slog.Logger) (agent.Options, error) {
	s, err := slots(cmd)
	if err != nil {
		return agent.Options{}, err
	}
	return agent.Options{
		Slots:      s,
		Reader:     cmd.String("reader"),
		Confirm:    cmd.Bool("confirm"),
		PINTimeout: cmd.Duration("pin-timeout"),
		CertDir:    cmd.String("certs"),
		Logger:     log,
	}, nil
}

func list(ctx context.Context, cmd *cli.Command) error {
	opts, err := options(cmd, slog.New(slog.DiscardHandler))
	if err != nil {
		return err
	}
	a := agent.New(opts)
	defer a.Close()
	if err := a.Scan(ctx); err != nil {
		return err
	}
	keys, err := a.List()
	if err != nil {
		return err
	}
	if len(keys) == 0 {
		return errors.New("no PIV card holds a key with a certificate in " + strings.Join(cmd.StringSlice("slots"), ", "))
	}
	for _, k := range keys {
		pub, err := ssh.ParsePublicKey(k.Blob)
		if err != nil {
			return err
		}
		line := strings.TrimSuffix(string(ssh.MarshalAuthorizedKey(pub)), "\n")
		if _, err := fmt.Fprintf(cmd.Root().Writer, "%s %s\n", line, k.Comment); err != nil {
			return err
		}
	}
	return nil
}

// csh reports whether to write the environment for csh: -c, or a SHELL of
// csh's family without -s.
func csh(cmd *cli.Command) bool {
	if cmd.Bool("sh") {
		return false
	}
	return cmd.Bool("csh") || strings.HasSuffix(os.Getenv("SHELL"), "csh")
}

// environment is what the shell evaluates, as ssh-agent writes it.
func environment(cmd *cli.Command, socket string, pid int) string {
	if csh(cmd) {
		return fmt.Sprintf("setenv SSH_AUTH_SOCK %s;\nsetenv SSH_AGENT_PID %d;\necho Agent pid %d;\n", socket, pid, pid)
	}
	return fmt.Sprintf("SSH_AUTH_SOCK=%s; export SSH_AUTH_SOCK;\nSSH_AGENT_PID=%d; export SSH_AGENT_PID;\necho Agent pid %d;\n",
		socket, pid, pid)
}

func start(ctx context.Context, cmd *cli.Command) error {
	if cmd.Bool("kill") {
		return kill(cmd)
	}
	socket, cleanup, err := socketPath(cmd.String("socket"))
	if err != nil {
		return err
	}
	if cmd.Bool("foreground") || cmd.Bool("debug") || cmd.Bool(daemonFlag) {
		defer cleanup()
		return serve(ctx, cmd, socket)
	}
	return background(ctx, cmd, socket, cleanup)
}

// socketPath is the socket to listen on, and what removes it after: the one
// named, or one in a directory of the agent's own under XDG_RUNTIME_DIR, or
// else a new one under TMPDIR, as ssh-agent makes it.
func socketPath(named string) (path string, cleanup func(), err error) {
	if named != "" {
		return named, func() {
			_ = os.Remove(named)
			_ = os.Remove(filepath.Dir(named)) // the directory made for it, where it is empty now
		}, nil
	}
	if dir := os.Getenv("XDG_RUNTIME_DIR"); dir != "" {
		dir = filepath.Join(dir, "piv-ssh-agent")
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return "", nil, err
		}
		path = filepath.Join(dir, "agent.sock")
		return path, func() { _ = os.Remove(path) }, nil
	}
	dir, err := os.MkdirTemp("", "piv-ssh-agent-")
	if err != nil {
		return "", nil, err
	}
	return filepath.Join(dir, "agent."+strconv.Itoa(os.Getpid())), func() { _ = os.RemoveAll(dir) }, nil
}

// background starts the agent again, in the foreground of a session of its
// own, waits for it to listen, and writes the environment for the shell.
func background(ctx context.Context, cmd *cli.Command, socket string, cleanup func()) error {
	exe, err := os.Executable()
	if err != nil {
		return err
	}
	args := append([]string{"--" + daemonFlag, "--socket", socket}, os.Args[1:]...)
	child := exec.Command(exe, args...) //nolint:noctx // the agent outlives this process
	child.SysProcAttr = &syscall.SysProcAttr{Setsid: true}
	if err := child.Start(); err != nil {
		cleanup()
		return err
	}
	exited := make(chan error, 1)
	go func() { exited <- child.Wait() }()
	for deadline := time.Now().Add(10 * time.Second); time.Now().Before(deadline); {
		select {
		case err := <-exited:
			cleanup()
			return fmt.Errorf("the agent stopped as it started: %w; run it with -d to see why", err)
		case <-time.After(20 * time.Millisecond):
		}
		if conn, err := (&net.Dialer{}).DialContext(ctx, "unix", socket); err == nil {
			_ = conn.Close()
			_, err := io.WriteString(cmd.Root().Writer, environment(cmd, socket, child.Process.Pid))
			return err
		}
	}
	_ = child.Process.Kill()
	cleanup()
	return errors.New("the agent did not start listening")
}

// serve runs the agent on socket until ctx ends.
func serve(ctx context.Context, cmd *cli.Command, socket string) error {
	level := slog.LevelInfo
	if cmd.Bool("debug") {
		level = slog.LevelDebug
	}
	out := cmd.Root().ErrWriter
	if cmd.Bool(daemonFlag) {
		out = io.Discard // no terminal: --log names where it goes
	}
	if path := cmd.String("log"); path != "" {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600)
		if err != nil {
			return err
		}
		defer f.Close()
		out = f
	}
	log := slog.New(slog.NewTextHandler(out, &slog.HandlerOptions{Level: level}))
	opts, err := options(cmd, log)
	if err != nil {
		return err
	}
	if opts.Prompter, err = prompt.Find(cmd.String("pinentry")); err != nil {
		log.WarnContext(ctx, "no way to ask for a PIN: keys that want one will not sign", "err", err)
	}
	if conn, err := (&net.Dialer{}).DialContext(ctx, "unix", socket); err == nil {
		_ = conn.Close()
		return fmt.Errorf("an agent already listens on %s", socket)
	}
	_ = os.Remove(socket) // a stale one
	l, err := (&net.ListenConfig{}).Listen(ctx, "unix", socket)
	if err != nil {
		return err
	}
	if err := os.Chmod(socket, 0o600); err != nil {
		_ = l.Close()
		return err
	}
	if !cmd.Bool(daemonFlag) {
		_, _ = io.WriteString(cmd.Root().Writer, environment(cmd, socket, os.Getpid()))
	}
	a := agent.New(opts)
	defer a.Close()
	// Following the cards and serving the socket end together: when ctx
	// ends, or either fails.
	g, ctx := errgroup.WithContext(ctx)
	g.Go(func() error { return a.Run(ctx) })
	g.Go(func() error { return a.Listen(ctx, l) })
	if err := g.Wait(); !errors.Is(err, context.Canceled) {
		return err
	}
	return nil
}

// kill stops the agent SSH_AGENT_PID names, and writes what unsets the
// environment.
func kill(cmd *cli.Command) error {
	pid, err := strconv.Atoi(os.Getenv("SSH_AGENT_PID"))
	if err != nil || pid <= 0 {
		return errors.New("SSH_AGENT_PID names no agent")
	}
	if err := syscall.Kill(pid, syscall.SIGTERM); err != nil {
		return fmt.Errorf("stopping agent pid %d: %w", pid, err)
	}
	out := "unset SSH_AUTH_SOCK;\nunset SSH_AGENT_PID;\n"
	if csh(cmd) {
		out = "unsetenv SSH_AUTH_SOCK;\nunsetenv SSH_AGENT_PID;\n"
	}
	_, err = fmt.Fprintf(cmd.Root().Writer, "%secho Agent pid %d killed;\n", out, pid)
	return err
}
