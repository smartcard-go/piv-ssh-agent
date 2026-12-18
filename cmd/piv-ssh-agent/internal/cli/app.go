// Package cli implements the piv-ssh-agent command-line interface using Cobra
// and clikit. Every command is bound to an *App instance with no mutable
// package-level state so tests run cleanly in isolation.
package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"os/signal"
	"runtime/debug"
	"syscall"

	"github.com/smartcard-go/clikit/clierr"
	"github.com/smartcard-go/clikit/cobrax"
	"github.com/smartcard-go/pcsc"
	"github.com/spf13/cobra"
)

// App holds the CLI's injectable I/O streams and resolved global flag values.
type App struct {
	In  io.Reader
	Out io.Writer
	Err io.Writer

	// Global flags bound via Cobra PersistentFlags.
	ConfigFile string
	ConfigUsed string
	Reader     string
	Socket     string
	Askpass    string
	Debug      bool
	Confirm    bool
}

// New returns an App configured for standard OS streams.
func New() *App {
	return &App{
		In:  os.Stdin,
		Out: os.Stdout,
		Err: os.Stderr,
	}
}

// Main runs the piv-ssh-agent CLI with args, handles termination signals,
// prints errors, and returns the process exit code.
func Main(args []string) int {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	return New().Run(ctx, args)
}

// Run executes args under ctx, prints any user-facing error to a.Err, and
// returns the process exit code.
func (a *App) Run(ctx context.Context, args []string) int {
	err := a.Execute(ctx, args)
	if err == nil {
		return clierr.ExitOK
	}
	code := clierr.ExitCode(err, pivAgentClassifier)
	if code != clierr.ExitInterrupted {
		if reason := clierr.Reason(err); reason != "" {
			_, _ = fmt.Fprintln(a.Err, "piv-ssh-agent:", reason)
		}
	}
	return code
}

// Execute builds a fresh Cobra command tree for a and runs args.
func (a *App) Execute(ctx context.Context, args []string) error {
	return cobrax.Execute(ctx, a.NewRootCmd(), args, a.Err) //nolint:contextcheck // Cobra binds ctx via ExecuteContext
}

// NewRootCmd constructs a fresh Cobra command tree bound to a.
func (a *App) NewRootCmd() *cobra.Command {
	a.ConfigFile = ""
	a.ConfigUsed = ""
	a.Reader = ""
	a.Socket = ""
	a.Debug = false
	a.Confirm = false

	root := &cobra.Command{
		Use:           "piv-ssh-agent",
		Short:         "SSH agent for the keys on PIV cards",
		Long:          about,
		Args:          cobra.NoArgs,
		Version:       version(),
		SilenceUsage:  true,
		SilenceErrors: true,
		PersistentPreRunE: func(cmd *cobra.Command, _ []string) error {
			switch cmd.Name() {
			case cobra.ShellCompRequestCmd, cobra.ShellCompNoDescRequestCmd, "completion", "help":
				return nil
			}
			if p := cmd.Parent(); p != nil && p.Name() == "completion" {
				return nil
			}
			return a.loadConfig(cmd)
		},
		RunE: func(cmd *cobra.Command, _ []string) error {
			return a.serve(cmd.Context())
		},
	}
	root.SetIn(a.In)
	root.SetOut(a.Out)
	root.SetErr(a.Err)
	root.SetVersionTemplate("piv-ssh-agent {{.Version}}\n")

	pf := root.PersistentFlags()
	pf.StringVar(&a.ConfigFile, "config", "", "path to YAML, TOML, or JSON config file (default: ~/.config/piv-ssh-agent/config.*; env PIV_SSH_AGENT_CONFIG)")
	pf.StringVarP(&a.Reader, "reader", "r", "", "pin the agent to one PC/SC reader: exact name, 0-based index, or unique substring (env PIV_SSH_AGENT_READER, PIV_READER)")
	pf.StringVarP(&a.Socket, "socket", "a", "", "listen on Unix socket path (default: $XDG_RUNTIME_DIR/piv-ssh-agent/agent.sock, else ~/.piv-ssh-agent.sock; env PIV_SSH_AGENT_SOCKET)")
	pf.StringVar(&a.Askpass, "askpass", "", "SSH_ASKPASS-compatible program for PIN and confirm prompts (env PIV_SSH_AGENT_ASKPASS, SMARTCARD_ASKPASS, SSH_ASKPASS)")
	pf.BoolVarP(&a.Debug, "debug", "d", false, "log the cards and signatures in detail (env PIV_SSH_AGENT_DEBUG)")
	pf.BoolVar(&a.Confirm, "confirm", false, "ask before every signature (env PIV_SSH_AGENT_CONFIRM)")

	root.AddCommand(
		a.readersCmd(),
		a.configCmd(),
	)

	cobrax.RegisterFlagCompletions(root, map[string]cobrax.CompletionFunc{
		"config": cobrax.CompleteFileExts("yaml", "yml", "toml", "json"),
		"reader": cobrax.CompleteReaders(readerNames),
		"socket": cobrax.CompleteFileExts("sock"),
	})
	cobrax.ApplyNoFileCompletions(root)
	cobrax.AttachExamples(root, examples)
	return root
}

func pivAgentClassifier(err error) (int, bool) {
	if errors.Is(err, pcsc.ErrNoReadersAvailable) || errors.Is(err, pcsc.ErrNoSmartcard) {
		return clierr.ExitNoCard, true
	}
	return 0, false
}

func version() string {
	bi, ok := debug.ReadBuildInfo()
	if !ok || bi.Main.Version == "" || bi.Main.Version == "(devel)" {
		return "devel"
	}
	return bi.Main.Version
}
