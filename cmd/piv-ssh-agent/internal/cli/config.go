package cli

import (
	"io"
	"os"
	"strconv"

	clikitcfg "github.com/smartcard-go/clikit/config"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/spf13/cobra"
)

// ResolvedConfigJSON is the non-secret configuration summary printed by
// `piv-ssh-agent config show`.
type ResolvedConfigJSON struct {
	ConfigFile string `json:"config_file,omitempty"`
	Reader     string `json:"reader,omitempty"`
	Socket     string `json:"socket,omitempty"`
	Debug      bool   `json:"debug"`
	Confirm    bool   `json:"confirm"`
}

func (a *App) loadConfig(cmd *cobra.Command) error {
	cfgFile := a.ConfigFile
	if cfgFile == "" && !cmd.Flags().Changed("config") {
		cfgFile = os.Getenv("PIV_SSH_AGENT_CONFIG")
	}
	v, usedFile, err := clikitcfg.Load(cmd, clikitcfg.Options{
		AppName:       "piv-ssh-agent",
		EnvPrefix:     "PIV_SSH_AGENT",
		ConfigFile:    cfgFile,
		ForbiddenKeys: clikitcfg.DefaultForbiddenSecretKeys,
	})
	if err != nil {
		return err
	}
	a.ConfigUsed = usedFile

	a.Reader = v.GetString("reader")
	if !cmd.Flags().Changed("reader") && os.Getenv("PIV_SSH_AGENT_READER") == "" {
		if pivReader := os.Getenv("PIV_READER"); pivReader != "" {
			a.Reader = pivReader
		}
	}
	a.Socket = v.GetString("socket")
	a.Debug = v.GetBool("debug")
	a.Confirm = v.GetBool("confirm")
	return nil
}

func (a *App) configCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "inspect resolved CLI configuration (flags, environment, and config file)",
	}
	var asJSON bool
	show := &cobra.Command{
		Use:   "show",
		Short: "show active config file and resolved non-secret settings",
		Args:  cobra.NoArgs,
		RunE: func(*cobra.Command, []string) error {
			out := ResolvedConfigJSON{
				ConfigFile: a.ConfigUsed,
				Reader:     a.Reader,
				Socket:     a.Socket,
				Debug:      a.Debug,
				Confirm:    a.Confirm,
			}
			return a.report(asJSON, &out, func(w io.Writer) error {
				s := sheet.New(w)
				cfgFile := out.ConfigFile
				if cfgFile == "" {
					cfgFile = "(none)"
				}
				readerVal := out.Reader
				if readerVal == "" {
					readerVal = "(all)"
				}
				socketVal := out.Socket
				if socketVal == "" {
					if def, err := defaultSocketPath(); err == nil {
						socketVal = def
					} else {
						socketVal = "(default)"
					}
				}
				s.Row("Config file", cfgFile)
				s.Row("Reader", readerVal)
				s.Row("Socket", socketVal)
				s.Row("Debug", strconv.FormatBool(out.Debug))
				s.Row("Confirm", strconv.FormatBool(out.Confirm))
				return s.Flush()
			})
		},
	}
	show.Flags().BoolVar(&asJSON, "json", false, "write configuration as JSON")
	cmd.AddCommand(show)
	return cmd
}
