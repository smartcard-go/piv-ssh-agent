package cli

import (
	"os"
	"strconv"

	clikitcfg "github.com/smartcard-go/clikit/config"
	"github.com/smartcard-go/clikit/sheet"
	"github.com/spf13/cobra"
)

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
	a.Askpass = v.GetString("askpass")
	a.Debug = v.GetBool("debug")
	a.Confirm = v.GetBool("confirm")
	return nil
}

func (a *App) configCmd() *cobra.Command {
	cmd := &cobra.Command{
		Use:   "config",
		Short: "inspect resolved CLI configuration (flags, environment, and config file)",
	}
	cmd.AddCommand(&cobra.Command{
		Use:   "show",
		Short: "show active config file and resolved non-secret settings",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			s := sheet.New(cmd.OutOrStdout())
			cfgFile := a.ConfigUsed
			if cfgFile == "" {
				cfgFile = "(none)"
			}
			readerVal := a.Reader
			if readerVal == "" {
				readerVal = "(all)"
			}
			socketVal := a.Socket
			if socketVal == "" {
				if def, err := defaultSocketPath(); err == nil {
					socketVal = def
				} else {
					socketVal = "(default)"
				}
			}
			askpassVal := a.Askpass
			if askpassVal == "" {
				askpassVal = "(auto)"
			}
			s.Row("Config file", cfgFile)
			s.Row("Reader", readerVal)
			s.Row("Socket", socketVal)
			s.Row("Askpass", askpassVal)
			s.Row("Debug", strconv.FormatBool(a.Debug))
			s.Row("Confirm", strconv.FormatBool(a.Confirm))
			return s.Flush()
		},
	})
	return cmd
}
