package cli

import (
	"errors"
	"fmt"
	"strconv"

	"github.com/smartcard-go/clikit/sheet"
	"github.com/smartcard-go/pcsc"
	"github.com/spf13/cobra"
)

func readerNames() ([]string, error) {
	readers, err := pcsc.Readers()
	if err != nil {
		return nil, err
	}
	names := make([]string, len(readers))
	for i, r := range readers {
		names[i] = string(r)
	}
	return names, nil
}

func (a *App) readersCmd() *cobra.Command {
	return &cobra.Command{
		Use:   "readers",
		Short: "list attached PC/SC smartcard readers",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			readers, err := pcsc.ReadersContext(cmd.Context())
			if errors.Is(err, pcsc.ErrNoReadersAvailable) {
				readers = nil
				err = nil
			}
			if err != nil {
				return err
			}
			if len(readers) == 0 {
				_, err := fmt.Fprintln(cmd.OutOrStdout(), "no readers attached")
				return err
			}
			s := sheet.New(cmd.OutOrStdout())
			s.Header("index", "reader")
			for i, r := range readers {
				s.Row(strconv.Itoa(i), string(r))
			}
			return s.Flush()
		},
	}
}
