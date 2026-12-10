package cli

import (
	"errors"
	"fmt"
	"io"
	"strconv"

	"github.com/smartcard-go/clikit/sheet"
	"github.com/smartcard-go/pcsc"
	"github.com/spf13/cobra"
)

// ReaderJSON is one PC/SC reader row printed by `piv-ssh-agent readers --json`.
type ReaderJSON struct {
	Index  int    `json:"index"`
	Reader string `json:"reader"`
}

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
	var asJSON bool
	cmd := &cobra.Command{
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
				return a.report(asJSON, []ReaderJSON{}, func(w io.Writer) error {
					_, err := fmt.Fprintln(w, "no readers attached")
					return err
				})
			}
			rows := make([]ReaderJSON, len(readers))
			for i, r := range readers {
				rows[i] = ReaderJSON{Index: i, Reader: string(r)}
			}
			return a.report(asJSON, rows, func(w io.Writer) error {
				s := sheet.New(w)
				s.Header("index", "reader")
				for _, row := range rows {
					s.Row(strconv.Itoa(row.Index), row.Reader)
				}
				return s.Flush()
			})
		},
	}
	cmd.Flags().BoolVar(&asJSON, "json", false, "write readers as JSON")
	return cmd
}
