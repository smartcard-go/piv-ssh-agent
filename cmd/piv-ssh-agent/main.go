// Command piv-ssh-agent is an SSH agent for the keys on PIV cards: it offers
// ssh, git and anything else that speaks to SSH_AUTH_SOCK the keys of 9A, 9C
// and 9E on the cards in the computer's readers, asks for a card's PIN when
// the card arrives, and signs on the card. It runs in the foreground, under
// systemd, launchd or a terminal.
package main

import (
	"os"

	"github.com/awnumar/memguard"

	"github.com/smartcard-go/piv-ssh-agent/cmd/piv-ssh-agent/internal/cli"
)

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	defer memguard.Purge() // the kept PINs' key, and so the PINs.
	return cli.Main(args)
}
