# piv-ssh-agent

An SSH agent for the keys on PIV cards. Started as `ssh-agent` is, it offers
`ssh`, `git` and anything else that speaks to `SSH_AUTH_SOCK` the keys of the
PIV cards in the computer's readers, and signs with them on the cards, as SP
800-73-5 lays the cards out. Any PIV card works; nothing is particular to one
maker's.

```
go install github.com/smartcard-go/piv-ssh-agent/cmd/piv-ssh-agent@latest
eval "$(piv-ssh-agent)"
ssh-add -l
```

It needs the PC/SC service (`pcscd` on Linux; macOS has its own) and, to ask
for a PIN, GnuPG's `pinentry` (`pinentry-mac` on macOS) or an `SSH_ASKPASS`
program.

## What it does

- **The keys.** It offers the keys of the PIV authentication (9A), digital
  signature (9C) and card authentication (9E) slots whose certificates are on
  the card, as `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384` or RSA keys.
  `--slots 9a` narrows them. A slot without a certificate is not offered: PIV
  has no way to read a public key back. Put one there with `piv cert selfsign`.
- **The cards.** It follows the readers through PC/SC: a card arriving is read
  and its keys offered; a card leaving takes its keys with it. `--reader`
  narrows the readers.
- **The PIN.** When a card that has a key wanting the PIN arrives (9A, 9C), it
  asks for the PIN at once, checks it with the card, and keeps it, sealed with
  [memguard](https://github.com/awnumar/memguard), until the card leaves, the agent is locked (`ssh-add -x`),
  or `--pin-timeout` passes. A PIN the card refuses is asked for again with the
  tries left; a kept PIN the card no longer takes, changed elsewhere, is
  forgotten and never presented again, so the agent cannot block the card.
- **The card between signatures.** It connects to a card only to sign, and
  resets it after, so that no other program on the computer finds it verified.
- **Signatures.** RSA keys sign as `rsa-sha2-256` or `rsa-sha2-512`; the old
  `ssh-rsa`, with SHA-1, is refused. `--confirm` asks before every signature,
  so that a forwarded agent cannot sign unnoticed.
- **OpenSSH certificates.** An SSH CA's certificate for a card key
  (`ssh-keygen -s ca -I id -n user card.pub`), saved as `*-cert.pub` in
  `~/.config/piv-ssh-agent`, or `--certs DIR`, is offered with the key.
- **Nothing else.** `ssh-add` of a key file is refused: the agent holds the
  cards' keys only.
- **The log.** Every request is logged with the process that sent it, as the
  socket's peer reports it: `request op=sign from="ssh (pid 4242)" key="A.
  Person, 9A (PIV authentication), in Reader 0"`. In the foreground the log goes
  to standard error; `--log FILE` writes it to a file, in the background too.

## Use

```
eval "$(piv-ssh-agent)"           # start it in the background, as ssh-agent
piv-ssh-agent -D                  # or in the foreground; -d also logs in detail
piv-ssh-agent -a ~/.piv-agent.sock
piv-ssh-agent -k                  # stop the one SSH_AGENT_PID names
piv-ssh-agent list >> ~/.ssh/authorized_keys   # the cards' keys, no agent needed
```

`-s` and `-c` write the environment for sh or csh, guessed from `$SHELL`
otherwise. The socket is `$XDG_RUNTIME_DIR/piv-ssh-agent/agent.sock` where that
directory exists, else one in a private directory under `$TMPDIR`.

### macOS: start it at login

`~/Library/LaunchAgents/org.smartcard-go.piv-ssh-agent.plist`:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key><string>org.smartcard-go.piv-ssh-agent</string>
	<key>ProgramArguments</key>
	<array>
		<string>/usr/local/bin/piv-ssh-agent</string>
		<string>-D</string>
		<string>-a</string>
		<string>/Users/YOU/.piv-ssh-agent.sock</string>
	</array>
	<key>RunAtLoad</key><true/>
	<key>KeepAlive</key><true/>
</dict>
</plist>
```

Then `launchctl load ~/Library/LaunchAgents/org.smartcard-go.piv-ssh-agent.plist`,
and in your shell's profile `export SSH_AUTH_SOCK=~/.piv-ssh-agent.sock`.

### Linux: a systemd user unit

`~/.config/systemd/user/piv-ssh-agent.service`:

```ini
[Unit]
Description=SSH agent for PIV cards

[Service]
ExecStart=/usr/bin/piv-ssh-agent -D -a %t/piv-ssh-agent/agent.sock

[Install]
WantedBy=default.target
```

Then `systemctl --user enable --now piv-ssh-agent`, and
`export SSH_AUTH_SOCK=$XDG_RUNTIME_DIR/piv-ssh-agent/agent.sock`.

## Layout

| Package | What it is |
|---|---|
| `agent` | the agent: the cards, their keys, the kept PINs, the agent protocol |
| `internal/prompt` | asking for a PIN: pinentry's Assuan protocol, or `SSH_ASKPASS` |
| `internal/secret` | the kept PIN, sealed with memguard |
| `internal/peer` | the process at the other end of the socket |
| `cmd/piv-ssh-agent` | the command |

`GLOSSARY.md` names the agent's terms, and `docs/adr` records why it keeps
the PIN.

## Development

```
make test    # with the race detector, against pivtest's cards
make lint
```

The tests run against `pivtest`, a PIV card in memory, behind `pcsctest`'s
PC/SC service: no card or reader is needed.
