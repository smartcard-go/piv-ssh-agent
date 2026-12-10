# piv-ssh-agent

An SSH agent for the keys on PIV cards. It offers `ssh`, `git` and anything
else that speaks to `SSH_AUTH_SOCK` the keys of the PIV cards in the
computer's readers, and signs with them on the cards, as SP 800-73-5 lays the
cards out. Any PIV card works, a YubiKey or a card in a built-in reader;
nothing is particular to one maker's. It runs on Linux and macOS.

## Install

From a [release](https://github.com/smartcard-go/piv-ssh-agent/releases): an
archive for Linux or macOS, on x86_64 or arm64, or a `.deb` or `.rpm`
package, which installs `/usr/bin/piv-ssh-agent`. Each download's provenance
is signed:

```
gh attestation verify piv-ssh-agent_Darwin_arm64.tar.gz --owner smartcard-go
```

Or with Go:

```
go install github.com/smartcard-go/piv-ssh-agent/cmd/piv-ssh-agent@latest
```

It needs the PC/SC service (`pcscd` on Linux; macOS has its own), and a way
to ask for a PIN:

1. the askpass program `SSH_ASKPASS` names;
2. else, where the agent runs in a terminal, that terminal: the PIN typed
   without echo, an empty line or Ctrl-D canceling, and a confirmation
   answered `y` or `n`. What is typed before a question does not answer it,
   and a card leaving ends the question for its PIN;
3. else `ssh-askpass` on `PATH`.

An askpass program is spoken to as `ssh-agent` speaks to it: the question is
its argument and the PIN what it writes; a confirmation is asked with
`SSH_ASKPASS_PROMPT=confirm`, and allowed only where it exits 0 writing `yes`
or nothing. An empty answer cancels, as an empty line at the terminal does,
and a card leaving closes the program asking for its PIN, with `SIGTERM`.

## Try it

Run the agent in the foreground in one terminal, where it asks for the PIN
unless `SSH_ASKPASS` names a program, and logs what it does:

```
piv-ssh-agent -d
```

Insert the card: the log says `card arrived`, and the PIN is asked for. In
another terminal, with the socket the log names (`~/.piv-ssh-agent.sock` on
macOS, under `$XDG_RUNTIME_DIR` on Linux):

```
export SSH_AUTH_SOCK=~/.piv-ssh-agent.sock
ssh-add -l                              # the cards' keys
ssh-add -L | head -1 > card.pub

echo hello > msg                        # a signature, without a server
ssh-keygen -Y sign -f card.pub -n test msg
echo "me $(cat card.pub)" > allowed
ssh-keygen -Y verify -f allowed -I me -n test -s msg.sig < msg
```

Do not put the agent in the background with `&` while it asks at the
terminal: the shell stops a background process that reads it.

A card needs a key in 9A, 9C or 9E, and a certificate for it, for the agent
to offer the key. With the [`piv`](https://github.com/smartcard-go/piv)
command, which replaces any key already in the slot:

```
piv key generate 9a --selfsign "CN=A. Person"
```

## What it does

- **The keys.** It offers the keys of the PIV authentication (9A), digital
  signature (9C) and card authentication (9E) slots whose certificates are on
  the card, as `ecdsa-sha2-nistp256`, `ecdsa-sha2-nistp384` or RSA keys. A
  slot without a certificate is not offered: PIV has no way to read a public
  key back. Put one there with `piv cert selfsign`.
- **The cards.** It follows every reader through PC/SC, a built-in one and a
  YubiKey alike: a card arriving is read and its keys offered; a card leaving
  takes its keys with it. With `-r` (`--reader`), the agent pins to one
  specific reader and ignores card insertions, removals, or readers anywhere
  else.
- **The PIN.** When a card that has a key wanting the PIN arrives (9A, 9C), it
  asks for the PIN at once, checks it with the card, and keeps it, sealed with
  [memguard](https://github.com/awnumar/memguard), until the card leaves or
  the agent is locked (`ssh-add -x`). A PIN the card refuses is asked for
  again with the tries left; a kept PIN the card no longer takes, changed
  elsewhere, is forgotten and never presented again, so the agent cannot
  block the card.
- **The card between signatures.** It connects to a card only to sign, and
  resets it after, so that no other program on the computer finds it verified.
- **Signatures.** RSA keys sign as `rsa-sha2-256` or `rsa-sha2-512`; the old
  `ssh-rsa`, with SHA-1, is refused. `--confirm` asks before every signature,
  so that a forwarded agent cannot sign unnoticed.
- **OpenSSH certificates.** The agent offers the cards' keys alone; `ssh`
  pairs an SSH CA's certificate for one with it where `CertificateFile` in
  `ssh_config` names the certificate.
- **Nothing else.** `ssh-add` of a key file is refused: the agent holds the
  cards' keys only.
- **The log.** Every request is logged with the process that sent it, as the
  socket's peer reports it: `request op=sign from="ssh (pid 4242)" key="A.
  Person, 9A (PIV authentication), in Reader 0"`. The log goes to standard
  error, which systemd's journal, or launchd's `StandardErrorPath`, keeps.

## Use

```
piv-ssh-agent                         # listen on the default socket
piv-ssh-agent -a ~/.piv-agent.sock    # or --socket
piv-ssh-agent -r "YubiKey"            # or --reader: pin to one PC/SC reader (name, index, or substring)
piv-ssh-agent -d                      # or --debug: log the cards and signatures in detail
piv-ssh-agent --confirm               # ask before every signature
piv-ssh-agent --config config.yaml    # load non-secret defaults from YAML, TOML, or JSON
piv-ssh-agent --version               # print the version and exit
piv-ssh-agent readers                 # list attached PC/SC readers (or --json)
piv-ssh-agent config show             # inspect resolved flags, env, and config file (or --json)
piv-ssh-agent completion zsh          # generate shell completions (bash, zsh, fish, powershell)
ssh-add -L >> ~/.ssh/authorized_keys  # the cards' keys, from the running agent
ssh-add -x                            # lock: no keys, no signatures, the PINs forgotten
ssh-add -X                            # unlock; the PINs are asked for again
```

The socket is `$XDG_RUNTIME_DIR/piv-ssh-agent/agent.sock`, or
`~/.piv-ssh-agent.sock` where `XDG_RUNTIME_DIR` is not set, as on macOS,
unless `-a` (or `--socket`) names one. Non-secret defaults may also live in
`~/.config/piv-ssh-agent/config.{yaml,toml,json}` or `PIV_SSH_AGENT_*`
environment variables (with `PIV_READER` as a fallback for `--reader`);
secret keys such as `pin` are rejected in config files.

### As a service

#### Linux: systemd user units

systemd opens the socket, and passes it to the agent as it starts it (socket
activation): the socket is there from login, connections made while the
agent restarts wait rather than fail, and none is left behind. The agent
still starts at login, not at the first connection, so as to ask for a card's
PIN as the card arrives.

`~/.config/systemd/user/piv-ssh-agent.socket`:

```ini
[Unit]
Description=SSH agent for PIV cards: its socket

[Socket]
ListenStream=%t/piv-ssh-agent/agent.sock
SocketMode=0600
DirectoryMode=0700

[Install]
WantedBy=sockets.target
```

`~/.config/systemd/user/piv-ssh-agent.service`; after `go install` rather
than a package, `ExecStart` is `%h/go/bin/piv-ssh-agent`:

```ini
[Unit]
Description=SSH agent for PIV cards
Requires=piv-ssh-agent.socket

[Service]
ExecStart=/usr/bin/piv-ssh-agent

[Install]
WantedBy=default.target
```

Then `systemctl --user enable --now piv-ssh-agent.socket piv-ssh-agent`, and
`export SSH_AUTH_SOCK=$XDG_RUNTIME_DIR/piv-ssh-agent/agent.sock`. The service
has no terminal, so it asks through an askpass program, which draws on the
desktop: the service needs `DISPLAY` or `WAYLAND_DISPLAY`. GNOME and KDE give
them to the user's services; elsewhere, `systemctl --user import-environment
DISPLAY WAYLAND_DISPLAY` at login. Name a program other than `ssh-askpass`
with `Environment=SSH_ASKPASS=...` in the service.

#### macOS: a launchd agent

`~/Library/LaunchAgents/org.smartcard-go.piv-ssh-agent.plist`; the agent
opens its socket itself, `~/.piv-ssh-agent.sock`, and, with no terminal, asks
through the askpass program `SSH_ASKPASS` names:

```xml
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>Label</key><string>org.smartcard-go.piv-ssh-agent</string>
	<key>ProgramArguments</key>
	<array>
		<string>/usr/local/bin/piv-ssh-agent</string>
	</array>
	<key>EnvironmentVariables</key>
	<dict>
		<key>SSH_ASKPASS</key><string>/usr/local/bin/ssh-askpass</string>
	</dict>
	<key>StandardErrorPath</key><string>/Users/YOU/Library/Logs/piv-ssh-agent.log</string>
	<key>RunAtLoad</key><true/>
	<key>KeepAlive</key><true/>
</dict>
</plist>
```

Then `launchctl bootstrap gui/$(id -u) ~/Library/LaunchAgents/org.smartcard-go.piv-ssh-agent.plist`,
and in your shell's profile `export SSH_AUTH_SOCK=~/.piv-ssh-agent.sock`.

## Layout

| Package | What it is |
|---|---|
| `internal/agent` | the agent: the cards, their keys, the kept PINs, the agent protocol |
| `internal/prompt` | asking for a PIN or a confirmation, through `SSH_ASKPASS` or the terminal |
| `internal/secret` | the kept PIN, sealed with memguard |
| `internal/peer` | the process at the other end of the socket |
| `internal/activation` | the sockets systemd opened for the agent |
| `cmd/piv-ssh-agent` | the command |

`docs/adr` records why the agent keeps the PIN.

## Development

```
make test    # with the race detector, against pivtest's cards
make vet     # for Linux and macOS
make lint
```

The tests run against `pivtest`, a PIV card in memory, behind `pcsctest`'s
PC/SC service: no card or reader is needed. CI runs them on Linux, and vets
the macOS code there.

`make release` tags the next version on `main`, as svu works it out, and
pushes the tag; the release workflow runs CI on it, then publishes the
archives and packages with GoReleaser.
