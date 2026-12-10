package cli

const about = `piv-ssh-agent is an SSH agent for the keys on PIV cards. It listens on a
Unix socket, to be named in SSH_AUTH_SOCK, and runs in the foreground, under
systemd, launchd or a terminal. It offers the keys of 9A, 9C and 9E whose
certificates are on the PIV cards in the readers, follows the cards as they
come and go, asks for a card's PIN as it arrives, through SSH_ASKPASS or
else at its terminal, and keeps it until the card leaves. It connects to a
card only to sign, and resets it after.

Pass --reader (-r) to pin the agent to a single PC/SC reader so inserting or
removing cards in other readers is completely ignored.`

var examples = map[string]string{
	"": `piv-ssh-agent
piv-ssh-agent -d
piv-ssh-agent -r "YubiKey" -a ~/.piv-agent.sock
piv-ssh-agent --confirm`,
	"readers": `piv-ssh-agent readers
piv-ssh-agent readers --json`,
	"config": `piv-ssh-agent config show`,
	"config show": `piv-ssh-agent config show
piv-ssh-agent config show --json
piv-ssh-agent --config ~/.config/piv-ssh-agent/config.yaml config show`,
}
