# The agent keeps the PIN, and releases the card

The agent asks for a card's PIN when the card arrives and keeps it until the card leaves, rather than leaving the PIN's verification on the card for the session, so that it can let go of the card between signatures and reset it on release: no other program on the computer finds the card verified. The PIN is then the agent's to protect, so it is kept in locked memory of its own, forgotten on removal, lock and exit, never presented again once the card refuses it, and the card is never asked to verify it more than once for a signature.

## Considered Options

- Hold a connection to the card for the session, keeping no PIN: one PIN per session, but every program can sign with the verified card meanwhile.
- Ask for the PIN at every signature: nothing kept, at the cost of a prompt for each `git push`.
