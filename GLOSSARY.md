# PIV SSH agent

An SSH agent whose keys are the PIV cards' in the computer's readers: it
offers them to SSH clients and signs with them on the cards.

## Language

**Card key**:
A key in one of a PIV card's signing slots, 9A, 9C or 9E, whose certificate is on the card: what the agent offers.
_Avoid_: identity, software key

**Kept PIN**:
A card's PIN as the agent holds it, from the card's arrival until it leaves, the agent is locked, or the PIN's time is up, and presented to the card for each signature.
_Avoid_: cached PIN, stored PIN

**Arrival**:
A PIV card appearing in a reader, as the PC/SC watch reports it: when the agent reads its keys and asks for its PIN.
_Avoid_: insertion, connection

**Release**:
The agent's disconnection from a card after a signature, resetting it so the PIN's verification ends with the signature.
_Avoid_: disconnect, close
