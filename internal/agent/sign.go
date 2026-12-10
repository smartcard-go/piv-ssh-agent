package agent

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"fmt"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/smartcard-go/piv"

	"github.com/smartcard-go/piv-ssh-agent/internal/prompt"
)

// errSHA1 is an RSA signature asked for with SHA-1, as the ssh-rsa algorithm
// makes it, which FIPS 186-5 no longer allows and OpenSSH turned off.
var errSHA1 = errors.New("agent: RSA signatures with SHA-1 (ssh-rsa) are refused: ask for rsa-sha2-256 or rsa-sha2-512")

// errNotAllowed is a signature the person refused to allow.
var errNotAllowed = errors.New("agent: the signature was not allowed")

// errCardChanged is a reader whose card no longer carries the expected
// certificate, as after an unnoticed swap.
var errCardChanged = errors.New("agent: the card in the reader changed")

// sign signs data with the card key whose public key is public: on the card,
// which it connects to for this alone and resets after. The PIN, where the
// key wants it, is the one kept, or is asked for before connecting to the card
// so the card is not held while the person types. It reports the key asked
// for, where the agent has it.
func (a *Agent) sign(ctx context.Context, public ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, *key, error) {
	unlocked, epoch, stopUnlock, err := a.whileUnlocked(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer stopUnlock()
	k := a.find(public.Marshal())
	if k == nil {
		return nil, nil, errors.New("agent: no card holds that key")
	}
	alg, err := algorithm(k, flags)
	if err != nil {
		return nil, k, err
	}
	if a.opts.Confirm {
		if err := a.confirm(unlocked, k); err != nil {
			if a.lockedSince(epoch) {
				return nil, k, errLocked
			}
			return nil, k, err
		}
		if a.lockedSince(epoch) {
			return nil, k, errLocked
		}
	}
	var sig *ssh.Signature
	err = a.withPIN(unlocked, k.card, func(ctx context.Context, pin pinFunc) error {
		var b []byte
		if k.slot != piv.SlotCardAuthentication {
			var err error
			if b, err = pin(k.card.pinRef); err != nil {
				return err
			}
			defer clear(b)
		}
		return onCard(ctx, k.card.reader, true, func(p *piv.Card) error {
			if err := verifyCard(ctx, p, k.slot, k.cert); err != nil {
				return err
			}
			if b != nil {
				if err := p.VerifyPIN(ctx, k.card.pinRef, b); err != nil {
					return err
				}
			}
			var err error
			sig, err = signOn(ctx, p, k, data, alg)
			return err
		})
	})
	return sig, k, err
}

// verifyCard confirms the card in the reader still carries want in slot,
// before submitting a PIN or asking it to sign.
func verifyCard(ctx context.Context, p *piv.Card, slot piv.Slot, want *x509.Certificate) error {
	got, err := p.Certificate(ctx, slot)
	if err != nil {
		return err
	}
	if !got.Equal(want) {
		return errCardChanged
	}
	return nil
}

// algorithm is the signature algorithm flags ask of k: RSA with SHA-256 or
// SHA-512; ECDSA's is its curve's, "".
func algorithm(k *key, flags agent.SignatureFlags) (string, error) {
	if _, ok := k.cert.PublicKey.(*rsa.PublicKey); !ok {
		return "", nil
	}
	switch {
	case flags&agent.SignatureFlagRsaSha512 != 0:
		return ssh.KeyAlgoRSASHA512, nil
	case flags&agent.SignatureFlagRsaSha256 != 0:
		return ssh.KeyAlgoRSASHA256, nil
	}
	return "", errSHA1
}

func (a *Agent) confirm(ctx context.Context, k *key) error {
	if a.opts.Prompter == nil {
		return fmt.Errorf("%w: no prompt to ask with", errNotAllowed)
	}
	ok, err := a.opts.Prompter.Confirm(ctx, prompt.Request{
		Description: fmt.Sprintf("Allow an SSH signature with %s?", k.comment),
	})
	switch {
	case err != nil:
		return err
	case !ok:
		return errNotAllowed
	}
	return nil
}

// signOn signs with the key on p, the key's card.
func signOn(ctx context.Context, p *piv.Card, k *key, data []byte, alg string) (*ssh.Signature, error) {
	pk, err := p.KeyFor(k.slot, k.cert.PublicKey)
	if err != nil {
		return nil, err
	}
	s, err := ssh.NewSignerFromSigner(pk.Signer(ctx))
	if err != nil {
		return nil, err
	}
	if alg == "" {
		return s.Sign(rand.Reader, data)
	}
	as, ok := s.(ssh.AlgorithmSigner)
	if !ok {
		return nil, fmt.Errorf("agent: %s is not a signer of %s", k.public.Type(), alg)
	}
	return as.SignWithAlgorithm(rand.Reader, data, alg)
}
