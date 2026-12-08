package agent

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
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

// sign signs data with the card key whose public key is public: on the card,
// which it connects to for this alone and resets after. The PIN, where the
// key wants it, is the one kept, or is asked for. It reports the key asked
// for, where the agent has it.
func (a *Agent) sign(ctx context.Context, public ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, *key, error) {
	if a.isLocked() {
		return nil, nil, errLocked
	}
	k := a.find(public.Marshal())
	if k == nil {
		return nil, nil, errors.New("agent: no card holds that key")
	}
	alg, err := algorithm(k, flags)
	if err != nil {
		return nil, k, err
	}
	if a.opts.Confirm {
		if err := a.confirm(ctx, k); err != nil {
			return nil, k, err
		}
	}
	var sig *ssh.Signature
	err = a.withPIN(ctx, k.card, func(pin pinFunc) error {
		return onCard(ctx, k.card.reader, true, func(p *piv.Card) error {
			var err error
			sig, err = signOn(ctx, p, k, data, alg, piv.WithPIN(pin))
			return err
		})
	})
	return sig, k, err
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
func signOn(ctx context.Context, p *piv.Card, k *key, data []byte, alg string, o ...piv.Option) (*ssh.Signature, error) {
	pk, err := p.KeyFor(k.slot, k.cert.PublicKey)
	if err != nil {
		return nil, err
	}
	s, err := ssh.NewSignerFromSigner(pk.Signer(ctx, o...))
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
