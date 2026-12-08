package agent

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"errors"
	"fmt"

	"github.com/smartcard-go/pcsc"
	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/smartcard-go/piv"

	"github.com/smartcard-go/piv-ssh-agent/internal/prompt"
)

// ErrSHA1 is an RSA signature asked for with SHA-1, as the ssh-rsa algorithm
// makes it, which FIPS 186-5 no longer allows and OpenSSH turned off.
var ErrSHA1 = errors.New("agent: RSA signatures with SHA-1 (ssh-rsa) are refused: ask for rsa-sha2-256 or rsa-sha2-512")

// ErrNotAllowed is a signature the person refused to allow.
var ErrNotAllowed = errors.New("agent: the signature was not allowed")

// Sign signs data with the card key whose public key, or OpenSSH certificate,
// is public: on the card, which it connects to for this alone and resets
// after. The PIN, where the key wants it, is the one kept, or is asked for.
func (a *Agent) Sign(ctx context.Context, public ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	if a.isLocked() {
		return nil, ErrLocked
	}
	k := a.find(public.Marshal())
	if k == nil {
		return nil, errors.New("agent: no card holds that key")
	}
	alg, err := algorithm(k, flags)
	if err != nil {
		return nil, err
	}
	if a.opts.Confirm {
		if err := a.confirm(ctx, k); err != nil {
			return nil, err
		}
	}
	sig, err := a.signWithPIN(ctx, k, data, alg)
	if err != nil {
		a.log.WarnContext(ctx, "signature", "key", k.comment, "err", err)
		return nil, err
	}
	a.log.InfoContext(ctx, "signed", "key", k.comment, "algorithm", sig.Format)
	return sig, nil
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
	return "", ErrSHA1
}

func (a *Agent) confirm(ctx context.Context, k *key) error {
	if a.opts.Prompter == nil {
		return fmt.Errorf("%w: no prompt to ask with", ErrNotAllowed)
	}
	ok, err := a.opts.Prompter.Confirm(ctx, prompt.Request{
		Title:       "PIV card",
		Description: fmt.Sprintf("Allow an SSH signature with %s?", k.comment),
	})
	switch {
	case err != nil:
		return err
	case !ok:
		return ErrNotAllowed
	}
	return nil
}

// signWithPIN signs, giving the card the PIN it wants. The PIN kept is
// forgotten where the card refuses it, and never presented again; one typed
// is kept once the card takes it, and asked for again, saying why, where the
// card refuses it, until the person cancels.
func (a *Agent) signWithPIN(ctx context.Context, k *key, data []byte, alg string) (*ssh.Signature, error) {
	for why := ""; ; {
		src := &pinSource{a: a, c: k.card, ctx: ctx, why: why}
		sig, err := a.signOnCard(ctx, k, data, alg, piv.WithPIN(src.pin))
		src.done(err == nil)
		if err == nil {
			return sig, nil
		}
		reason, blocked := refusal(err)
		switch {
		case blocked:
			k.card.forgetPIN()
			return nil, fmt.Errorf("agent: the PIN is blocked: unblock it with the PUK: %w", err)
		case reason == "":
			return nil, err
		case src.kept:
			k.card.forgetPIN() // changed elsewhere: never presented again
			a.log.WarnContext(ctx, "the kept PIN is wrong, and forgotten", "reader", k.card.reader)
			why = "The PIN kept for this card is no longer right. " + reason
		default:
			why = reason
		}
	}
}

// signOnCard signs on the key's card, and resets the card after.
func (a *Agent) signOnCard(ctx context.Context, k *key, data []byte, alg string, o ...piv.Option) (*ssh.Signature, error) {
	return onCard(ctx, k.card.reader, true, func(p *piv.Card) (*ssh.Signature, error) {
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
	})
}

// onCard runs fn on the PIV application of the card in reader, in one
// transaction. With reset, the card is reset after, which ends any PIN's
// verification with fn.
func onCard[T any](ctx context.Context, reader pcsc.Reader, reset bool, fn func(*piv.Card) (T, error)) (T, error) {
	var opts []pcsc.Option
	if reset {
		opts = append(opts, pcsc.WithCloseDisposition(pcsc.Reset))
	}
	conn, err := reader.Connect(ctx, opts...)
	if err != nil {
		var zero T
		return zero, err
	}
	defer conn.Close()
	return conn.Do(ctx, func(tx *pcsc.Tx) (T, error) {
		p, err := piv.Select(ctx, tx)
		if err != nil {
			var zero T
			return zero, err
		}
		return fn(p)
	})
}
