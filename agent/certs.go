package agent

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"strings"

	"golang.org/x/crypto/ssh"
)

// attachCertificates gives each of the card's keys the OpenSSH certificates
// in CertDir that certify it: files named *-cert.pub, as ssh-keygen -s
// writes them.
func (a *Agent) attachCertificates(ctx context.Context, c *card) {
	if a.opts.CertDir == "" {
		return
	}
	paths, err := filepath.Glob(filepath.Join(a.opts.CertDir, "*-cert.pub"))
	if err != nil {
		return
	}
	for _, path := range paths {
		b, err := os.ReadFile(path)
		if err != nil {
			a.log.WarnContext(ctx, "an OpenSSH certificate", "file", path, "err", err)
			continue
		}
		public, _, _, _, err := ssh.ParseAuthorizedKey(b)
		if err != nil {
			a.log.WarnContext(ctx, "an OpenSSH certificate", "file", path, "err", err)
			continue
		}
		cert, ok := public.(*ssh.Certificate)
		if !ok || !strings.HasSuffix(path, "-cert.pub") {
			continue
		}
		for _, k := range c.keys {
			if bytes.Equal(cert.Key.Marshal(), k.public.Marshal()) {
				k.certs = append(k.certs, cert)
			}
		}
	}
}
