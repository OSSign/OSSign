// Package certchain completes the certificate chain of a signing certificate,
// so signatures embed the intermediate CA certificates and not just the leaf.
//
// Some key sources only hand out the leaf certificate (Azure Key Vault's CER
// field, a local PEM with only the leaf in it, ...). Windows can sometimes
// fetch the missing intermediates on its own when it verifies a signature,
// but not offline, not in every verifier, and not reliably for MSI files, so
// the signature should carry the whole chain itself.
package certchain

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/url"
	"time"

	"github.com/sassoftware/relic/v8/lib/pkcs7"
)

// maxDepth bounds the chain length, as a guard against loops in bad data.
const maxDepth = 10

// maxCertSize bounds the size of a downloaded issuer certificate.
const maxCertSize = 1 << 20

// Options configures Complete.
type Options struct {
	// Extra holds additional (intermediate) certificates to pick issuers
	// from, e.g. from the config file.
	Extra []*x509.Certificate
	// Fetch enables downloading missing issuers from the CA Issuers URL in
	// each certificate's Authority Information Access extension.
	Fetch bool
	// HTTPClient is used for downloads. Defaults to a client with a timeout.
	HTTPClient *http.Client
}

// Complete returns the certificate chain for leaf, ordered leaf first and
// then each issuer in turn, up to and including the root when available.
//
// Issuers are picked from certs and opts.Extra, and downloaded through AIA
// when opts.Fetch is set. A candidate is only used when it really signed the
// certificate below it, so a tampered download cannot end up in the chain.
// Certificates in certs that are not on the path are kept at the end, so
// nothing the key source provided is lost.
//
// Building the chain never fails: when an issuer cannot be found the chain
// simply stops there, and a warning is logged.
func Complete(ctx context.Context, leaf *x509.Certificate, certs []*x509.Certificate, opts Options) []*x509.Certificate {
	if leaf == nil {
		return certs
	}

	pool := make([]*x509.Certificate, 0, len(certs)+len(opts.Extra))
	pool = append(pool, certs...)
	pool = append(pool, opts.Extra...)

	client := opts.HTTPClient
	if client == nil {
		client = &http.Client{Timeout: 15 * time.Second}
	}

	chain := []*x509.Certificate{leaf}
	current := leaf
	for len(chain) < maxDepth {
		if isSelfSigned(current) {
			break
		}

		issuer := findIssuer(current, pool)
		if issuer == nil && opts.Fetch {
			issuer = fetchIssuer(ctx, client, current)
		}
		if issuer == nil {
			// Usually only the root is missing at this point, which is fine:
			// roots come from the verifier's trust store and are never
			// embedded. Without any intermediate the chain is likely broken.
			log := slog.Debug
			if len(chain) == 1 {
				log = slog.Warn
			}
			log("Could not find the issuer of a certificate, the signature may carry an incomplete chain",
				"subject", current.Subject.String(), "issuer", current.Issuer.String())
			break
		}
		if contains(chain, issuer) {
			break
		}

		chain = append(chain, issuer)
		current = issuer
	}

	// Keep anything else the key source handed out (cross-signed CAs etc.)
	for _, c := range certs {
		if !contains(chain, c) {
			chain = append(chain, c)
		}
	}

	return chain
}

func isSelfSigned(c *x509.Certificate) bool {
	return bytes.Equal(c.RawIssuer, c.RawSubject) && c.CheckSignatureFrom(c) == nil
}

func contains(list []*x509.Certificate, c *x509.Certificate) bool {
	for _, l := range list {
		if l.Equal(c) {
			return true
		}
	}
	return false
}

func findIssuer(c *x509.Certificate, pool []*x509.Certificate) *x509.Certificate {
	for _, cand := range pool {
		if cand.Equal(c) || !bytes.Equal(cand.RawSubject, c.RawIssuer) {
			continue
		}
		if c.CheckSignatureFrom(cand) == nil {
			return cand
		}
	}
	return nil
}

func fetchIssuer(ctx context.Context, client *http.Client, c *x509.Certificate) *x509.Certificate {
	for _, u := range c.IssuingCertificateURL {
		parsed, err := url.Parse(u)
		if err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") {
			continue
		}

		candidates, err := download(ctx, client, u)
		if err != nil {
			slog.Debug("Downloading issuer certificate failed", "url", u, "error", err)
			continue
		}
		if issuer := findIssuer(c, candidates); issuer != nil {
			slog.Debug("Downloaded issuer certificate", "url", u, "subject", issuer.Subject.String())
			return issuer
		}
		slog.Debug("Downloaded certificate is not the issuer", "url", u, "subject", c.Subject.String())
	}
	return nil
}

func download(ctx context.Context, client *http.Client, u string) ([]*x509.Certificate, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, u, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "ossign")

	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %d", resp.StatusCode)
	}

	data, err := io.ReadAll(io.LimitReader(resp.Body, maxCertSize))
	if err != nil {
		return nil, err
	}
	return Parse(data)
}

func Parse(data []byte) ([]*x509.Certificate, error) {
	data = bytes.TrimSpace(data)
	if len(data) == 0 {
		return nil, nil
	}

	if bytes.HasPrefix(data, []byte("-----BEGIN")) {
		var certs []*x509.Certificate
		rest := data
		for {
			var block *pem.Block
			block, rest = pem.Decode(rest)
			if block == nil {
				break
			}
			if block.Type != "CERTIFICATE" && block.Type != "PKCS7" {
				continue
			}
			parsed, err := parseDER(block.Bytes)
			if err != nil {
				return nil, fmt.Errorf("parsing PEM %s block: %w", block.Type, err)
			}
			certs = append(certs, parsed...)
		}
		if len(certs) == 0 {
			return nil, fmt.Errorf("no certificates found in PEM data")
		}
		return certs, nil
	}

	return parseDER(data)
}

func parseDER(der []byte) ([]*x509.Certificate, error) {
	if certs, err := x509.ParseCertificates(der); err == nil {
		return certs, nil
	}
	psd, err := pkcs7.Unmarshal(der)
	if err != nil {
		return nil, fmt.Errorf("not a DER certificate or PKCS#7 bundle: %w", err)
	}
	return psd.Content.Certificates.Parse()
}
