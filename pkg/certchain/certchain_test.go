package certchain

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

type testCA struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
}

var serial int64

func issue(t *testing.T, name string, parent *testCA, isCA bool, aia string) *testCA {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	serial++
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(serial),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		IsCA:                  isCA,
		BasicConstraintsValid: true,
	}
	if isCA {
		tmpl.KeyUsage = x509.KeyUsageCertSign
	}
	if aia != "" {
		tmpl.IssuingCertificateURL = []string{aia}
	}
	signerCert, signerKey := tmpl, key
	if parent != nil {
		signerCert, signerKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, signerCert, &key.PublicKey, signerKey)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return &testCA{cert, key}
}

func subjects(chain []*x509.Certificate) []string {
	var out []string
	for _, c := range chain {
		out = append(out, c.Subject.CommonName)
	}
	return out
}

func TestCompleteFromExtra(t *testing.T) {
	root := issue(t, "root", nil, true, "")
	inter := issue(t, "inter", root, true, "")
	leaf := issue(t, "leaf", inter, false, "")

	chain := Complete(context.Background(), leaf.cert, []*x509.Certificate{leaf.cert}, Options{
		Extra: []*x509.Certificate{root.cert, inter.cert},
	})
	require.Equal(t, []string{"leaf", "inter", "root"}, subjects(chain))
}

func TestCompleteReordersAndKeepsLeftovers(t *testing.T) {
	root := issue(t, "root", nil, true, "")
	inter := issue(t, "inter", root, true, "")
	leaf := issue(t, "leaf", inter, false, "")
	other := issue(t, "other", nil, true, "")

	chain := Complete(context.Background(), leaf.cert,
		[]*x509.Certificate{leaf.cert, root.cert, other.cert, inter.cert}, Options{})
	require.Equal(t, []string{"leaf", "inter", "root", "other"}, subjects(chain))
}

func TestCompleteFetchesViaAIA(t *testing.T) {
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()

	root := issue(t, "root", nil, true, "")
	inter := issue(t, "inter", root, true, srv.URL+"/root.pem")
	leaf := issue(t, "leaf", inter, false, srv.URL+"/inter.cer")

	mux.HandleFunc("/inter.cer", func(w http.ResponseWriter, r *http.Request) { w.Write(inter.cert.Raw) })
	mux.HandleFunc("/root.pem", func(w http.ResponseWriter, r *http.Request) {
		pem.Encode(w, &pem.Block{Type: "CERTIFICATE", Bytes: root.cert.Raw})
	})

	chain := Complete(context.Background(), leaf.cert, []*x509.Certificate{leaf.cert}, Options{Fetch: true})
	require.Equal(t, []string{"leaf", "inter", "root"}, subjects(chain))

	// Without fetching, only the leaf is available
	chain = Complete(context.Background(), leaf.cert, []*x509.Certificate{leaf.cert}, Options{Fetch: false})
	require.Equal(t, []string{"leaf"}, subjects(chain))
}

func TestCompleteRejectsWrongIssuer(t *testing.T) {
	mux := http.NewServeMux()
	srv := httptest.NewServer(mux)
	defer srv.Close()

	root := issue(t, "root", nil, true, "")
	inter := issue(t, "inter", root, true, "")
	leaf := issue(t, "leaf", inter, false, srv.URL+"/inter.cer")
	// Same subject name, different key: must not be accepted as the issuer
	fake := issue(t, "inter", root, true, "")

	mux.HandleFunc("/inter.cer", func(w http.ResponseWriter, r *http.Request) { w.Write(fake.cert.Raw) })

	chain := Complete(context.Background(), leaf.cert, []*x509.Certificate{leaf.cert}, Options{
		Fetch: true,
		Extra: []*x509.Certificate{fake.cert},
	})
	require.Equal(t, []string{"leaf"}, subjects(chain))
}

func TestParse(t *testing.T) {
	root := issue(t, "root", nil, true, "")
	inter := issue(t, "inter", root, true, "")

	pemData := append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: inter.cert.Raw}),
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: root.cert.Raw})...)
	certs, err := Parse(pemData)
	require.NoError(t, err)
	require.Equal(t, []string{"inter", "root"}, subjects(certs))

	certs, err = Parse(inter.cert.Raw)
	require.NoError(t, err)
	require.Equal(t, []string{"inter"}, subjects(certs))

	certs, err = Parse(nil)
	require.NoError(t, err)
	require.Empty(t, certs)
}
