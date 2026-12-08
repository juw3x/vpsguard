package web

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"testing"
	"time"

	"github.com/juw3x/vpsguard/internal/audit"
)

type mockWebSys struct {
	files map[string][]byte
	globs map[string][]string
}

func (m mockWebSys) ReadFile(p string) ([]byte, error) {
	b, ok := m.files[p]
	if !ok {
		return nil, os.ErrNotExist
	}
	return b, nil
}
func (m mockWebSys) Glob(p string) ([]string, error)            { return m.globs[p], nil }
func (m mockWebSys) Stat(string) (os.FileInfo, error)           { return nil, os.ErrNotExist }
func (m mockWebSys) RunCommand(string, ...string) (string, error) { return "", errors.New("not mocked") }
func (m mockWebSys) LookPath(string) (string, error)            { return "", errors.New("not mocked") }
func (m mockWebSys) EffectiveUID() int                          { return 0 }

func makeTestCertPEM(t *testing.T, cn string, notAfter time.Time) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: cn},
		NotBefore:    notAfter.Add(-30 * 24 * time.Hour),
		NotAfter:     notAfter,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
}

func TestTLSChecker_NginxAndExpiringCert(t *testing.T) {
	now := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	certPEM := makeTestCertPEM(t, "app.example.com", now.Add(5*24*time.Hour))

	sys := mockWebSys{
		globs: map[string][]string{
			"/etc/letsencrypt/live/*/fullchain.pem": {"/etc/letsencrypt/live/app.example.com/fullchain.pem"},
		},
		files: map[string][]byte{
			"/etc/nginx/nginx.conf": []byte(`
http {
    ssl_protocols TLSv1 TLSv1.1 TLSv1.2;
}
`),
			"/etc/letsencrypt/live/app.example.com/fullchain.pem": certPEM,
		},
	}

	findings := (TLSChecker{Now: func() time.Time { return now }}).Run(sys)
	byID := map[string]audit.Finding{}
	for _, f := range findings {
		byID[f.ID] = f
	}

	if byID["WEB-001"].Status != audit.StatusFail {
		t.Errorf("expected WEB-001 FAIL for legacy TLS, got %s", byID["WEB-001"].Status)
	}
	if byID["WEB-002"].Status != audit.StatusWarn {
		t.Errorf("expected WEB-002 WARN for missing server_tokens off, got %s", byID["WEB-002"].Status)
	}
	if byID["WEB-003"].Status != audit.StatusWarn {
		t.Errorf("expected WEB-003 WARN for cert expiring in 5 days, got %s", byID["WEB-003"].Status)
	}
}
