package haproxy

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"math/big"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testCert returns a self-signed certificate PEM and its key PEM.
func testCert(t *testing.T, name string, notBefore, notAfter time.Time) (certPEM, keyPEM []byte) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: name},
		DNSNames: []string{name}, NotBefore: notBefore, NotAfter: notAfter}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &k.PublicKey, k)
	if err != nil {
		t.Fatal(err)
	}
	kd, _ := x509.MarshalPKCS8PrivateKey(k)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: kd})
}

func TestParseCertificate(t *testing.T) {
	now := time.Now()
	c1, k1 := testCert(t, "a.test", now.Add(-time.Hour), now.Add(time.Hour))
	_, k2 := testCert(t, "b.test", now.Add(-time.Hour), now.Add(time.Hour))
	old, oldKey := testCert(t, "a.test", now.Add(-2*time.Hour), now.Add(-time.Hour))
	future, futureKey := testCert(t, "a.test", now.Add(time.Hour), now.Add(2*time.Hour))

	messy := "subject=CN a.test\n\n" + string(k1) + "\n\n" + string(c1) + "\n"
	norm, info, err := ParseCertificate([]byte(messy), now)
	if err != nil {
		t.Fatal(err)
	}
	if string(norm) != string(c1)+string(k1) || strings.Contains(string(norm), "\n\n") {
		t.Errorf("normalized bundle:\n%s", norm)
	}
	if info.Subject != "CN=a.test" || len(info.DNSNames) != 1 || len(info.Fingerprint) != 64 {
		t.Errorf("info %+v", info)
	}

	encrypted := strings.Replace(string(k1), "-----BEGIN PRIVATE KEY-----\n", "-----BEGIN PRIVATE KEY-----\nProc-Type: 4,ENCRYPTED\nDEK-Info: AES-256-CBC,00\n\n", 1)
	for name, b := range map[string]string{
		"mismatched key":  string(c1) + string(k2),
		"no key":          string(c1),
		"two keys":        string(c1) + string(k1) + string(k1),
		"no certificate":  string(k1),
		"expired":         string(old) + string(oldKey),
		"not yet valid":   string(future) + string(futureKey),
		"encrypted":       string(c1) + encrypted,
		"pkcs8 encrypted": string(c1) + "-----BEGIN ENCRYPTED PRIVATE KEY-----\nAAAA\n-----END ENCRYPTED PRIVATE KEY-----\n",
		"other block":     string(c1) + string(k1) + "-----BEGIN DH PARAMETERS-----\nAAAA\n-----END DH PARAMETERS-----\n",
		"garbage":         "hello",
	} {
		_, _, err := ParseCertificate([]byte(b), now)
		if !errors.Is(err, ErrInvalid) {
			t.Errorf("%s: %v", name, err)
		}
		if err != nil && strings.Contains(err.Error(), strings.Split(string(k1), "\n")[1]) {
			t.Errorf("%s: error carries key material", name)
		}
	}
}

func TestSetCertificate(t *testing.T) {
	now := time.Now()
	c1, k1 := testCert(t, "a.test", now.Add(-time.Hour), now.Add(time.Hour))
	bundle, _, err := ParseCertificate(append(c1, k1...), now)
	if err != nil {
		t.Fatal(err)
	}
	const path = "/usr/local/etc/haproxy/gw.test.pem"
	answers := map[string]string{
		"set ssl cert " + path:    cli(t, "cert-set-ok"),
		"commit ssl cert " + path: cli(t, "cert-commit-ok"),
		"set ssl cert /tmp/x.pem": cli(t, "cert-set-unknown"),
		"set ssl cert /tmp/g.pem": cli(t, "cert-set-garbage"),
	}
	s := newFakeSocket(t, func(cmd string) string { return answers[cmd] })
	rt := Runtime{Socket: s.path}
	ctx := context.Background()
	if err := rt.SetCertificate(ctx, path, bundle); err != nil {
		t.Fatal(err)
	}
	if s.payloads[0] != string(bundle) || s.got[1] != "commit ssl cert "+path || s.payloads[1] != "" {
		t.Errorf("sent %q with %q", s.got, s.payloads)
	}
	if err := rt.SetCertificate(ctx, "/tmp/x.pem", bundle); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown: %v", err)
	}
	if err := rt.SetCertificate(ctx, "/tmp/g.pem", bundle); !errors.Is(err, ErrInvalid) {
		t.Errorf("refused payload: %v", err)
	}
	answers["commit ssl cert "+path] = cli(t, "cert-commit-none")
	if err := rt.SetCertificate(ctx, path, bundle); !errors.Is(err, ErrInvalid) {
		t.Errorf("refused commit: %v", err)
	}
	if got := s.commands(); got[len(got)-1] != "abort ssl cert "+path {
		t.Errorf("no abort after a refused commit: %v", got)
	}
	n := len(s.commands())
	for _, bad := range []string{"", "a\n\nb", "a\r\nb"} {
		if err := rt.SetCertificate(ctx, path, []byte(bad)); !errors.Is(err, ErrInvalid) {
			t.Errorf("payload %q: %v", bad, err)
		}
	}
	if len(s.commands()) != n {
		t.Error("an unsafe payload reached the socket")
	}
}

func TestReplaceCertificate(t *testing.T) {
	now := time.Now()
	d, _ := newDeployer(t)
	dir := filepath.Dir(d.ConfigPath)
	certPath := filepath.Join(dir, "site.pem")
	oldC, oldK := testCert(t, "a.test", now.Add(-time.Hour), now.Add(time.Hour))
	os.WriteFile(certPath, append(oldC, oldK...), 0o640)
	os.WriteFile(d.ConfigPath, []byte("frontend web\n\tbind 127.0.0.1:443 ssl crt "+certPath+" alpn http/1.1\n"), 0o640)
	refuse := false
	s := newFakeSocket(t, func(cmd string) string {
		switch {
		case refuse && strings.HasPrefix(cmd, "set ssl cert"):
			return cli(t, "cert-set-garbage")
		case strings.HasPrefix(cmd, "set ssl cert"):
			return cli(t, "cert-set-ok")
		case strings.HasPrefix(cmd, "commit ssl cert"):
			return cli(t, "cert-commit-ok")
		}
		return "\n"
	})
	ctx := context.Background()
	newC, newK := testCert(t, "a.test", now.Add(-time.Hour), now.Add(48*time.Hour))
	if _, err := d.ReplaceCertificate(ctx, certPath, append(newC, newK...)); !errors.Is(err, ErrInvalid) {
		t.Errorf("without runtime: %v", err)
	}
	d.Runtime = Runtime{Socket: s.path}
	info, err := d.ReplaceCertificate(ctx, certPath, append(newC, newK...))
	if err != nil || info.Path != certPath || !info.NotAfter.After(now.Add(47*time.Hour)) {
		t.Fatalf("replace: %+v %v", info, err)
	}
	b, _ := os.ReadFile(certPath)
	fi, _ := os.Stat(certPath)
	if string(b) != string(newC)+string(newK) || fi.Mode().Perm() != 0o600 {
		t.Errorf("file %v:\n%s", fi.Mode(), b)
	}

	// Refused by HAProxy: the file goes back.
	refuse = true
	c3, k3 := testCert(t, "a.test", now.Add(-time.Hour), now.Add(time.Hour))
	if _, err := d.ReplaceCertificate(ctx, certPath, append(c3, k3...)); !errors.Is(err, ErrInvalid) {
		t.Errorf("refused: %v", err)
	}
	if b2, _ := os.ReadFile(certPath); string(b2) != string(b) {
		t.Error("file not put back")
	}
	// Not in the configuration, or a bad bundle: nothing is touched.
	other := filepath.Join(dir, "other.pem")
	if _, err := d.ReplaceCertificate(ctx, other, append(c3, k3...)); !errors.Is(err, ErrNotFound) {
		t.Errorf("unreferenced: %v", err)
	}
	if _, err := os.Stat(other); err == nil {
		t.Error("unreferenced file created")
	}
	_, wrongK := testCert(t, "x", now.Add(-time.Hour), now.Add(time.Hour))
	n := len(s.commands())
	if _, err := d.ReplaceCertificate(ctx, certPath, append(c3, wrongK...)); !errors.Is(err, ErrInvalid) {
		t.Errorf("mismatch: %v", err)
	}
	if len(s.commands()) != n {
		t.Error("a mismatched pair reached HAProxy")
	}
}
