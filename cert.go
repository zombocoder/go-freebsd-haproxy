package haproxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"os"
	"strings"
	"time"
)

// Certificate describes a certificate and key file for TLS termination.
// It never holds the key.
type Certificate struct {
	// Path of the PEM file HAProxy loads.
	Path string
	// Fingerprint is the hex SHA-256 of the leaf certificate (DER).
	Fingerprint string
	Subject     string
	DNSNames    []string
	NotBefore   time.Time
	NotAfter    time.Time
}

// ParseCertificate checks a PEM bundle for HAProxy: the certificates,
// leaf first, and exactly one unencrypted private key that belongs to
// the leaf, valid at now. It returns the bundle re-encoded (blocks only,
// no comments or headers, certificates then key) and its description.
// Errors never contain key material.
func ParseCertificate(bundle []byte, now time.Time) ([]byte, Certificate, error) {
	const op = "parse certificate"
	var certs, keys []*pem.Block
	rest := bundle
	for {
		var b *pem.Block
		b, rest = pem.Decode(rest)
		if b == nil {
			break
		}
		switch {
		case len(b.Headers) > 0:
			return nil, Certificate{}, opErr(op, ErrInvalid, "PEM headers (an encrypted key?) are not supported", nil)
		case b.Type == "CERTIFICATE":
			certs = append(certs, b)
		case b.Type == "PRIVATE KEY", b.Type == "RSA PRIVATE KEY", b.Type == "EC PRIVATE KEY":
			keys = append(keys, b)
		case b.Type == "ENCRYPTED PRIVATE KEY":
			return nil, Certificate{}, opErr(op, ErrInvalid, "encrypted keys are not supported", nil)
		default:
			return nil, Certificate{}, opErr(op, ErrInvalid, "unexpected PEM block "+b.Type, nil)
		}
	}
	if strings.TrimSpace(string(rest)) != "" && bytes.Contains(rest, []byte("-----BEGIN")) {
		return nil, Certificate{}, opErr(op, ErrInvalid, "a PEM block could not be read", nil)
	}
	if len(certs) == 0 || len(keys) != 1 {
		return nil, Certificate{}, opErr(op, ErrInvalid, "need at least one certificate and exactly one private key", nil)
	}
	var out bytes.Buffer
	for _, b := range certs {
		pem.Encode(&out, &pem.Block{Type: b.Type, Bytes: b.Bytes})
	}
	certPEM := bytes.Clone(out.Bytes())
	pem.Encode(&out, &pem.Block{Type: keys[0].Type, Bytes: keys[0].Bytes})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: keys[0].Type, Bytes: keys[0].Bytes})
	if _, err := tls.X509KeyPair(certPEM, keyPEM); err != nil {
		// The error of X509KeyPair names no key bytes.
		return nil, Certificate{}, opErr(op, ErrInvalid, "the key does not match the certificate: "+err.Error(), nil)
	}
	leaf, err := x509.ParseCertificate(certs[0].Bytes)
	if err != nil {
		return nil, Certificate{}, opErr(op, ErrInvalid, "leaf certificate: "+err.Error(), nil)
	}
	switch {
	case now.Before(leaf.NotBefore):
		return nil, Certificate{}, opErr(op, ErrInvalid, "the certificate is not valid before "+leaf.NotBefore.UTC().Format(time.RFC3339), nil)
	case now.After(leaf.NotAfter):
		return nil, Certificate{}, opErr(op, ErrInvalid, "the certificate expired at "+leaf.NotAfter.UTC().Format(time.RFC3339), nil)
	}
	sum := sha256.Sum256(leaf.Raw)
	return out.Bytes(), Certificate{
		Fingerprint: hex.EncodeToString(sum[:]),
		Subject:     leaf.Subject.String(),
		DNSNames:    leaf.DNSNames,
		NotBefore:   leaf.NotBefore,
		NotAfter:    leaf.NotAfter,
	}, nil
}

// SetCertificate replaces, in the running worker, the certificate HAProxy
// loaded from path: "set ssl cert" with the bundle, then "commit ssl
// cert". The file is not touched. The bundle should come from
// ParseCertificate: HAProxy does not check that the key matches.
func (r Runtime) SetCertificate(ctx context.Context, path string, bundle []byte) error {
	const op = "set ssl cert"
	if !reFile.MatchString(path) {
		return opErr(op, ErrInvalid, "path", nil)
	}
	a, err := socketExchange(ctx, op, r.Socket, "set ssl cert "+path, bundle)
	if err != nil {
		return err
	}
	if !strings.Contains(a, "Transaction created") && !strings.Contains(a, "Transaction updated") {
		if err := answerError(op, a); err != nil {
			return err
		}
		return opErr(op, ErrInvalid, firstLine(strings.TrimSpace(a)), nil)
	}
	c, err := socketCommand(ctx, "commit ssl cert", r.Socket, "commit ssl cert "+path)
	if err != nil {
		// Whether the commit happened is not known.
		return opErr("commit ssl cert", ErrIndeterminate, "", err)
	}
	if !strings.Contains(c, "Success!") {
		socketCommand(ctx, "abort ssl cert", r.Socket, "abort ssl cert "+path)
		return opErr("commit ssl cert", ErrInvalid, firstLine(strings.TrimSpace(c)), nil)
	}
	return nil
}

// ReplaceCertificate installs a new certificate and key for a TLS
// listener without a reload. path must be one of the certificates of the
// active configuration. The bundle is checked with ParseCertificate,
// written to path atomically (keeping the file's mode, 0600 when it is
// laxer), and loaded into the running worker. When HAProxy refuses it,
// the previous file is put back.
func (d *Deployer) ReplaceCertificate(ctx context.Context, path string, bundle []byte) (Certificate, error) {
	const op = "replace certificate"
	if !d.mu.TryLock() {
		return Certificate{}, opErr(op, ErrBusy, "an activation is running", nil)
	}
	defer d.mu.Unlock()
	if d.Runtime.Socket == "" {
		return Certificate{}, opErr(op, ErrInvalid, "no Runtime socket configured", nil)
	}
	if !reFile.MatchString(path) {
		return Certificate{}, opErr(op, ErrInvalid, "path", nil)
	}
	norm, cert, err := ParseCertificate(bundle, time.Now())
	if err != nil {
		return Certificate{}, err
	}
	cert.Path = path
	cfg, err := os.ReadFile(d.ConfigPath)
	if err != nil {
		return Certificate{}, fileErr("read config", err)
	}
	if !referencesCert(cfg, path) {
		return Certificate{}, opErr(op, ErrNotFound, path+" is not a certificate of the active configuration", nil)
	}
	old, err := os.ReadFile(path)
	if err != nil {
		return Certificate{}, fileErr("read certificate", err)
	}
	mode := os.FileMode(0o600)
	if fi, err := os.Stat(path); err == nil {
		mode = fi.Mode().Perm() & 0o600
	}
	if err := writeFile(path, norm, mode); err != nil {
		return Certificate{}, fileErr("write certificate", err)
	}
	if err := d.Runtime.SetCertificate(ctx, path, norm); err != nil {
		if errors.Is(err, ErrIndeterminate) {
			// The file holds the new certificate, which is valid; the
			// running worker may hold either.
			return cert, err
		}
		if perr := writeFile(path, old, mode); perr != nil {
			return Certificate{}, opErr(op, ErrPartial, "HAProxy refused the certificate and the previous file could not be put back", perr)
		}
		return Certificate{}, err
	}
	return cert, nil
}

func referencesCert(cfg []byte, path string) bool {
	for _, line := range strings.Split(string(cfg), "\n") {
		t := strings.Fields(line)
		if len(t) == 0 || t[0] != "bind" {
			continue
		}
		for i := 0; i+1 < len(t); i++ {
			if t[i] == "crt" && t[i+1] == path {
				return true
			}
		}
	}
	return false
}
