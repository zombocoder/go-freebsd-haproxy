package haproxy

import (
	"context"
	"errors"
	"os"
	"slices"
	"testing"
)

func TestCapabilities(t *testing.T) {
	out, err := os.ReadFile("testdata/vv-3.4.4-freebsd15.1.txt")
	if err != nil {
		t.Fatal(err)
	}
	c, err := parseCapabilities(out)
	if err != nil {
		t.Fatal(err)
	}
	if c.Version != (Version{3, 4, 4}) || c.Release != "3.4.4-7f03ae6 2026/08/27" {
		t.Errorf("version %v %q", c.Version, c.Release)
	}
	if !c.Version.AtLeast(MinVersion) || (Version{2, 6, 9}).AtLeast(MinVersion) {
		t.Error("AtLeast")
	}
	if c.SSLBuilt != "OpenSSL 3.5.9 29 Sep 2026" || c.SSLRunning != "OpenSSL 3.5.6 7 Apr 2026" {
		t.Errorf("ssl %q %q", c.SSLBuilt, c.SSLRunning)
	}
	if !slices.Contains(c.TLSVersions, "TLSv1.3") {
		t.Errorf("tls %v", c.TLSVersions)
	}
	if !c.Has("OPENSSL") || !c.Has("KQUEUE") || c.Has("EPOLL") {
		t.Errorf("features %v", c.Features)
	}
	if !slices.Contains(c.Multiplexers, "h1") || !slices.Contains(c.Multiplexers, "h2") || slices.Contains(c.Multiplexers, "<default>") {
		t.Errorf("multiplexers %v", c.Multiplexers)
	}
	b := fakeBinary(t, `[ "$1" = -vv ] || exit 2; cat testdata/vv-3.4.4-freebsd15.1.txt`)
	if got, err := b.Capabilities(context.Background()); err != nil || got.Version != c.Version {
		t.Errorf("Capabilities via the binary: %+v %v", got, err)
	}
	if _, err := parseCapabilities([]byte("something else\n")); !errors.Is(err, ErrUnsupported) {
		t.Errorf("garbage: %v", err)
	}
}

func TestCheck(t *testing.T) {
	b := fakeBinary(t, `
case "$*" in
  *-c\ -f\ /tmp/hpx-ok.cfg) echo '[WARNING]  (11) : config : something deprecated'; echo 'Configuration file is valid'; exit 0;;
  *-c\ -f\ /tmp/hpx-bad.cfg) echo '[ALERT]    (12) : config : parsing [/tmp/hpx-bad.cfg:3] : unknown keyword'; echo '[ALERT]    (12) : config : Fatal errors found.'; exit 1;;
esac
exit 3
`)
	ctx := context.Background()
	r, err := b.Check(ctx, "/tmp/hpx-ok.cfg")
	if err != nil || !r.Valid || len(r.Warnings) != 1 || r.Warnings[0] != "config : something deprecated" {
		t.Errorf("ok: %+v %v", r, err)
	}
	r, err = b.Check(ctx, "/tmp/hpx-bad.cfg")
	if !errors.Is(err, ErrInvalid) || r.Valid || len(r.Alerts) != 2 {
		t.Errorf("bad: %+v %v", r, err)
	}
	if _, err := b.Check(ctx, "/tmp/with space.cfg"); !errors.Is(err, ErrInvalid) {
		t.Errorf("unsafe path: %v", err)
	}
	if _, err := (Binary{Path: "/nonexistent/haproxy"}).Check(ctx, "/tmp/x.cfg"); !errors.Is(err, ErrNotFound) {
		t.Errorf("missing binary: %v", err)
	}
	if _, err := (Binary{Path: "haproxy"}).Check(ctx, "/tmp/x.cfg"); !errors.Is(err, ErrInvalid) {
		t.Errorf("relative binary: %v", err)
	}
}
