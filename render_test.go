package haproxy

import (
	"bytes"
	"encoding/json"
	"flag"
	"net/netip"
	"os"
	"strings"
	"testing"
)

var update = flag.Bool("update", false, "rewrite golden files")

func TestGolden(t *testing.T) {
	r, err := Render(sample())
	if err != nil {
		t.Fatal(err)
	}
	const golden = "testdata/sample.cfg"
	if *update {
		if err := os.WriteFile(golden, r.Text, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(golden)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(r.Text, want) {
		t.Errorf("rendered configuration differs from %s (run with -update if intended):\n%s", golden, r.Text)
	}
	r2, _ := Render(sample())
	if r2.Digest != r.Digest || digest(r.Text) != r.Digest {
		t.Error("rendering is not deterministic")
	}
}

func TestRouteOrder(t *testing.T) {
	rs := orderRoutes([]Route{
		{ID: "host", Hosts: []string{"x"}},
		{ID: "short", Hosts: []string{"x"}, PathPrefix: "/a/"},
		{ID: "long", Hosts: []string{"x"}, PathPrefix: "/a/b/"},
		{ID: "exact", Hosts: []string{"x"}, PathExact: "/a"},
		{ID: "low", Hosts: []string{"x"}, PathExact: "/z", Priority: -1},
		{ID: "high", Hosts: []string{"x"}, Priority: 5},
	})
	var got []string
	for _, r := range rs {
		got = append(got, r.ID)
	}
	if want := "high exact long short host low"; strings.Join(got, " ") != want {
		t.Errorf("order %v, want %s", got, want)
	}
}

func TestRenderDetails(t *testing.T) {
	c := sample()
	c.Global.TLSMinVersion = "1.3"
	c.Frontends[0].Binds = append(c.Frontends[0].Binds, Bind{Address: netip.MustParseAddrPort("[2001:db8::1]:8080")})
	c.Backends[0].Servers[0].State = StateDrain
	r, err := Render(c)
	if err != nil {
		t.Fatal(err)
	}
	text := string(r.Text)
	for _, want := range []string{
		"ssl-default-bind-options ssl-min-ver TLSv1.3",
		"bind [2001:db8::1]:8080",
		"server a1 127.0.0.11:8081 weight 0",
		"http-request del-header X-Forwarded-For unless { src 10.20.0.0/24 }",
		"default_backend _refuse_http",
		"backend _refuse_http",
		"use_backend a if { var(txn.host) -m str b.test } { path -m str /api/health }",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("missing %q", want)
		}
	}
	// The exact route comes before the prefix route of the same host.
	if strings.Index(text, "path -m str /api/health") > strings.Index(text, "path -m beg /api/") {
		t.Error("exact path rendered after the prefix")
	}
	// No refusing backend when every HTTP frontend has a default.
	c = sample()
	c.Frontends[0].DefaultBackend = "a"
	r, _ = Render(c)
	if strings.Contains(string(r.Text), refuseBackend) {
		t.Error("refusing backend rendered without use")
	}
}

func TestJSONRoundTrip(t *testing.T) {
	c := sample()
	b, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), `"interval":"1s"`) {
		t.Errorf("durations not written as text: %s", b)
	}
	var back Config
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&back); err != nil {
		t.Fatal(err)
	}
	r1, _ := Render(c)
	r2, err := Render(&back)
	if err != nil || r1.Digest != r2.Digest {
		t.Errorf("JSON round trip changed the configuration: %v", err)
	}
}

func TestForwardingHeaders(t *testing.T) {
	r, err := Render(sample())
	if err != nil {
		t.Fatal(err)
	}
	text := string(r.Text)
	web := text[strings.Index(text, "frontend web"):strings.Index(text, "frontend upstream")]
	up := text[strings.Index(text, "frontend upstream"):strings.Index(text, "frontend tcp")]
	for _, h := range forwardingHeaders {
		if !strings.Contains(web, "http-request del-header "+h+" unless { src 10.20.0.0/24 }\n") {
			t.Errorf("web: %s not removed for untrusted clients", h)
		}
		if !strings.Contains(up, "http-request del-header "+h+"\n") {
			t.Errorf("upstream: %s not removed", h)
		}
	}
	if !strings.Contains(web, "set-header X-Forwarded-Proto https if { ssl_fc } !{ req.hdr(x-forwarded-proto) -m found }") ||
		!strings.Contains(up, "set-header X-Forwarded-Proto https if { ssl_fc }\n") {
		t.Error("X-Forwarded-Proto")
	}
}
