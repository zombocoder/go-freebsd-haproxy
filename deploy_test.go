package haproxy

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

// fakeMaster behaves like the master CLI: a reload succeeds and starts a
// new worker unless the configuration file contains BINDFAIL, in which
// case the previous worker keeps serving, listed as old.
type fakeMaster struct {
	mu      sync.Mutex
	config  string
	worker  int
	old     []int
	reloads int
	silent  bool
}

func (f *fakeMaster) answer(cmd string) string {
	f.mu.Lock()
	defer f.mu.Unlock()
	switch cmd {
	case "show proc":
		var b strings.Builder
		fmt.Fprintf(&b, "#<PID>          <type>          <reloads>       <uptime>        <version>\n")
		fmt.Fprintf(&b, "100             master          %d [failed: 0]   0d00h00m05s     3.4.4\n# workers\n", f.reloads)
		if f.worker != 0 {
			fmt.Fprintf(&b, "%d             worker          0               0d00h00m01s     3.4.4\n", f.worker)
		}
		b.WriteString("# old workers\n")
		for _, p := range f.old {
			fmt.Fprintf(&b, "%d             worker          1               0d00h00m04s     3.4.4\n", p)
		}
		return b.String()
	case "reload":
		if f.silent {
			return ""
		}
		f.reloads++
		text, _ := os.ReadFile(f.config)
		if strings.Contains(string(text), "BINDFAIL") {
			f.old, f.worker = []int{f.worker}, 0
			return "Success=0\n--\n[ALERT]    (9) : Binding [x:1] for frontend f: cannot bind socket\n"
		}
		f.worker++
		return "Success=1\n--\n[NOTICE]   (100) : Loading success.\n"
	}
	return "Unknown command\n"
}

func newDeployer(t *testing.T) (*Deployer, *fakeMaster) {
	dir := t.TempDir()
	cfg := filepath.Join(dir, "haproxy.conf")
	fm := &fakeMaster{config: cfg, worker: 200}
	s := newFakeSocket(t, fm.answer)
	// The fake check refuses a file containing BADSYNTAX.
	b := fakeBinary(t, `
f="$3"
if grep -q BADSYNTAX "$f"; then echo "[ALERT]    (7) : config : parsing [$f:1] : unknown keyword 'BADSYNTAX'"; exit 1; fi
echo "Configuration file is valid"
`)
	return &Deployer{Binary: b, ConfigPath: cfg, Master: Master{Socket: s.path}}, fm
}

func rendered(text string) Rendered {
	return Rendered{Text: []byte(text), Digest: digest([]byte(text))}
}

func TestActivate(t *testing.T) {
	d, fm := newDeployer(t)
	ctx := context.Background()
	if err := os.WriteFile(d.ConfigPath, []byte("v1\n"), 0o640); err != nil {
		t.Fatal(err)
	}

	a, err := d.Activate(ctx, rendered("v2\n"))
	if err != nil || a.Outcome != OutcomeApplied || a.PreviousDigest != digest([]byte("v1\n")) || len(a.Workers) != 1 || a.Workers[0].PID != 201 {
		t.Fatalf("v2: %+v %v", a, err)
	}
	if b, _ := os.ReadFile(d.ConfigPath + ".previous"); string(b) != "v1\n" {
		t.Errorf("previous %q", b)
	}

	a, err = d.Activate(ctx, rendered("v2\n"))
	if err != nil || a.Outcome != OutcomeUnchanged || fm.reloads != 1 {
		t.Errorf("same again: %+v %v (reloads %d)", a, err, fm.reloads)
	}

	// Refused by the check: nothing changes, no reload.
	a, err = d.Activate(ctx, rendered("BADSYNTAX\n"))
	if !errors.Is(err, ErrInvalid) || a.Outcome != OutcomeRefused || fm.reloads != 1 || len(a.Check.Alerts) != 1 {
		t.Errorf("bad syntax: %+v %v", a, err)
	}
	if b, _ := os.ReadFile(d.ConfigPath); string(b) != "v2\n" {
		t.Errorf("file changed by a refused check: %q", b)
	}

	// Refused by the reload: the file goes back, the old worker serves.
	a, err = d.Activate(ctx, rendered("BINDFAIL\n"))
	if !errors.Is(err, ErrInvalid) || a.Outcome != OutcomeRefused || a.Reload == nil || a.Reload.Success || a.Digest != digest([]byte("v2\n")) {
		t.Errorf("bind failure: %+v %v", a, err)
	}
	if b, _ := os.ReadFile(d.ConfigPath); string(b) != "v2\n" {
		t.Errorf("file not put back: %q", b)
	}
	if b, _ := os.ReadFile(d.ConfigPath + ".previous"); string(b) != "v1\n" {
		t.Errorf("previous not put back: %q", b)
	}

	// The next good configuration is applied normally.
	a, err = d.Activate(ctx, rendered("v3\n"))
	if err != nil || a.Outcome != OutcomeApplied {
		t.Errorf("v3: %+v %v", a, err)
	}

	// Restore goes back to v2, and again to v3.
	if a, err = d.Restore(ctx); err != nil || a.Digest != digest([]byte("v2\n")) {
		t.Errorf("restore: %+v %v", a, err)
	}
	if a, err = d.Restore(ctx); err != nil || a.Digest != digest([]byte("v3\n")) {
		t.Errorf("restore twice: %+v %v", a, err)
	}

	// No leftovers next to the file.
	entries, _ := os.ReadDir(filepath.Dir(d.ConfigPath))
	for _, e := range entries {
		if n := e.Name(); n != "haproxy.conf" && n != "haproxy.conf.previous" {
			t.Errorf("leftover %s", n)
		}
	}
}

func TestActivateIndeterminate(t *testing.T) {
	d, fm := newDeployer(t)
	fm.silent = true
	a, err := d.Activate(context.Background(), rendered("v1\n"))
	if !errors.Is(err, ErrIndeterminate) || a.Outcome != "" {
		t.Errorf("%+v %v", a, err)
	}
}

func TestActivateChecksDigest(t *testing.T) {
	d, _ := newDeployer(t)
	if _, err := d.Activate(context.Background(), Rendered{Text: []byte("x"), Digest: "00"}); !errors.Is(err, ErrInvalid) {
		t.Error(err)
	}
}

func TestActivateBusy(t *testing.T) {
	d, _ := newDeployer(t)
	d.mu.Lock()
	defer d.mu.Unlock()
	if _, err := d.Activate(context.Background(), rendered("v1\n")); !errors.Is(err, ErrBusy) {
		t.Error(err)
	}
}
