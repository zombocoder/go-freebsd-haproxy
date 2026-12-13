package haproxy

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sync"
)

// Outcome is what an activation did.
type Outcome string

// Activation outcomes.
const (
	// OutcomeApplied: the new configuration is in the file and served by a
	// new worker.
	OutcomeApplied Outcome = "applied"
	// OutcomeUnchanged: the file already held this configuration; nothing
	// was done.
	OutcomeUnchanged Outcome = "unchanged"
	// OutcomeRefused: HAProxy refused the configuration (check or reload);
	// the previous configuration is in the file and still served.
	OutcomeRefused Outcome = "refused"
)

// Activation reports one activation.
type Activation struct {
	Outcome Outcome
	// Digest of the configuration now in the file, and of the one before.
	Digest, PreviousDigest string
	// Check is HAProxy's report on the new configuration.
	Check CheckReport
	// Reload is the master's answer, when a reload was made.
	Reload *ReloadResult
	// Workers are the current workers after the activation.
	Workers []Process
}

// Deployer activates configurations of one master-worker HAProxy. It
// serializes its own activations; it cannot see writers outside it.
type Deployer struct {
	Binary Binary
	// ConfigPath is the file the master loads. The previous version is
	// kept at ConfigPath + ".previous".
	ConfigPath string
	// Master is the master CLI of the running HAProxy.
	Master Master

	mu sync.Mutex
}

func digest(b []byte) string {
	s := sha256.Sum256(b)
	return hex.EncodeToString(s[:])
}

// Active returns the configuration in the file now.
func (d *Deployer) Active() (Rendered, error) {
	b, err := os.ReadFile(d.ConfigPath)
	if err != nil {
		return Rendered{}, fileErr("read config", err)
	}
	return Rendered{Text: b, Digest: digest(b)}, nil
}

func fileErr(op string, err error) error {
	switch {
	case errors.Is(err, os.ErrNotExist):
		return opErr(op, ErrNotFound, "", err)
	case errors.Is(err, os.ErrPermission):
		return opErr(op, ErrDenied, "", err)
	}
	return opErr(op, ErrUnavailable, "", err)
}

// writeFile writes atomically: a temporary file in the same directory,
// synced, renamed over path, directory synced.
func writeFile(path string, data []byte, perm os.FileMode) error {
	dir := filepath.Dir(path)
	f, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer os.Remove(tmp)
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Chmod(perm); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmp, path); err != nil {
		return err
	}
	if df, err := os.Open(dir); err == nil {
		df.Sync()
		df.Close()
	}
	return nil
}

// Activate makes r the running configuration:
//
//  1. if the file already holds r: OutcomeUnchanged, nothing else;
//  2. r is written next to the file and checked with `haproxy -c`; if
//     refused: OutcomeRefused and an error wrapping ErrInvalid, nothing
//     changed;
//  3. the current file is kept as .previous and r replaces it;
//  4. the master reloads; if the reload fails (e.g. an address cannot be
//     bound, which the check does not try), the previous file is put back,
//     the old workers keep serving: OutcomeRefused, error wrapping
//     ErrInvalid;
//  5. a new worker must be running: OutcomeApplied.
//
// An error wrapping ErrIndeterminate means the reload's outcome is not
// known; ErrPartial means the file could not be put back after a failed
// reload. Observe before retrying in both cases.
func (d *Deployer) Activate(ctx context.Context, r Rendered) (Activation, error) {
	if !d.mu.TryLock() {
		return Activation{}, opErr("activate", ErrBusy, "another activation is running", nil)
	}
	defer d.mu.Unlock()
	if !reFile.MatchString(d.ConfigPath) {
		return Activation{}, opErr("activate", ErrInvalid, "config path", nil)
	}
	if digest(r.Text) != r.Digest {
		return Activation{}, opErr("activate", ErrInvalid, "digest does not match the text", nil)
	}
	cur, err := os.ReadFile(d.ConfigPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return Activation{}, fileErr("read config", err)
	}
	a := Activation{Digest: r.Digest}
	if cur != nil {
		a.PreviousDigest = digest(cur)
	}
	if cur != nil && bytes.Equal(cur, r.Text) {
		a.Outcome = OutcomeUnchanged
		return a, nil
	}

	staged := d.ConfigPath + ".staged"
	if err := writeFile(staged, r.Text, 0o640); err != nil {
		return a, fileErr("stage config", err)
	}
	defer os.Remove(staged)
	a.Check, err = d.Binary.Check(ctx, staged)
	if err != nil {
		a.Outcome, a.Digest = OutcomeRefused, a.PreviousDigest
		return a, err
	}

	before, err := d.Master.Processes(ctx)
	if err != nil {
		return a, err
	}
	prevPath := d.ConfigPath + ".previous"
	prevBefore, err := os.ReadFile(prevPath)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return a, fileErr("read previous config", err)
	}
	if cur != nil {
		if err := writeFile(prevPath, cur, 0o640); err != nil {
			return a, fileErr("keep previous config", err)
		}
	}
	if err := writeFile(d.ConfigPath, r.Text, 0o640); err != nil {
		return a, fileErr("write config", err)
	}

	res, err := d.Master.Reload(ctx)
	if err != nil {
		// The file holds r; whether the master loaded it is not known.
		return a, opErr("activate", ErrIndeterminate, "reload: "+err.Error(), err)
	}
	a.Reload = &res
	if !res.Success {
		a.Outcome, a.Digest = OutcomeRefused, a.PreviousDigest
		// Put both files back as they were: the configuration and the one
		// kept before it.
		var putBack error
		if cur == nil {
			os.Remove(d.ConfigPath)
		} else {
			putBack = writeFile(d.ConfigPath, cur, 0o640)
		}
		if putBack == nil {
			if prevBefore == nil {
				os.Remove(prevPath)
			} else {
				putBack = writeFile(prevPath, prevBefore, 0o640)
			}
		}
		if putBack != nil {
			return a, opErr("activate", ErrPartial,
				"reload refused and the files could not be put back; the old workers serve the previous configuration", putBack)
		}
		return a, opErr("activate", ErrInvalid, "reload refused: "+res.Log, nil)
	}

	after, err := d.Master.Processes(ctx)
	if err != nil {
		return a, opErr("activate", ErrIndeterminate, "reloaded, but the workers could not be listed", err)
	}
	oldPIDs := map[int]bool{}
	for _, p := range before {
		oldPIDs[p.PID] = true
	}
	for _, p := range after {
		if p.Role == "worker" && !p.Old {
			a.Workers = append(a.Workers, p)
		}
	}
	if !slices.ContainsFunc(a.Workers, func(p Process) bool { return !oldPIDs[p.PID] }) {
		return a, opErr("activate", ErrIndeterminate, fmt.Sprintf("reload reported success but no new worker is listed (%d workers)", len(a.Workers)), nil)
	}
	a.Outcome = OutcomeApplied
	return a, nil
}

// Restore activates the configuration kept at ConfigPath + ".previous".
// Afterwards .previous holds the configuration it replaced, so a second
// Restore returns to it.
func (d *Deployer) Restore(ctx context.Context) (Activation, error) {
	b, err := os.ReadFile(d.ConfigPath + ".previous")
	if err != nil {
		return Activation{}, fileErr("read previous config", err)
	}
	return d.Activate(ctx, Rendered{Text: b, Digest: digest(b)})
}
