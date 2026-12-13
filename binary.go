package haproxy

// This is the only file that runs a program: the HAProxy binary named
// by Binary.Path, with fixed argument lists, never through a shell.

import (
	"bufio"
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"
)

// Binary is an installed HAProxy executable.
type Binary struct {
	// Path is the absolute path of the executable.
	Path string
}

// DefaultBinary is the FreeBSD package's location (net/haproxy).
var DefaultBinary = Binary{Path: "/usr/local/sbin/haproxy"}

// MinVersion is the oldest HAProxy this package supports: the master
// CLI's reload reports its outcome since 2.7.
var MinVersion = Version{Major: 2, Minor: 7}

const maxOutput = 1 << 20

func (b Binary) run(ctx context.Context, op string, args ...string) (out []byte, exit int, err error) {
	if !reFile.MatchString(b.Path) {
		return nil, 0, opErr(op, ErrInvalid, "binary path "+strconv.Quote(b.Path), nil)
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, time.Minute)
		defer cancel()
	}
	cmd := exec.CommandContext(ctx, b.Path, args...)
	cmd.Env = []string{"PATH=/sbin:/bin:/usr/sbin:/usr/bin"}
	var buf limitedBuffer
	cmd.Stdout, cmd.Stderr = &buf, &buf
	err = cmd.Run()
	var ee *exec.ExitError
	switch {
	case err == nil:
		return buf.Bytes(), 0, nil
	case ctx.Err() != nil:
		return buf.Bytes(), -1, opErr(op, ErrUnavailable, "", ctx.Err())
	case errors.As(err, &ee):
		return buf.Bytes(), ee.ExitCode(), nil
	case errors.Is(err, os.ErrNotExist):
		return nil, -1, opErr(op, ErrNotFound, b.Path, err)
	case errors.Is(err, os.ErrPermission):
		return nil, -1, opErr(op, ErrDenied, b.Path, err)
	}
	return nil, -1, opErr(op, ErrUnavailable, b.Path, err)
}

type limitedBuffer struct{ bytes.Buffer }

// Write keeps the first maxOutput bytes and drops the rest.
func (l *limitedBuffer) Write(p []byte) (int, error) {
	if room := maxOutput - l.Len(); room < len(p) {
		if room > 0 {
			l.Buffer.Write(p[:room])
		}
		return len(p), nil
	}
	return l.Buffer.Write(p)
}

// Version is an HAProxy release number.
type Version struct {
	Major, Minor, Patch int
}

func (v Version) String() string { return fmt.Sprintf("%d.%d.%d", v.Major, v.Minor, v.Patch) }

// AtLeast reports whether v is o or later.
func (v Version) AtLeast(o Version) bool {
	return slices.Compare([]int{v.Major, v.Minor, v.Patch}, []int{o.Major, o.Minor, o.Patch}) >= 0
}

// Capabilities describe the installed binary, read from `haproxy -vv`.
type Capabilities struct {
	Version Version
	// Release is the full version string, e.g. "3.4.4-7f03ae6 2026/08/27".
	Release string
	// SSLBuilt and SSLRunning are the TLS library the binary was built
	// with and the one it loads.
	SSLBuilt, SSLRunning string
	// TLSVersions the TLS library supports, e.g. ["TLSv1.2", "TLSv1.3"].
	TLSVersions []string
	// Features enabled at build time ("OPENSSL", "KQUEUE", "QUIC", ...).
	Features []string
	// Multiplexers available: "h1", "h2", "quic", ...
	Multiplexers []string
}

// Has reports whether a build feature is enabled.
func (c Capabilities) Has(feature string) bool { return slices.Contains(c.Features, feature) }

var (
	reVersion = regexp.MustCompile(`^HA-?Proxy version ((\d+)\.(\d+)\.(\d+)\S*(?: \d{4}/\d\d/\d\d)?)`)
	reMux     = regexp.MustCompile(`^\s+(\S+) : mode=`)
)

// Capabilities runs `haproxy -vv` and parses it.
func (b Binary) Capabilities(ctx context.Context) (Capabilities, error) {
	out, exit, err := b.run(ctx, "capabilities", "-vv")
	if err != nil {
		return Capabilities{}, err
	}
	if exit != 0 {
		return Capabilities{}, opErr("capabilities", ErrUnavailable, string(out), nil)
	}
	return parseCapabilities(out)
}

func parseCapabilities(out []byte) (Capabilities, error) {
	var c Capabilities
	sc := bufio.NewScanner(bytes.NewReader(out))
	sc.Buffer(make([]byte, 64<<10), maxOutput)
	for sc.Scan() {
		line := sc.Text()
		key, val, _ := strings.Cut(line, " : ")
		switch {
		case reVersion.MatchString(line):
			m := reVersion.FindStringSubmatch(line)
			c.Release = m[1]
			c.Version.Major, _ = strconv.Atoi(m[2])
			c.Version.Minor, _ = strconv.Atoi(m[3])
			c.Version.Patch, _ = strconv.Atoi(m[4])
		case key == "Feature list":
			for _, f := range strings.Fields(val) {
				if name, ok := strings.CutPrefix(f, "+"); ok {
					c.Features = append(c.Features, name)
				}
			}
		case key == "Built with SSL library version":
			c.SSLBuilt = val
		case key == "Running on SSL library version":
			c.SSLRunning = val
		case key == "SSL library supports":
			c.TLSVersions = strings.Fields(val)
		case reMux.MatchString(line) && !strings.Contains(line, "<default>"):
			c.Multiplexers = append(c.Multiplexers, reMux.FindStringSubmatch(line)[1])
		}
	}
	if c.Release == "" {
		return c, opErr("capabilities", ErrUnsupported, "no version line in haproxy -vv", nil)
	}
	return c, nil
}

// CheckReport is what `haproxy -c` said about a configuration.
type CheckReport struct {
	// Valid is true when HAProxy accepted the file.
	Valid bool
	// Warnings and Alerts are HAProxy's messages, without the process id.
	Warnings []string
	Alerts   []string
}

var reMessage = regexp.MustCompile(`^\[(WARNING|ALERT|NOTICE)\]\s+\(\d+\)\s+:\s?(.*)$`)

// Check runs `haproxy -c -f path`. A file HAProxy refuses gives a report
// with Valid false and an error wrapping ErrInvalid with the alerts.
func (b Binary) Check(ctx context.Context, path string) (CheckReport, error) {
	if !reFile.MatchString(path) {
		return CheckReport{}, opErr("check", ErrInvalid, "path "+strconv.Quote(path), nil)
	}
	out, exit, err := b.run(ctx, "check", "-c", "-f", path)
	if err != nil {
		return CheckReport{}, err
	}
	r := parseCheck(out)
	r.Valid = exit == 0
	if !r.Valid {
		detail := strings.Join(r.Alerts, "; ")
		if detail == "" {
			detail = strings.TrimSpace(string(out))
		}
		return r, opErr("check", ErrInvalid, detail, nil)
	}
	return r, nil
}

func parseCheck(out []byte) CheckReport {
	var r CheckReport
	for line := range strings.SplitSeq(string(out), "\n") {
		m := reMessage.FindStringSubmatch(strings.TrimRight(line, "\r"))
		if m == nil {
			continue
		}
		switch m[1] {
		case "WARNING":
			r.Warnings = append(r.Warnings, m[2])
		case "ALERT":
			r.Alerts = append(r.Alerts, m[2])
		}
	}
	return r
}

// StartOptions name the files of a master-worker HAProxy.
type StartOptions struct {
	// ConfigPath is the configuration file to load.
	ConfigPath string
	// MasterSocket is created for the master CLI (mode 0600).
	MasterSocket string
	// PIDFile receives the master's process id.
	PIDFile string
}

// Start runs HAProxy in master-worker mode in the background (`-W -D`)
// and returns once it has started, or with the alerts that stopped it.
// For services managed by rc(8), use the rc script instead and give it
// the same -S socket.
func (b Binary) Start(ctx context.Context, o StartOptions) (CheckReport, error) {
	for _, p := range []string{o.ConfigPath, o.MasterSocket, o.PIDFile} {
		if !reFile.MatchString(p) {
			return CheckReport{}, opErr("start", ErrInvalid, "path "+strconv.Quote(p), nil)
		}
	}
	out, exit, err := b.run(ctx, "start", "-W", "-D", "-S", o.MasterSocket+",mode,600", "-f", o.ConfigPath, "-p", o.PIDFile)
	if err != nil {
		return CheckReport{}, err
	}
	r := parseCheck(out)
	r.Valid = exit == 0
	if !r.Valid {
		return r, opErr("start", ErrInvalid, strings.Join(r.Alerts, "; "), nil)
	}
	return r, nil
}
