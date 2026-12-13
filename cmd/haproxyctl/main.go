// Command haproxyctl renders, checks and activates HAProxy
// configurations from a JSON model, and observes and drains servers.
//
//	haproxyctl capabilities [--json]
//	haproxyctl render --file MODEL.json
//	haproxyctl check [--config FILE]
//	haproxyctl activate --file MODEL.json [--config FILE] [--master SOCK] [--apply] [--json]
//	haproxyctl restore [--config FILE] [--master SOCK] --apply
//	haproxyctl status [--runtime SOCK] [--json]
//	haproxyctl processes [--master SOCK] [--json]
//	haproxyctl server [--runtime SOCK] BACKEND/SERVER ready|drain|maint
//	haproxyctl cert --file BUNDLE.pem [--config FILE] [--runtime SOCK] [--apply] PATH
//
// activate and restore change servers over the Runtime socket (--runtime)
// without a reload when nothing else changes. cert checks a certificate
// and key bundle (- reads stdin) and, with --apply, installs it at PATH,
// one of the configuration's certificates, without a reload.
//
// Without --apply, activate renders and checks only. Flags come before
// arguments. Exit status: 0 done, 1 refused or failed, 2 usage.
package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"text/tabwriter"
	"time"

	haproxy "github.com/zombocoder/go-freebsd-haproxy"
)

const (
	defConfig  = "/usr/local/etc/haproxy.conf"
	defMaster  = "/var/run/haproxy-master.sock"
	defRuntime = "/var/run/haproxy.sock"
)

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	os.Exit(run(ctx, os.Args[1:], os.Stdout, os.Stderr))
}

type usageError string

func (e usageError) Error() string { return string(e) }

func run(ctx context.Context, args []string, out, errOut io.Writer) int {
	if len(args) == 0 {
		fmt.Fprintln(errOut, "usage: haproxyctl capabilities|render|check|activate|restore|status|processes|server|cert [flags]")
		return 2
	}
	err := command(ctx, args[0], args[1:], out)
	var ue usageError
	switch {
	case err == nil:
		return 0
	case errors.As(err, &ue), errors.Is(err, flag.ErrHelp):
		fmt.Fprintln(errOut, "haproxyctl:", err)
		return 2
	}
	fmt.Fprintln(errOut, "haproxyctl:", err)
	return 1
}

func command(ctx context.Context, name string, args []string, out io.Writer) error {
	fs := flag.NewFlagSet(name, flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	binary := fs.String("binary", haproxy.DefaultBinary.Path, "HAProxy executable")
	file := fs.String("file", "", "JSON model (- for stdin)")
	config := fs.String("config", defConfig, "configuration file HAProxy loads")
	master := fs.String("master", defMaster, "master CLI socket")
	runtime := fs.String("runtime", defRuntime, "Runtime API (stats) socket")
	apply := fs.Bool("apply", false, "change the running HAProxy")
	asJSON := fs.Bool("json", false, "JSON output")
	if err := fs.Parse(args); err != nil {
		return usageError(err.Error())
	}
	bin := haproxy.Binary{Path: *binary}
	ctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	emit := func(v any, text func()) error {
		if *asJSON {
			enc := json.NewEncoder(out)
			enc.SetIndent("", "  ")
			return enc.Encode(v)
		}
		text()
		return nil
	}

	switch name {
	case "capabilities":
		c, err := bin.Capabilities(ctx)
		if err != nil {
			return err
		}
		return emit(c, func() {
			fmt.Fprintf(out, "HAProxy %s\nTLS: %s (built with %s), %s\nmultiplexers: %s\nfeatures: %s\n",
				c.Release, c.SSLRunning, c.SSLBuilt, strings.Join(c.TLSVersions, " "),
				strings.Join(c.Multiplexers, " "), strings.Join(c.Features, " "))
			if !c.Version.AtLeast(haproxy.MinVersion) {
				fmt.Fprintf(out, "unsupported: activation needs HAProxy %s or later\n", haproxy.MinVersion)
			}
		})

	case "render":
		r, err := renderFile(*file)
		if err != nil {
			return err
		}
		_, err = out.Write(r.Text)
		return err

	case "check":
		rep, err := bin.Check(ctx, *config)
		printReport(out, rep)
		if err == nil {
			fmt.Fprintln(out, "valid")
		}
		return err

	case "activate", "restore":
		d := &haproxy.Deployer{Binary: bin, ConfigPath: *config, Master: haproxy.Master{Socket: *master},
			Runtime: haproxy.Runtime{Socket: *runtime}}
		var r haproxy.Rendered
		if name == "activate" {
			var err error
			if r, err = renderFile(*file); err != nil {
				return err
			}
		} else if !*apply {
			return usageError("restore changes the running HAProxy: add --apply")
		}
		if !*apply {
			return planOnly(ctx, bin, d, r, out, *asJSON)
		}
		var a haproxy.Activation
		var err error
		if name == "activate" {
			a, err = d.Activate(ctx, r)
		} else {
			a, err = d.Restore(ctx)
		}
		if e := emit(a, func() { printActivation(out, a) }); e != nil {
			return e
		}
		return err

	case "status":
		st, err := haproxy.Runtime{Socket: *runtime}.Stats(ctx)
		if err != nil {
			return err
		}
		return emit(st, func() {
			tw := tabwriter.NewWriter(out, 0, 4, 2, ' ', 0)
			fmt.Fprintln(tw, "PROXY\tNAME\tTYPE\tSTATUS\tCHECK\tWEIGHT\tSESSIONS\tLAST CHANGE")
			for _, s := range st {
				fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%d\t%d\t%v\n", s.Proxy, s.Name, s.Type, s.Status,
					strings.TrimSpace(s.CheckStatus+" "+s.CheckDesc), s.Weight, s.CurrentSessions, s.LastChange)
			}
			tw.Flush()
		})

	case "processes":
		ps, err := haproxy.Master{Socket: *master}.Processes(ctx)
		if err != nil {
			return err
		}
		return emit(ps, func() {
			for _, p := range ps {
				old := ""
				if p.Old {
					old = " (old)"
				}
				fmt.Fprintf(out, "%-6s %7d  reloads %d  up %s  %s%s\n", p.Role, p.PID, p.Reloads, p.Uptime, p.Version, old)
			}
		})

	case "server":
		if fs.NArg() != 2 {
			return usageError("server [--runtime SOCK] BACKEND/SERVER ready|drain|maint")
		}
		be, sv, ok := strings.Cut(fs.Arg(0), "/")
		if !ok {
			return usageError("server name must be BACKEND/SERVER")
		}
		return haproxy.Runtime{Socket: *runtime}.SetServerState(ctx, be, sv, haproxy.ServerState(fs.Arg(1)))

	case "cert":
		if fs.NArg() != 1 || *file == "" {
			return usageError("cert --file BUNDLE.pem [--apply] PATH")
		}
		bundle, err := readInput(*file)
		if err != nil {
			return err
		}
		var c haproxy.Certificate
		if *apply {
			d := &haproxy.Deployer{ConfigPath: *config, Runtime: haproxy.Runtime{Socket: *runtime}}
			c, err = d.ReplaceCertificate(ctx, fs.Arg(0), bundle)
		} else {
			_, c, err = haproxy.ParseCertificate(bundle, time.Now())
			c.Path = fs.Arg(0)
		}
		if err != nil {
			return err
		}
		return emit(c, func() {
			verb := "valid; add --apply to install"
			if *apply {
				verb = "installed"
			}
			fmt.Fprintf(out, "%s: %s\nsubject %s, names %s\nvalid %s to %s\nsha256 %s\n", c.Path, verb, c.Subject,
				strings.Join(c.DNSNames, " "), c.NotBefore.UTC().Format(time.RFC3339), c.NotAfter.UTC().Format(time.RFC3339), c.Fingerprint)
		})
	}
	return usageError("unknown command " + name)
}

func renderFile(path string) (haproxy.Rendered, error) {
	if path == "" {
		return haproxy.Rendered{}, usageError("--file is required")
	}
	b, err := readInput(path)
	if err != nil {
		return haproxy.Rendered{}, err
	}
	var c haproxy.Config
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&c); err != nil {
		return haproxy.Rendered{}, fmt.Errorf("%w: model: %v", haproxy.ErrInvalid, err)
	}
	return haproxy.Render(&c)
}

// readInput reads a file, or stdin for "-", up to 16 MiB.
func readInput(path string) ([]byte, error) {
	if path == "-" {
		return io.ReadAll(io.LimitReader(os.Stdin, 16<<20))
	}
	return os.ReadFile(path)
}

// planOnly checks the rendered configuration in a temporary file and says
// what an activation would do.
func planOnly(ctx context.Context, bin haproxy.Binary, d *haproxy.Deployer, r haproxy.Rendered, out io.Writer, asJSON bool) error {
	dir, err := os.MkdirTemp("", "haproxyctl")
	if err != nil {
		return err
	}
	defer os.RemoveAll(dir)
	p := filepath.Join(dir, "haproxy.conf")
	if err := os.WriteFile(p, r.Text, 0o600); err != nil {
		return err
	}
	rep, checkErr := bin.Check(ctx, p)
	cur, _ := d.Active()
	pl, _ := d.Plan(r)
	plan := map[string]any{"digest": r.Digest, "current_digest": cur.Digest, "changes": cur.Digest != r.Digest, "check": rep,
		"method": pl.Method, "commands": pl.Commands, "reason": pl.Reason}
	if asJSON {
		enc := json.NewEncoder(out)
		enc.SetIndent("", "  ")
		enc.Encode(plan)
	} else {
		printReport(out, rep)
		switch {
		case checkErr != nil:
		case cur.Digest == r.Digest:
			fmt.Fprintln(out, "unchanged: the running file already holds this configuration")
		default:
			fmt.Fprintf(out, "would activate %s (now %s) by %s; add --apply\n", short(r.Digest), short(cur.Digest), pl.Method)
			if pl.Reason != "" {
				fmt.Fprintln(out, "reload because", pl.Reason)
			}
			for _, c := range pl.Commands {
				fmt.Fprintln(out, "  "+c)
			}
		}
	}
	return checkErr
}

func short(d string) string {
	if len(d) > 12 {
		return d[:12]
	}
	if d == "" {
		return "none"
	}
	return d
}

func printReport(out io.Writer, r haproxy.CheckReport) {
	for _, w := range r.Warnings {
		fmt.Fprintln(out, "warning:", w)
	}
	for _, a := range r.Alerts {
		fmt.Fprintln(out, "alert:", a)
	}
}

func printActivation(out io.Writer, a haproxy.Activation) {
	printReport(out, a.Check)
	if a.Reload != nil && a.Reload.Log != "" && !a.Reload.Success {
		fmt.Fprintln(out, a.Reload.Log)
	}
	if a.Fallback != "" {
		fmt.Fprintln(out, "runtime change abandoned, reloaded:", a.Fallback)
	}
	fmt.Fprintf(out, "%s by %s: %s (was %s)\n", a.Outcome, a.Method, short(a.Digest), short(a.PreviousDigest))
	for _, w := range a.Workers {
		fmt.Fprintf(out, "worker %d\n", w.PID)
	}
}
