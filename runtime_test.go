package haproxy

import (
	"context"
	"errors"
	"os"
	"strings"
	"testing"
	"time"
)

// cli returns a captured answer of HAProxy 3.4.4 (testdata/cli).
func cli(t *testing.T, name string) string {
	t.Helper()
	b, err := os.ReadFile("testdata/cli/" + name + ".txt")
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func TestRuntimeInfoAndStats(t *testing.T) {
	info, stat := cli(t, "info"), cli(t, "stat")
	s := newFakeSocket(t, func(cmd string) string {
		switch cmd {
		case "show info":
			return info
		case "show stat":
			return stat
		}
		return "Unknown command"
	})
	rt := Runtime{Socket: s.path}
	ctx := context.Background()
	in, err := rt.Info(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if in.Version != "3.4.4-7f03ae6" || in.PID != 14060 || in.Uptime != 4*time.Second || in.Stopping {
		t.Errorf("info %+v", in)
	}
	st, err := rt.Stats(ctx)
	if err != nil {
		t.Fatal(err)
	}
	byName := map[string]Stat{}
	for _, x := range st {
		byName[x.Proxy+"/"+x.Name] = x
	}
	if len(st) != 13 {
		t.Errorf("%d rows", len(st))
	}
	a1 := byName["a/a1"]
	if a1.Type != StatServer || a1.Status != "DOWN" || a1.CheckStatus != "L4CON" || a1.Weight != 1 || a1.LastChange != 4*time.Second {
		t.Errorf("a/a1 %+v", a1)
	}
	if b2 := byName["b/b2"]; b2.Status != "MAINT" {
		t.Errorf("b/b2 status %q", b2.Status)
	}
	if fe := byName["web/FRONTEND"]; fe.Type != StatFrontend || fe.Status != "OPEN" {
		t.Errorf("web frontend %+v", fe)
	}
	if be := byName["tcp-a/BACKEND"]; be.Type != StatBackend || be.Status != "UP" {
		t.Errorf("tcp-a backend %+v", be)
	}
}

func TestRuntimeSetServerState(t *testing.T) {
	answers := map[string]string{
		"set server a/a1 state drain":    cli(t, "set-ok"),
		"set server a/zz state drain":    cli(t, "set-nosrv"),
		"set server nope/a1 state maint": cli(t, "set-nobe"),
		"set server a/a1 state ready":    "Permission denied\n\n",
	}
	s := newFakeSocket(t, func(cmd string) string { return answers[cmd] })
	rt := Runtime{Socket: s.path}
	ctx := context.Background()
	if err := rt.SetServerState(ctx, "a", "a1", StateDrain); err != nil {
		t.Errorf("drain: %v", err)
	}
	if err := rt.SetServerState(ctx, "a", "zz", StateDrain); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown server: %v", err)
	}
	if err := rt.SetServerState(ctx, "nope", "a1", StateMaint); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown backend: %v", err)
	}
	if err := rt.SetServerState(ctx, "a", "a1", StateReady); !errors.Is(err, ErrDenied) {
		t.Errorf("denied: %v", err)
	}
	// Nothing reaches the socket that could carry a second command.
	for _, bad := range [][2]string{{"a;show info", "a1"}, {"a", "a1\nshutdown"}, {"a", ""}} {
		if err := rt.SetServerState(ctx, bad[0], bad[1], StateDrain); !errors.Is(err, ErrInvalid) {
			t.Errorf("%q: %v", bad, err)
		}
	}
	if err := rt.SetServerState(ctx, "a", "a1", "down"); !errors.Is(err, ErrInvalid) {
		t.Errorf("bad state: %v", err)
	}
	if n := len(s.commands()); n != 4 {
		t.Errorf("%d commands reached the socket, want 4", n)
	}
}

func TestRuntimeErrors(t *testing.T) {
	unknown := cli(t, "unknown-runtime")
	s := newFakeSocket(t, func(string) string { return unknown })
	if _, err := (Runtime{Socket: s.path}).Info(context.Background()); !errors.Is(err, ErrUnsupported) {
		t.Errorf("unknown command: %v", err)
	}
	if _, err := (Runtime{Socket: "/tmp/hpx-no-such.sock"}).Info(context.Background()); !errors.Is(err, ErrUnavailable) {
		t.Errorf("no socket: %v", err)
	}
	// A socket that never answers is bounded by the context.
	slow := newFakeSocket(t, func(string) string { time.Sleep(2 * time.Second); return "" })
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	if _, err := (Runtime{Socket: slow.path}).Info(ctx); err == nil || time.Since(start) > time.Second {
		t.Errorf("slow socket: %v after %v", err, time.Since(start))
	}
}

func TestMaster(t *testing.T) {
	answers := map[string]string{}
	s := newFakeSocket(t, func(cmd string) string { return answers[cmd] })
	m := Master{Socket: s.path}
	ctx := context.Background()

	answers["show proc"] = cli(t, "proc-start")
	ps, err := m.Processes(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if len(ps) != 2 || ps[0].Role != "master" || ps[0].PID != 14053 || ps[0].Uptime != "0d00h00m01s" || ps[0].Version != "3.4.4-7f03ae6" ||
		ps[1].Role != "worker" || ps[1].PID != 14054 || ps[1].Old {
		t.Errorf("processes %+v", ps)
	}

	answers["reload"] = cli(t, "reload-ok")
	r, err := m.Reload(ctx)
	if err != nil || !r.Success || !strings.Contains(r.Log, "Loading success.") {
		t.Errorf("reload ok: %+v %v", r, err)
	}
	answers["reload"] = cli(t, "reload-fail")
	r, err = m.Reload(ctx)
	if err != nil || r.Success || !strings.Contains(r.Log, "cannot bind socket") {
		t.Errorf("reload fail: %+v %v", r, err)
	}

	// After a failed reload the previous worker is listed as old.
	answers["show proc"] = cli(t, "proc-failed")
	ps, err = m.Processes(ctx)
	if err != nil || len(ps) != 2 || ps[0].Reloads != 2 || !ps[1].Old || ps[1].PID != 14060 {
		t.Errorf("after failed reload %+v %v", ps, err)
	}

	answers["reload"] = ""
	if _, err := m.Reload(ctx); !errors.Is(err, ErrIndeterminate) {
		t.Errorf("silent reload: %v", err)
	}
	answers["reload"] = cli(t, "unknown-master")
	if _, err := m.Reload(ctx); !errors.Is(err, ErrUnsupported) {
		t.Errorf("unknown: %v", err)
	}
}
