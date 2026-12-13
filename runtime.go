package haproxy

import (
	"bufio"
	"context"
	"encoding/csv"
	"errors"
	"io"
	"net"
	"os"
	"strconv"
	"strings"
	"syscall"
	"time"
)

const (
	maxAnswer      = 16 << 20
	defaultTimeout = 10 * time.Second
)

// socketCommand sends one command on a fresh connection to a stats or
// master socket and returns the whole answer (HAProxy closes the
// connection after answering a non-interactive command).
func socketCommand(ctx context.Context, op, path, cmd string) (string, error) {
	return socketExchange(ctx, op, path, cmd, nil)
}

// socketExchange sends one command, followed by a payload when it is not
// nil: the command then ends with " <<" and the payload, which must hold
// no empty line (it would end the payload) and no carriage return, is
// terminated by an empty line.
func socketExchange(ctx context.Context, op, path, cmd string, payload []byte) (string, error) {
	if !reFile.MatchString(path) {
		return "", opErr(op, ErrInvalid, "socket path "+strconv.Quote(path), nil)
	}
	if strings.ContainsAny(cmd, "\n\r;") {
		return "", opErr(op, ErrInvalid, "command contains a separator", nil)
	}
	msg := cmd + "\n"
	if payload != nil {
		p := strings.TrimSuffix(string(payload), "\n")
		if p == "" || strings.Contains(p, "\n\n") || strings.ContainsAny(p, "\r\x00") || strings.HasPrefix(p, "\n") {
			return "", opErr(op, ErrInvalid, "payload is empty or holds an empty line", nil)
		}
		msg = cmd + " <<\n" + p + "\n\n"
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultTimeout)
		defer cancel()
	}
	var d net.Dialer
	conn, err := d.DialContext(ctx, "unix", path)
	if err != nil {
		switch {
		case errors.Is(err, os.ErrPermission):
			return "", opErr(op, ErrDenied, path, err)
		case errors.Is(err, os.ErrNotExist), errors.Is(err, syscall.ECONNREFUSED):
			return "", opErr(op, ErrUnavailable, path, err)
		}
		return "", opErr(op, ErrUnavailable, path, err)
	}
	defer conn.Close()
	stop := context.AfterFunc(ctx, func() { conn.SetDeadline(time.Now()) })
	defer stop()
	if dl, ok := ctx.Deadline(); ok {
		conn.SetDeadline(dl)
	}
	if _, err := io.WriteString(conn, msg); err != nil {
		return "", opErr(op, ErrIndeterminate, "sending "+strconv.Quote(cmd), err)
	}
	// End of input: the master CLI keeps the connection open after
	// answering until the client closes its side.
	if uc, ok := conn.(*net.UnixConn); ok {
		uc.CloseWrite()
	}
	b, err := io.ReadAll(io.LimitReader(conn, maxAnswer+1))
	if err != nil {
		return string(b), opErr(op, ErrIndeterminate, "reading the answer", err)
	}
	if len(b) > maxAnswer {
		return "", opErr(op, ErrUnavailable, "answer larger than 16 MiB", nil)
	}
	return string(b), nil
}

// answerError maps HAProxy's refusals to error classes.
func answerError(op, answer string) error {
	a := strings.TrimSpace(answer)
	low := strings.ToLower(a)
	switch {
	case a == "":
		return nil
	case strings.Contains(low, "permission denied"):
		return opErr(op, ErrDenied, a, nil)
	case strings.HasPrefix(low, "unknown command"):
		return opErr(op, ErrUnsupported, firstLine(a), nil)
	case strings.HasPrefix(low, "no such"), strings.Contains(low, "not referenced by the configuration"):
		return opErr(op, ErrNotFound, a, nil)
	case strings.Contains(low, "already exists"), strings.Contains(low, "only servers in maintenance mode"):
		return opErr(op, ErrConflict, a, nil)
	case strings.Contains(low, "still has connections"):
		return opErr(op, ErrBusy, a, nil)
	case strings.Contains(low, "does not support dynamic servers"), strings.Contains(low, "static lb algorithm"):
		return opErr(op, ErrUnsupported, a, nil)
	case strings.Contains(low, "require 'backend/server'"), strings.Contains(low, "invalid"),
		strings.Contains(low, "unknown keyword"), strings.Contains(low, "unable to load"):
		return opErr(op, ErrInvalid, a, nil)
	}
	return nil
}

// expect runs one command and accepts the answer when it contains one
// of oks; an empty ok accepts an empty answer. Anything else is an error
// classified by answerError, ErrInvalid when it knows nothing better.
func (r Runtime) expect(ctx context.Context, op, cmd string, oks ...string) (string, error) {
	a, err := socketCommand(ctx, op, r.Socket, cmd)
	if err != nil {
		return a, err
	}
	t := strings.TrimSpace(a)
	for _, ok := range oks {
		if (ok == "" && t == "") || (ok != "" && strings.Contains(t, ok)) {
			return a, nil
		}
	}
	if err := answerError(op, t); err != nil {
		return a, err
	}
	if t == "" {
		return a, opErr(op, ErrIndeterminate, "empty answer", nil)
	}
	return a, opErr(op, ErrInvalid, firstLine(t), nil)
}

func firstLine(s string) string {
	l, _, _ := strings.Cut(s, "\n")
	return l
}

// Runtime is HAProxy's Runtime API on the stats socket created by
// Global.RuntimeSocket (level admin).
type Runtime struct {
	// Socket is the path of the stats socket.
	Socket string
}

// Info is the answer of "show info".
type Info struct {
	// Version and Release as reported by the running process.
	Version, Release string
	// PID of the worker that answered.
	PID int
	// Uptime of that worker.
	Uptime time.Duration
	// CurrConns and MaxConn: connections now and the process limit.
	CurrConns, MaxConn int
	// Stopping is true in an old worker finishing after a reload.
	Stopping bool
	// Fields holds every field as HAProxy sent it.
	Fields map[string]string
}

// Info runs "show info".
func (r Runtime) Info(ctx context.Context) (Info, error) {
	a, err := socketCommand(ctx, "show info", r.Socket, "show info")
	if err != nil {
		return Info{}, err
	}
	if err := answerError("show info", a); err != nil && !strings.Contains(a, "Name:") {
		return Info{}, err
	}
	in := Info{Fields: map[string]string{}}
	for line := range strings.SplitSeq(a, "\n") {
		k, v, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}
		in.Fields[strings.TrimSpace(k)] = strings.TrimSpace(v)
	}
	f := in.Fields
	in.Version, in.Release = f["Version"], f["Release_date"]
	in.PID, _ = strconv.Atoi(f["Pid"])
	if s, err := strconv.Atoi(f["Uptime_sec"]); err == nil {
		in.Uptime = time.Duration(s) * time.Second
	}
	in.CurrConns, _ = strconv.Atoi(f["CurrConns"])
	in.MaxConn, _ = strconv.Atoi(f["Maxconn"])
	in.Stopping = f["Stopping"] == "1"
	if in.Version == "" {
		return in, opErr("show info", ErrUnsupported, firstLine(a), nil)
	}
	return in, nil
}

// StatType is the kind of a statistics row.
type StatType string

// Statistics row kinds.
const (
	StatFrontend StatType = "frontend"
	StatBackend  StatType = "backend"
	StatServer   StatType = "server"
	StatListener StatType = "listener"
)

// Stat is one row of "show stat".
type Stat struct {
	Proxy, Name string
	Type        StatType
	// Status: "UP", "DOWN", "MAINT", "DRAIN", "OPEN", "no check", or a
	// transition such as "UP 1/3".
	Status string
	// CheckStatus and CheckDesc: the last health check ("L7OK", "L4CON"...)
	// and its description.
	CheckStatus, CheckDesc string
	// LastChange: time since the last status change.
	LastChange time.Duration
	Weight     int
	// Sessions now, the maximum seen and the total.
	CurrentSessions, MaxSessions, TotalSessions int64
	// BytesIn and BytesOut since start.
	BytesIn, BytesOut int64
	// Fields holds every column by its CSV name.
	Fields map[string]string
}

// Stats runs "show stat" and returns every frontend, backend and server.
func (r Runtime) Stats(ctx context.Context) ([]Stat, error) {
	a, err := socketCommand(ctx, "show stat", r.Socket, "show stat")
	if err != nil {
		return nil, err
	}
	head, body, ok := strings.Cut(a, "\n")
	cols, found := strings.CutPrefix(head, "# ")
	if !ok || !found {
		if err := answerError("show stat", a); err != nil {
			return nil, err
		}
		return nil, opErr("show stat", ErrUnsupported, firstLine(a), nil)
	}
	names := strings.Split(strings.TrimSuffix(cols, ","), ",")
	rd := csv.NewReader(strings.NewReader(body))
	rd.FieldsPerRecord = -1
	var out []Stat
	for {
		rec, err := rd.Read()
		if err == io.EOF {
			break
		}
		if err != nil {
			return out, opErr("show stat", ErrUnavailable, "malformed CSV", err)
		}
		s := Stat{Fields: map[string]string{}}
		for i, n := range names {
			if i < len(rec) {
				s.Fields[n] = rec[i]
			}
		}
		f := s.Fields
		s.Proxy, s.Name, s.Status = f["pxname"], f["svname"], f["status"]
		s.CheckStatus, s.CheckDesc = f["check_status"], f["check_desc"]
		switch f["type"] {
		case "0":
			s.Type = StatFrontend
		case "1":
			s.Type = StatBackend
		case "2":
			s.Type = StatServer
		case "3":
			s.Type = StatListener
		}
		num := func(k string) int64 { n, _ := strconv.ParseInt(f[k], 10, 64); return n }
		s.LastChange = time.Duration(num("lastchg")) * time.Second
		s.Weight = int(num("weight"))
		s.CurrentSessions, s.MaxSessions, s.TotalSessions = num("scur"), num("smax"), num("stot")
		s.BytesIn, s.BytesOut = num("bin"), num("bout")
		out = append(out, s)
	}
	return out, nil
}

// SetServerState sets a server's administrative state: ready, drain
// (no new connections, existing ones kept) or maint. It changes the
// running process only; the configuration file is not touched.
func (r Runtime) SetServerState(ctx context.Context, backend, server string, st ServerState) error {
	const op = "set server state"
	if !reName.MatchString(backend) || !reName.MatchString(server) {
		return opErr(op, ErrInvalid, "backend or server name", nil)
	}
	switch st {
	case StateReady, StateDrain, StateMaint:
	default:
		return opErr(op, ErrInvalid, "state "+strconv.Quote(string(st)), nil)
	}
	a, err := socketCommand(ctx, op, r.Socket, "set server "+backend+"/"+server+" state "+string(st))
	if err != nil {
		return err
	}
	if err := answerError(op, a); err != nil {
		return err
	}
	if strings.TrimSpace(a) != "" {
		return opErr(op, ErrUnavailable, a, nil)
	}
	return nil
}

// lines splits an answer into non-empty lines.
func lines(s string) []string {
	var out []string
	sc := bufio.NewScanner(strings.NewReader(s))
	for sc.Scan() {
		if t := strings.TrimRight(sc.Text(), "\r"); strings.TrimSpace(t) != "" {
			out = append(out, t)
		}
	}
	return out
}
