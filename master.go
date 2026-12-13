package haproxy

import (
	"context"
	"strconv"
	"strings"
)

// Master is the master CLI of HAProxy in master-worker mode, the socket
// given with -S (see Binary.Start).
type Master struct {
	// Socket is the path of the master socket.
	Socket string
}

// ReloadResult is the master's answer to "reload".
type ReloadResult struct {
	// Success: the new configuration was loaded and a new worker started.
	// On failure the previous workers keep serving.
	Success bool
	// Log is the startup output of the new process (warnings, alerts).
	Log string
}

// Reload asks the master to reload its configuration file and waits for
// the outcome. An error wrapping ErrIndeterminate means the request may
// or may not have been acted on: observe with Processes.
func (m Master) Reload(ctx context.Context) (ReloadResult, error) {
	const op = "reload"
	a, err := socketCommand(ctx, op, m.Socket, "reload")
	if err != nil {
		return ReloadResult{}, err
	}
	head, log, _ := strings.Cut(a, "\n--\n")
	head = strings.TrimSpace(head)
	switch head {
	case "Success=1":
		return ReloadResult{Success: true, Log: strings.TrimSpace(log)}, nil
	case "Success=0":
		return ReloadResult{Success: false, Log: strings.TrimSpace(log)}, nil
	}
	if err := answerError(op, a); err != nil {
		return ReloadResult{}, err
	}
	// Before 2.7 the master answers nothing and reloads in the background.
	return ReloadResult{}, opErr(op, ErrIndeterminate, "no reload status (HAProxy older than 2.7?): "+firstLine(a), nil)
}

// Process is one process the master knows about.
type Process struct {
	// Role: "master" or "worker".
	Role string
	PID  int
	// Reloads: the number of reloads this process went through.
	Reloads int
	// Uptime as HAProxy prints it, e.g. "0d00h02m05s".
	Uptime string
	// Version of the binary that runs it.
	Version string
	// Old is true for a worker left from before a reload, finishing its
	// connections.
	Old bool
}

// Processes runs "show proc": the master, the current workers and the
// old workers still finishing.
func (m Master) Processes(ctx context.Context) ([]Process, error) {
	const op = "show proc"
	a, err := socketCommand(ctx, op, m.Socket, "show proc")
	if err != nil {
		return nil, err
	}
	if err := answerError(op, a); err != nil {
		return nil, err
	}
	var out []Process
	old := false
	for _, l := range lines(a) {
		if strings.HasPrefix(l, "#") {
			section := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(l, "#")))
			switch {
			case strings.HasPrefix(section, "old workers"):
				old = true
			case strings.HasPrefix(section, "workers"), strings.HasPrefix(section, "programs"):
				old = false
			}
			continue
		}
		f := strings.Fields(l)
		if len(f) < 4 {
			continue
		}
		pid, err := strconv.Atoi(f[0])
		if err != nil {
			continue
		}
		p := Process{PID: pid, Role: f[1], Old: old}
		p.Reloads, _ = strconv.Atoi(f[2])
		// "2 [failed: 0]" in the master's row.
		rest := f[3:]
		if len(rest) > 2 && strings.HasPrefix(rest[0], "[failed:") {
			rest = rest[2:]
		}
		if len(rest) > 0 {
			p.Uptime = rest[0]
		}
		if len(rest) > 1 {
			p.Version = rest[1]
		}
		out = append(out, p)
	}
	if len(out) == 0 {
		return nil, opErr(op, ErrUnsupported, firstLine(a), nil)
	}
	return out, nil
}
