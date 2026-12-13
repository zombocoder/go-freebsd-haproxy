package haproxy

import (
	"bytes"
	"fmt"
	"slices"
	"strings"
)

// Method is how an activation reaches the running HAProxy.
type Method string

// Activation methods.
const (
	// MethodNone: the file already holds the configuration.
	MethodNone Method = "none"
	// MethodRuntime: only servers change; the Runtime API changes the
	// running worker, the file is written, no reload.
	MethodRuntime Method = "runtime"
	// MethodReload: the master reloads the file and starts a new worker.
	MethodReload Method = "reload"
)

// Plan says how a configuration would be activated.
type Plan struct {
	Method Method
	// Commands are the Runtime API commands of MethodRuntime, in order.
	Commands []string
	// Reason says why MethodReload is needed.
	Reason string

	cmds []command
	// servers are the names each changed backend must hold afterwards.
	servers map[string][]string
}

// fileBackend is a backend section of a rendered file.
type fileBackend struct {
	balance string
	servers []serverFields
}

// parseFile splits a rendered file into its text without server lines
// and the servers of each backend. ok is false when a server line cannot
// be read.
func parseFile(text []byte) (skeleton string, backends map[string]*fileBackend, order []string, ok bool) {
	var sk strings.Builder
	backends = map[string]*fileBackend{}
	var cur *fileBackend
	for _, line := range strings.Split(string(text), "\n") {
		switch {
		case strings.HasPrefix(line, "backend "):
			name := strings.TrimPrefix(line, "backend ")
			cur = &fileBackend{}
			backends[name] = cur
			order = append(order, name)
		case line != "" && !strings.HasPrefix(line, "\t"):
			cur = nil
		case cur != nil && strings.HasPrefix(line, "\tbalance "):
			cur.balance = strings.TrimPrefix(line, "\tbalance ")
		case strings.HasPrefix(line, "\tserver "):
			if cur == nil {
				return "", nil, nil, false
			}
			f, good := parseServerLine(strings.TrimPrefix(line, "\t"))
			if !good {
				return "", nil, nil, false
			}
			cur.servers = append(cur.servers, f)
			continue
		}
		sk.WriteString(line)
		sk.WriteByte('\n')
	}
	return sk.String(), backends, order, true
}

// planChange compares the file now (cur, nil when there is none) with
// the next one.
func planChange(cur, next []byte) Plan {
	if cur != nil && bytes.Equal(cur, next) {
		return Plan{Method: MethodNone}
	}
	reload := func(why string) Plan { return Plan{Method: MethodReload, Reason: why} }
	if cur == nil {
		return reload("no configuration file yet")
	}
	skA, bA, order, okA := parseFile(cur)
	skB, bB, _, okB := parseFile(next)
	switch {
	case !okA || !okB:
		return reload("a server line is not in the form this library writes")
	case skA != skB:
		return reload("more than servers changed")
	}
	p := Plan{Method: MethodRuntime, servers: map[string][]string{}}
	for _, name := range order {
		a, b := bA[name], bB[name]
		if slices.Equal(a.servers, b.servers) {
			continue
		}
		if a.balance != string(BalanceRoundRobin) && a.balance != string(BalanceLeastConn) {
			return reload(fmt.Sprintf("backend %s uses balance %s, which HAProxy cannot change at runtime", name, a.balance))
		}
		old := map[string]serverFields{}
		for _, s := range a.servers {
			old[s.Name] = s
		}
		var adds, changes, dels []command
		for _, s := range b.servers {
			p.servers[name] = append(p.servers[name], s.Name)
			o, found := old[s.Name]
			if !found {
				adds = append(adds, addCommands(name, s)...)
				continue
			}
			delete(old, s.Name)
			if o.Options != s.Options {
				return reload(fmt.Sprintf("server %s/%s changes TLS or check options", name, s.Name))
			}
			if o.Address != s.Address {
				changes = append(changes, addrCommand(name, s.Name, s.Address))
			}
			if o.Weight != s.Weight {
				changes = append(changes, command{fmt.Sprintf("set server %s/%s weight %d", name, s.Name, s.Weight), []string{""}})
			}
			if o.MaxConn != s.MaxConn {
				changes = append(changes, command{fmt.Sprintf("set maxconn server %s/%s %d", name, s.Name, s.MaxConn), []string{""}})
			}
			if o.Disabled != s.Disabled {
				st := StateReady
				if s.Disabled {
					st = StateMaint
				}
				changes = append(changes, command{fmt.Sprintf("set server %s/%s state %s", name, s.Name, st), []string{""}})
			}
		}
		for _, s := range a.servers {
			if _, gone := old[s.Name]; gone {
				dels = append(dels, deleteCommands(name, s.Name)...)
			}
		}
		if p.servers[name] == nil {
			p.servers[name] = []string{}
		}
		// New servers first, so capacity is there before any leaves.
		p.cmds = append(p.cmds, adds...)
		p.cmds = append(p.cmds, changes...)
		p.cmds = append(p.cmds, dels...)
	}
	for _, c := range p.cmds {
		p.Commands = append(p.Commands, c.Command)
	}
	return p
}
