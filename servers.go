package haproxy

import (
	"context"
	"fmt"
	"net/netip"
	"strings"
)

// Server changes over the Runtime API. They change the running worker
// only: the configuration file is not touched, and a reload brings back
// what the file says. Deployer.Activate uses them, and writes the file,
// when a new configuration differs from the running one only in servers.
//
// Dynamic servers need a backend with a dynamic balance algorithm
// (roundrobin, leastconn); with source, HAProxy refuses them
// (ErrUnsupported).

func checkNames(op, backend, server string) error {
	if !reName.MatchString(backend) || !reName.MatchString(server) {
		return opErr(op, ErrInvalid, "backend or server name", nil)
	}
	return nil
}

// AddServer adds s to the running backend b, with the options b gives
// its servers (TLS, health check), the same line Render writes. The
// server starts in the state s.State says.
func (r Runtime) AddServer(ctx context.Context, b *Backend, s Server) error {
	const op = "add server"
	v := &validator{}
	one := *b
	one.Servers = []Server{s}
	v.backend("backend", &one)
	if err := v.err(); err != nil {
		return opErr(op, ErrInvalid, err.Error(), err)
	}
	f, ok := parseServerLine(serverLine(b, s))
	if !ok {
		return opErr(op, ErrInvalid, "server line", nil)
	}
	for _, c := range addCommands(b.Name, f) {
		if _, err := r.expect(ctx, op, c.Command, c.ok...); err != nil {
			return err
		}
	}
	return nil
}

// DeleteServer puts a server in maintenance and deletes it. HAProxy
// refuses while connections are attached (ErrBusy): drain first.
func (r Runtime) DeleteServer(ctx context.Context, backend, server string) error {
	const op = "del server"
	if err := checkNames(op, backend, server); err != nil {
		return err
	}
	for _, c := range deleteCommands(backend, server) {
		if _, err := r.expect(ctx, op, c.Command, c.ok...); err != nil {
			return err
		}
	}
	return nil
}

// SetServerWeight sets a server's weight (0-256; 0 drains it).
func (r Runtime) SetServerWeight(ctx context.Context, backend, server string, weight int) error {
	const op = "set server weight"
	if err := checkNames(op, backend, server); err != nil {
		return err
	}
	if weight < 0 || weight > 256 {
		return opErr(op, ErrInvalid, fmt.Sprintf("weight %d", weight), nil)
	}
	_, err := r.expect(ctx, op, fmt.Sprintf("set server %s/%s weight %d", backend, server, weight), "")
	return err
}

// SetServerAddress moves a server to another address and port.
func (r Runtime) SetServerAddress(ctx context.Context, backend, server string, a netip.AddrPort) error {
	const op = "set server addr"
	if err := checkNames(op, backend, server); err != nil {
		return err
	}
	if !a.IsValid() || a.Port() == 0 || a.Addr().IsUnspecified() || a.Addr().Zone() != "" {
		return opErr(op, ErrInvalid, "address", nil)
	}
	c := addrCommand(backend, server, a)
	_, err := r.expect(ctx, op, c.Command, c.ok...)
	return err
}

// SetServerMaxConn sets a server's connection cap (0: none).
func (r Runtime) SetServerMaxConn(ctx context.Context, backend, server string, n int) error {
	const op = "set maxconn server"
	if err := checkNames(op, backend, server); err != nil {
		return err
	}
	if n < 0 || n > 1<<22 {
		return opErr(op, ErrInvalid, fmt.Sprintf("maxconn %d", n), nil)
	}
	_, err := r.expect(ctx, op, fmt.Sprintf("set maxconn server %s/%s %d", backend, server, n), "")
	return err
}

// command is one Runtime API command and the answers that mean success.
type command struct {
	Command string
	ok      []string
}

// serverFields is a server line as Render writes it.
type serverFields struct {
	Name     string
	Address  netip.AddrPort
	Weight   int
	MaxConn  int
	Disabled bool
	// Options are the remaining options (TLS, check), in order.
	Options string
}

func (f serverFields) check() bool {
	return strings.HasPrefix(f.Options, "check ") || strings.Contains(f.Options, " check ") || f.Options == "check"
}

// parseServerLine reads "server NAME ADDR weight W [maxconn M] OPTIONS
// [disabled]". Anything it does not know makes it fail.
func parseServerLine(line string) (serverFields, bool) {
	t := strings.Fields(line)
	if len(t) < 5 || t[0] != "server" || t[3] != "weight" || !reName.MatchString(t[1]) {
		return serverFields{}, false
	}
	var f serverFields
	f.Name = t[1]
	a, err := netip.ParseAddrPort(t[2])
	if err != nil {
		return serverFields{}, false
	}
	f.Address = a
	if _, err := fmt.Sscanf(t[4], "%d", &f.Weight); err != nil {
		return serverFields{}, false
	}
	rest := t[5:]
	if len(rest) >= 2 && rest[0] == "maxconn" {
		if _, err := fmt.Sscanf(rest[1], "%d", &f.MaxConn); err != nil {
			return serverFields{}, false
		}
		rest = rest[2:]
	}
	if len(rest) > 0 && rest[len(rest)-1] == "disabled" {
		f.Disabled = true
		rest = rest[:len(rest)-1]
	}
	for _, o := range rest {
		if strings.ContainsAny(o, ";#\"'\\$%") || o == "disabled" || o == "weight" || o == "maxconn" {
			return serverFields{}, false
		}
	}
	f.Options = strings.Join(rest, " ")
	return f, true
}

func addCommands(backend string, f serverFields) []command {
	c := fmt.Sprintf("add server %s/%s %s weight %d", backend, f.Name, addr(f.Address), f.Weight)
	if f.MaxConn > 0 {
		c += fmt.Sprintf(" maxconn %d", f.MaxConn)
	}
	if f.Options != "" {
		c += " " + f.Options
	}
	// A dynamic server starts in maintenance with its check disabled.
	cmds := []command{{c, []string{"New server registered."}}}
	if f.check() {
		cmds = append(cmds, command{fmt.Sprintf("enable health %s/%s", backend, f.Name), []string{""}})
	}
	if !f.Disabled {
		cmds = append(cmds, command{fmt.Sprintf("enable server %s/%s", backend, f.Name), []string{""}})
	}
	return cmds
}

func deleteCommands(backend, server string) []command {
	return []command{
		{fmt.Sprintf("set server %s/%s state maint", backend, server), []string{""}},
		{fmt.Sprintf("del server %s/%s", backend, server), []string{"Server deleted."}},
	}
}

func addrCommand(backend, server string, a netip.AddrPort) command {
	return command{fmt.Sprintf("set server %s/%s addr %s port %d", backend, server, a.Addr().Unmap(), a.Port()),
		[]string{"IP changed", "port changed", "no need to change"}}
}
