package haproxy

import (
	"bufio"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

// fakeSocket answers one command per connection, like HAProxy's stats and
// master sockets in non-interactive mode.
type fakeSocket struct {
	path string
	mu   sync.Mutex
	got  []string
	// payloads[i] is the payload sent with got[i] ("" for none).
	payloads []string
	// answer returns the reply to a command.
	answer func(cmd string) string
}

func newFakeSocket(t *testing.T, answer func(cmd string) string) *fakeSocket {
	t.Helper()
	// Unix socket paths are short; t.TempDir can be too long on macOS.
	dir, err := os.MkdirTemp("/tmp", "hpx")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	f := &fakeSocket{path: filepath.Join(dir, "s.sock"), answer: answer}
	ln, err := net.Listen("unix", f.path)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				rd := bufio.NewReader(c)
				line, err := rd.ReadString('\n')
				if err != nil {
					return
				}
				cmd := strings.TrimSpace(line)
				payload := ""
				if c, ok := strings.CutSuffix(cmd, " <<"); ok {
					cmd = c
					for {
						l, err := rd.ReadString('\n')
						if err != nil || l == "\n" {
							break
						}
						payload += l
					}
				}
				f.mu.Lock()
				f.got = append(f.got, cmd)
				f.payloads = append(f.payloads, payload)
				f.mu.Unlock()
				c.Write([]byte(f.answer(cmd)))
			}(c)
		}
	}()
	return f
}

func (f *fakeSocket) commands() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.got...)
}

// fakeBinary writes an executable script standing in for haproxy. It is
// test scaffolding only: the library never runs a shell.
func fakeBinary(t *testing.T, script string) Binary {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("needs a POSIX shell")
	}
	dir, err := os.MkdirTemp("/tmp", "hpx")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	p := filepath.Join(dir, "haproxy")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+script), 0o755); err != nil {
		t.Fatal(err)
	}
	return Binary{Path: p}
}
