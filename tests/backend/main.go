// Command backend is the test HTTP(S) backend of the live tests.
//
//	/whoami   backend id, method, host, path and the forwarding headers seen
//	/health   200, or 503 while the file named by -down exists
//	/slow     streams one line every 100 ms for -slow duration
//	/echo     the request body length as the server decoded it
//	/delay    answers after ?for= (a Go duration)
//
// With -raw it instead records each connection's raw bytes to -log and
// answers 200, to see exactly what a proxy forwards.
package main

import (
	"flag"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"
)

func main() {
	addr := flag.String("addr", "127.0.0.11:8081", "listen address")
	id := flag.String("id", "a", "backend id")
	cert := flag.String("cert", "", "TLS certificate (enables TLS)")
	key := flag.String("key", "", "TLS key")
	down := flag.String("down", "", "health is 503 while this file exists")
	slow := flag.Duration("slow", 10*time.Second, "length of /slow")
	raw := flag.Bool("raw", false, "record raw bytes instead of serving HTTP")
	logf := flag.String("log", "", "raw log file")
	flag.Parse()

	if *raw {
		serveRaw(*addr, *logf)
		return
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/whoami", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "backend=%s method=%s host=%s path=%s remote=%s\n", *id, r.Method, r.Host, r.URL.RequestURI(), r.RemoteAddr)
		var names []string
		for k := range r.Header {
			names = append(names, k)
		}
		sort.Strings(names)
		for _, k := range names {
			fmt.Fprintf(w, "h %s: %s\n", k, strings.Join(r.Header[k], " | "))
		}
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "backend=%s path=%s\n", *id, r.URL.RequestURI())
	})
	mux.HandleFunc("/health", func(w http.ResponseWriter, r *http.Request) {
		if *down != "" {
			if _, err := os.Stat(*down); err == nil {
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
		}
		io.WriteString(w, "ok\n")
	})
	mux.HandleFunc("/slow", func(w http.ResponseWriter, r *http.Request) {
		f, _ := w.(http.Flusher)
		end := time.Now().Add(*slow)
		for i := 0; time.Now().Before(end); i++ {
			if _, err := fmt.Fprintf(w, "tick %03d %s\n", i, *id); err != nil {
				return
			}
			if f != nil {
				f.Flush()
			}
			time.Sleep(100 * time.Millisecond)
		}
		io.WriteString(w, "done\n")
	})
	mux.HandleFunc("/delay", func(w http.ResponseWriter, r *http.Request) {
		d, _ := time.ParseDuration(r.URL.Query().Get("for"))
		time.Sleep(d)
		fmt.Fprintf(w, "backend=%s delayed=%s\n", *id, d)
	})
	mux.HandleFunc("/echo", func(w http.ResponseWriter, r *http.Request) {
		b, err := io.ReadAll(r.Body)
		fmt.Fprintf(w, "backend=%s len=%d te=%v cl=%d err=%v\n", *id, len(b), r.TransferEncoding, r.ContentLength, err)
	})
	srv := &http.Server{Addr: *addr, Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	var err error
	if *cert != "" {
		err = srv.ListenAndServeTLS(*cert, *key)
	} else {
		err = srv.ListenAndServe()
	}
	log.Fatal(err)
}

func serveRaw(addr, path string) {
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		log.Fatal(err)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		log.Fatal(err)
	}
	for {
		c, err := ln.Accept()
		if err != nil {
			continue
		}
		go func(c net.Conn) {
			defer c.Close()
			c.SetDeadline(time.Now().Add(2 * time.Second))
			buf := make([]byte, 64<<10)
			n, _ := c.Read(buf)
			time.Sleep(300 * time.Millisecond)
			c.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
			m, _ := c.Read(buf[n:])
			fmt.Fprintf(f, "=== conn %s\n%q\n", c.RemoteAddr(), buf[:n+m])
			io.WriteString(c, "HTTP/1.1 200 OK\r\nContent-Length: 3\r\nConnection: close\r\n\r\nok\n")
		}(c)
	}
}
