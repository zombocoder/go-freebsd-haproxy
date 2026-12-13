#!/bin/sh
# Live tests in a disposable VNET jail: test backends on loopback
# aliases, the installed HAProxy package started and driven by the
# library, every scenario checked with real requests. The jail, its
# processes and files are removed afterwards; nothing outside the jail
# is configured.
#
#   doas sh scripts/vnet-test.sh [EVIDENCE_DIR]
#
# Environment:
#   JAIL_ROOT            root of the jail (default /); must contain
#                        /usr/local/sbin/haproxy (pkg install haproxy)
#   HAPROXY_TEST_BIN     prebuilt `go test -c` binary (default: built here)
#   HAPROXY_BACKEND_BIN  prebuilt tests/backend binary (default: built here)
#   HAPROXY_CTL_BIN      prebuilt haproxyctl (default: built here)
set -eu

evidence=${1:-}
root=${JAIL_ROOT:-/}
root=${root%/}
[ "$(uname -s)" = FreeBSD ] || { echo "vnet-test: FreeBSD only" >&2; exit 1; }
[ "$(id -u)" = 0 ] || { echo "vnet-test: run as root, on a test machine" >&2; exit 1; }
[ -x "$root/usr/local/sbin/haproxy" ] || { echo "vnet-test: no $root/usr/local/sbin/haproxy (pkg install haproxy)" >&2; exit 1; }

here=$(cd "$(dirname "$0")/.." && pwd)
j=hpxtest$$
work=/tmp/hpx-live$$
lab=$work/lab
jails_before=$(jls -N name | sort | tr '\n' ' ')

# A jail on the host's root (/) uses the host's /dev; only a separate
# root gets its own devfs, which is unmounted afterwards.
devfs=""
[ -n "$root" ] && devfs="mount.devfs devfs_ruleset=4"
cleanup() {
	jail -r $j 2>/dev/null || true
	if [ -n "$root" ] && mount -p | awk '{print $2}' | grep -qx "$root/dev"; then umount "$root/dev"; fi
	rm -rf "$root$work"
}
trap cleanup EXIT INT TERM

mkdir -p "$root$lab"
if [ -n "${HAPROXY_TEST_BIN:-}" ]; then cp "$HAPROXY_TEST_BIN" "$root$work/haproxy.test"
else (cd "$here" && CGO_ENABLED=0 go test -c -o "$root$work/haproxy.test" .); fi
if [ -n "${HAPROXY_BACKEND_BIN:-}" ]; then cp "$HAPROXY_BACKEND_BIN" "$root$work/backend"
else (cd "$here" && CGO_ENABLED=0 go build -o "$root$work/backend" ./tests/backend); fi
if [ -n "${HAPROXY_CTL_BIN:-}" ]; then cp "$HAPROXY_CTL_BIN" "$root$work/haproxyctl"
else (cd "$here" && CGO_ENABLED=0 go build -o "$root$work/haproxyctl" ./cmd/haproxyctl); fi

jail -c name=$j path="$root/" host.hostname=$j vnet persist $devfs
J() { jexec $j "$@"; }
J ifconfig lo0 inet 127.0.0.1/8 up
for i in 11 12 13 14 15 16 17 18; do J ifconfig lo0 inet 127.0.0.$i/32 alias; done
J ifconfig lo0 inet6 ::1/128 2>/dev/null || true
J ifconfig lo0 inet6 fd00::11/128 alias

# Certificates: a lab CA; gw.test (ECDSA, names a.test and b.test) for
# termination; backend.test and wrong.test signed by the CA; a
# self-signed backend.test.
J sh -c "
set -e
cd $lab
umask 077
o() { openssl \"\$@\" 2>/dev/null; }
o req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout ca.key -out lab-ca.pem -days 2 -subj /CN=lab-ca
mk() {
  o req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout \$1.key -out \$1.csr -subj /CN=\$1
  printf 'subjectAltName=%s\n' \"\$2\" > \$1.ext
  o x509 -req -in \$1.csr -CA lab-ca.pem -CAkey ca.key -CAcreateserial -out \$1.crt -days 2 -extfile \$1.ext
}
mk gw.test DNS:gw.test,DNS:a.test,DNS:b.test
mk gw2.test DNS:gw.test,DNS:a.test,DNS:b.test
mk backend.test DNS:backend.test
mk wrong.test DNS:wrong.test
o req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -keyout self.key -out self.crt -days 2 -subj /CN=backend.test -addext subjectAltName=DNS:backend.test
cat gw.test.crt gw.test.key > gw.test.pem
cat gw2.test.crt gw2.test.key > gw2.test.pem
chmod 600 gw.test.pem gw2.test.pem
chmod 644 lab-ca.pem *.crt *.key
"

B=$work/backend
J sh -c "
$B -addr 127.0.0.11:8081 -id a -down $lab/a.down > $lab/b-a.log 2>&1 &
$B -addr 127.0.0.12:8081 -id b > $lab/b-b.log 2>&1 &
$B -addr 127.0.0.17:8081 -id b2 > $lab/b-b2.log 2>&1 &
$B -addr 127.0.0.18:8081 -id a2 > $lab/b-a2.log 2>&1 &
$B -addr [fd00::11]:8081 -id v6 > $lab/b-v6.log 2>&1 &
$B -addr 127.0.0.13:8444 -id tlsok -cert $lab/backend.test.crt -key $lab/backend.test.key > $lab/b-13.log 2>&1 &
$B -addr 127.0.0.14:8444 -id tlswrong -cert $lab/wrong.test.crt -key $lab/wrong.test.key > $lab/b-14.log 2>&1 &
$B -addr 127.0.0.15:8444 -id tlsunknown -cert $lab/self.crt -key $lab/self.key > $lab/b-15.log 2>&1 &
$B -addr 127.0.0.16:8081 -raw -log $lab/raw.log > $lab/b-16.log 2>&1 &
"
sleep 1

J env HAPROXY_LIVE=1 HAPROXY_LAB=$lab HAPROXY_RUN=$work/run HAPROXY_EVIDENCE_DIR=$work \
	"$work/haproxy.test" -test.run '^TestLive$' -test.v -test.count=1

# The CLI against its own HAProxy: plan by default, change only with --apply.
ctl=$work/haproxyctl
run=$work/ctl
mkdir -p "$root$run"
model() {
	cat <<JSON
{"global": {"user": "www", "group": "www", "chroot": "/var/empty", "runtime_socket": "$run/rt.sock"},
 "frontends": [{"name": "web", "mode": "http", "binds": [{"address": "127.0.0.1:8180"}],
   "routes": [{"id": "a", "hosts": ["$1"], "backend": "a"}]}],
 "backends": [{"name": "a", "mode": "http", "servers": [{"name": "a1", "address": "127.0.0.11:8081"}],
   "health": {"type": "http", "path": "/health", "interval": "500ms"}}]}
JSON
}
model one.test > "$root$run/one.json"
model two.test > "$root$run/two.json"
model two.test | sed 's|{"name": "a1", "address": "127.0.0.11:8081"}|&, {"name": "a2", "address": "127.0.0.18:8081"}|' > "$root$run/three.json"
J "$ctl" capabilities
J "$ctl" render --file "$run/one.json" > "$root$run/haproxy.conf"
J "$ctl" check --config "$run/haproxy.conf"
J /usr/local/sbin/haproxy -W -D -S "$run/master.sock,mode,600" -f "$run/haproxy.conf" -p "$run/haproxy.pid"
sleep 2
c() { J "$ctl" "$@" --config "$run/haproxy.conf" --master "$run/master.sock" --runtime "$run/rt.sock"; }
c activate --file "$run/two.json" | grep -q "would activate" || { echo "vnet-test: activate without --apply did not plan" >&2; exit 1; }
J "$ctl" render --file "$run/one.json" | cmp -s - "$root$run/haproxy.conf" || { echo "vnet-test: planning changed the file" >&2; exit 1; }
c activate --file "$run/two.json" --apply | grep -q "^applied" || { echo "vnet-test: activate --apply" >&2; exit 1; }
J "$ctl" processes --master "$run/master.sock"
J "$ctl" status --runtime "$run/rt.sock"
J "$ctl" server --runtime "$run/rt.sock" a/a1 drain
J "$ctl" status --runtime "$run/rt.sock" --json | grep -q '"Status": "DRAIN' || { echo "vnet-test: drain not shown" >&2; exit 1; }
J "$ctl" server --runtime "$run/rt.sock" a/nope drain 2>/dev/null && { echo "vnet-test: unknown server accepted" >&2; exit 1; }
J "$ctl" server --runtime "$run/rt.sock" a/a1 ready
c activate --file "$run/three.json" | grep -q "by runtime" || { echo "vnet-test: a server change not planned at runtime" >&2; exit 1; }
c activate --file "$run/three.json" --apply | grep -q "^applied by runtime" || { echo "vnet-test: activate at runtime" >&2; exit 1; }
J "$ctl" status --runtime "$run/rt.sock" | grep -q "^a  *a2 " || { echo "vnet-test: a2 not added" >&2; exit 1; }
c restore --apply | grep -q "^applied by runtime" || { echo "vnet-test: restore" >&2; exit 1; }
J "$ctl" render --file "$run/two.json" | cmp -s - "$root$run/haproxy.conf" || { echo "vnet-test: restore did not bring back the previous configuration" >&2; exit 1; }
J "$ctl" status --runtime "$run/rt.sock" | grep -q "^a  *a2 " && { echo "vnet-test: a2 not removed by restore" >&2; exit 1; }
J sh -c "kill \$(cat $run/haproxy.pid)"
echo "vnet-test: CLI ok"

if [ -n "$evidence" ]; then
	mkdir -p "$evidence"
	cp "$root$work/live.json" "$evidence/live.json"
fi

cleanup
trap - EXIT INT TERM
jails_after=$(jls -N name | sort | tr '\n' ' ')
[ "$jails_before" = "$jails_after" ] || { echo "vnet-test: jails changed: [$jails_before] -> [$jails_after]" >&2; exit 1; }
echo "vnet-test: PASS"
