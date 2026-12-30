#!/bin/sh
# A mesh on one machine, without root: a broker, and a node that observes one systemd unit and changes nothing.
#   examples/demo/run.sh [unit]        default: dbus.service
# Everything is in ./demo-mesh (or $DEMO_DIR). Stop it with Ctrl-C and delete the directory when you are done.
set -eu
unit=${1:-dbus.service}
bin=${RHIZOD:-./bin/rhizod-linux-amd64}
dir=${DEMO_DIR:-./demo-mesh}
port=${DEMO_PORT:-14222}
[ -x "$bin" ] || { echo "no program at $bin: run 'make build' or set RHIZOD" >&2; exit 1; }
[ ! -e "$dir" ] || { echo "$dir exists already: delete it first" >&2; exit 1; }
umask 077
mkdir -p "$dir/tls" "$dir/state"
bin=$(readlink -f "$bin"); dir=$(readlink -f "$dir")

# A certificate authority, and a certificate for each identity. The name in it is what the broker goes by.
openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 7 -subj "/CN=rhizod demo CA" \
  -keyout "$dir/tls/ca.key" -out "$dir/tls/ca.crt" 2>/dev/null
cert() { # file, DNS name, more names
  openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -subj "/CN=$2" -keyout "$dir/tls/$1.key" -out "$dir/tls/$1.csr" 2>/dev/null
  printf 'subjectAltName=DNS:%s%s\nextendedKeyUsage=serverAuth,clientAuth\n' "$2" "${3:-}" > "$dir/tls/$1.ext"
  openssl x509 -req -in "$dir/tls/$1.csr" -CA "$dir/tls/ca.crt" -CAkey "$dir/tls/ca.key" -CAcreateserial -days 7 \
    -extfile "$dir/tls/$1.ext" -out "$dir/tls/$1.crt" 2>/dev/null
}
cert broker broker.rhizod.example.com ,IP:127.0.0.1
cert node node.node1.rhizod.example.com
cert operator operator.node1.rhizod.example.com

cat > "$dir/identities.yaml" <<EOF
domain: rhizod.example.com
brokers: [broker.rhizod.example.com]
identities:
  - {role: node, host: node1}
  - {role: operator, host: node1}
EOF
"$bin" acl -c "$dir/identities.yaml" > "$dir/accounts.conf"

cat > "$dir/nats.conf" <<EOF
server_name: "rhizod-node1"
listen: "127.0.0.1:$port"
jetstream { store_dir: "$dir/state/jetstream", domain: "rhizod" }
tls { cert_file: "$dir/tls/broker.crt", key_file: "$dir/tls/broker.key", ca_file: "$dir/tls/ca.crt", verify_and_map: true }
include "accounts.conf"
EOF
nats() {
  printf 'nats:\n  url: tls://127.0.0.1:%s\n  cert_file: %s\n  key_file: %s\n  ca_file: %s\n  control: {keys_file: %s, seen_file: %s}\n' \
    "$port" "$dir/tls/$1.crt" "$dir/tls/$1.key" "$dir/tls/ca.crt" "$dir/keys/control_keys.yaml" "$dir/state/$1-control.json"
}
{ echo "host: node1"; nats operator; } > "$dir/client.yaml"
{
  printf 'authority: {mode: observe}\nhost: node1\n'; nats node
  printf 'metrics_file: %s\nbudget_file: %s\npoll_interval_sec: 5\nunits:\n  - {name: %s}\n' "$dir/state/rhizod.prom" "$dir/state/budgets.json" "$unit"
} > "$dir/rhizod.yaml"

echo "The pause switch needs two keys. Choose a passphrase for the one that releases a pause."
"$bin" control keygen -dir "$dir/keys"

trap 'trap - EXIT INT TERM; kill $(jobs -p) 2>/dev/null; wait' EXIT INT TERM
"$bin" broker -c "$dir/nats.conf" > "$dir/broker.log" 2>&1 &
sleep 3
"$bin" serve -c "$dir/rhizod.yaml" > "$dir/node.log" 2>&1 &
sleep 2
cat <<EOF

The mesh runs. A new mesh is paused until you set up the switch and release it. In another terminal:

  $bin status  -c $dir/client.yaml
  $bin control init -c $dir/client.yaml -key $dir/keys/release.key
  $bin unpause -c $dir/client.yaml -key $dir/keys/release.key "first start"
  $bin watch   -c $dir/client.yaml
  $bin pause   -c $dir/client.yaml -key $dir/keys/stop.key "test"

Logs: $dir/broker.log and $dir/node.log
EOF
wait
