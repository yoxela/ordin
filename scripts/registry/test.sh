#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 The Ordin Authors
#
# Pushes a repository to a real OCI registry and checks it from there
# (ORD-321), with a password and without (ORD-322).
#
# Usage: scripts/registry/test.sh <registry program> <ordin program>
#
# The registry is the CNCF's (github.com/distribution/distribution), run as
# a plain program on this machine's loopback address, with a certificate
# from a CA made for this run and a password. Needs openssl and jq.
# Everything is in a temporary directory, removed at the end.

set -euo pipefail

if [ $# -ne 2 ]; then
    echo "usage: $0 <registry program> <ordin program>" >&2
    exit 2
fi
registry=$(realpath "$1")
ordin=$(realpath "$2")

work=$(mktemp -d)
server=
finish() {
    status=$?
    if [ -n "$server" ]; then
        kill "$server" 2>/dev/null || true
        wait "$server" 2>/dev/null || true
    fi
    if [ "$status" -ne 0 ] && [ -f "$work/registry.log" ]; then
        echo "--- the end of the registry's log" >&2
        tail -n 30 "$work/registry.log" >&2
    fi
    rm -rf "$work"
    exit "$status"
}
trap finish EXIT
cd "$work"

fail() {
    echo "FAILED: $*" >&2
    exit 1
}

# is WHAT EXPECTED ACTUAL
is() {
    [ "$2" = "$3" ] || fail "$1: expected $2, got $3"
    echo "ok: $1 is $2"
}

# refuses WHAT TEXT COMMAND...: the command fails and says TEXT.
refuses() {
    local what=$1 text=$2
    shift 2
    if "$@" >refused.out 2>refused.err; then
        fail "$what: it wasn't refused"
    fi
    grep -qF -- "$text" refused.err || fail "$what: $(cat refused.err)"
    echo "ok: $what is refused"
}

# --- The registry

openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 2 \
    -subj "/CN=test CA" -addext "basicConstraints=critical,CA:TRUE" \
    -addext "keyUsage=critical,keyCertSign" -keyout ca.key -out ca.pem 2>/dev/null
openssl req -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes \
    -subj "/CN=localhost" -keyout server.key -out server.csr 2>/dev/null
printf 'subjectAltName=DNS:localhost\nbasicConstraints=CA:FALSE\n' >server.ext
openssl x509 -req -in server.csr -CA ca.pem -CAkey ca.key -CAcreateserial \
    -days 2 -extfile server.ext -out server.pem 2>/dev/null

# The password of this registry, which lives as long as this script.
password=test-only-password
# shellcheck disable=SC2016 # a bcrypt hash, not variables
printf '%s\n' 'pusher:$2y$05$q03Z7AC25FgrsZJDDjbgMuGOFOnA0HYkgt.61Dj6PIF2bvE.xUa0W' >htpasswd
(umask 077 && printf '%s\n' "$password" >password && echo wrong >wrong)

# Waits until the registry answers on the port it was given, or ends.
start() {
    local port=$1
    cat >config.yml <<YML
version: 0.1
log: {level: warn}
storage: {filesystem: {rootdirectory: $work/storage}}
auth: {$2}
http:
  addr: 127.0.0.1:$port
  secret: test-only
  tls: {certificate: $work/server.pem, key: $work/server.key}
YML
    "$registry" serve config.yml >>registry.log 2>&1 &
    server=$!
    for _ in $(seq 100); do
        kill -0 "$server" 2>/dev/null || return 1
        if curl -s --cacert ca.pem -o /dev/null "https://localhost:$port/v2/"; then
            return 0
        fi
        sleep 0.1
    done
    fail "the registry doesn't answer"
}
stop() {
    kill "$server"
    wait "$server" 2>/dev/null || true
    server=
}

password_auth="htpasswd: {realm: test, path: $work/htpasswd}"
port=
for try in $(seq 20); do
    port=$((20000 + RANDOM % 20000))
    start "$port" "$password_auth" && break
    server=
    [ "$try" -lt 20 ] || fail "no free port"
done
url="oci://localhost:$port/acme/repo"
export SSL_CERT_FILE="$work/ca.pem"
as_pusher=(--registry-user pusher --registry-password-file password)

# --- A repository with small files, large ones, and an empty package

pack() {
    local name=$1 version=$2
    cat >"$name.toml" <<TOML
format = 1

[package]
name = "$name"
version = "$version"
arch = "noarch"
summary = "A test package"
license = "NONE"
TOML
    "$ordin" pack "trees/$name" --manifest "$name.toml" -o "$name-$version.ordin" >/dev/null
    "$ordin" sign "$name-$version.ordin" --key alice >/dev/null
}

for key in alice root targets index snapshot timestamp; do
    "$ordin" key generate "$key" --no-passphrase --json 2>/dev/null >"$key.json"
done
printf '[namespace.alice]\nprovides = ["*"]\nkeys = ["%s"]\n' \
    "$(jq -r .key alice.json)" >grants.toml
online=(--index-key index --snapshot-key snapshot --timestamp-key timestamp)

mkdir -p trees/app/usr/share/app trees/empty/usr/share/empty
for n in $(seq 40); do
    echo "file $n" >"trees/app/usr/share/app/$n"
done
head -c 7000000 /dev/urandom >trees/app/usr/share/app/large
pack app 1.0
pack empty 1.0

"$ordin" repo init repo --grants grants.toml --root-key root --targets-key targets \
    "${online[@]}" >/dev/null
# A snapshot is named by the second it is published in.
sleep 1.1
"$ordin" repo publish repo app-1.0.ordin empty-1.0.ordin "${online[@]}" >/dev/null
pin="sha256:$(sha256sum repo/metadata/1.root.json | cut -d' ' -f1)"

# --- Pushing

refuses "a push without a password" "wants credentials" "$ordin" repo push repo "$url"
refuses "a push with a wrong password" "wants credentials" \
    "$ordin" repo push repo "$url" --registry-user pusher --registry-password-file wrong

"$ordin" repo push repo "$url" "${as_pusher[@]}"
pushed=$("$ordin" repo push repo "$url" "${as_pusher[@]}" --json)
is "packages pushed again" 0 "$(jq .packages.written <<<"$pushed")"
is "packages already there" 2 "$(jq .packages.reused <<<"$pushed")"
is "files pushed again" 0 "$(jq .files.written <<<"$pushed")"
is "bytes pushed again" 0 "$(jq .bytes <<<"$pushed")"

echo "changed" >trees/app/usr/share/app/1
pack app 1.1
sleep 1.1
pushed=$("$ordin" repo publish repo app-1.1.ordin "${online[@]}" \
    --oci "$url" "${as_pusher[@]}" --json | jq .pushed)
is "packages pushed by publish" 1 "$(jq .packages.written <<<"$pushed")"
is "packages already there" 2 "$(jq .packages.reused <<<"$pushed")"

# --- Reading it back, with the password

refuses "reading without a password" "wants credentials" \
    "$ordin" repo verify "$url" --root "$pin"
refuses "reading with a wrong password" "wants credentials" \
    "$ordin" repo verify "$url" --root "$pin" --registry-user pusher \
    --registry-password-file wrong
checked=$("$ordin" repo verify "$url" --root "$pin" --deep --json "${as_pusher[@]}")
is "packages read back with the password" 3 "$(jq .packages <<<"$checked")"

# --- Reading it back, as anyone

stop
# The same registry, open to everyone who sends any token.
start "$port" "silly: {realm: https://localhost:$port/none, service: test}" ||
    fail "the registry didn't start again"
refuses "a token service that gives no token" "its token service" \
    "$ordin" repo verify "$url" --root "$pin"
stop
sed -i '/^auth:/d' config.yml
"$registry" serve config.yml >>registry.log 2>&1 &
server=$!
for _ in $(seq 100); do
    curl -s --cacert ca.pem -o /dev/null "https://localhost:$port/v2/" && break
    sleep 0.1
done

checked=$("$ordin" repo verify "$url" --root "$pin" --deep --json)
is "packages read back" 3 "$(jq .packages <<<"$checked")"
local_check=$("$ordin" repo verify repo --root "$pin" --deep --json)
is "contents read back" "$(jq -c .contents <<<"$local_check")" "$(jq -c .contents <<<"$checked")"
refuses "another root" "root" "$ordin" repo verify "$url" --root "sha256:$(printf '0%.0s' $(seq 64))"
refuses "a repository that isn't there" "root" \
    "$ordin" repo verify "oci://localhost:$port/acme/other" --root "$pin"

echo "all passed"
