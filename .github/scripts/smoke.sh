#!/bin/sh

set -eu

binary=$1
monitor=$2

version=$("$binary" --version)
printf '%s\n' "$version" | grep -Ex 'mwixnet [0-9]+\.[0-9]+\.[0-9]+([+-][^[:space:]]+)?'
test "$("$monitor" --version)" = "mwixnet-monitor ${version#mwixnet }"

smoke_dir=$(mktemp -d "${TMPDIR:-/tmp}/mwixnet-smoke.XXXXXX")
trap 'rm -rf "$smoke_dir"' EXIT
trap 'exit 1' HUP INT TERM

cd "$smoke_dir"
printf '%s\n' smoke-test > server-password
"$binary" --testnet -c mwixnet-config.toml --server_pass_file server-password init-config
pubkey=$("$binary" --testnet -c mwixnet-config.toml --server_pass_file server-password pubkey)
printf '%s\n' "$pubkey" | grep -Ex '[[:xdigit:]]{64}'
