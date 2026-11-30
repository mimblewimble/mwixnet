#!/bin/sh

set -eu

binary=$1
monitor=$2
smoke_dir=$(mktemp -d "${TMPDIR:-/tmp}/mwixnet-smoke.XXXXXX")
trap 'rm -rf "$smoke_dir"' EXIT
trap 'exit 1' HUP INT TERM

cd "$smoke_dir"
printf '%s\n' smoke-test > server-password
"$binary" --testnet -c mwixnet-config.toml --server_pass_file server-password init-config
pubkey=$("$binary" --testnet -c mwixnet-config.toml --server_pass_file server-password pubkey)
printf '%s\n' "$pubkey" | grep -Ex '[[:xdigit:]]{64}'
"$monitor" --help
