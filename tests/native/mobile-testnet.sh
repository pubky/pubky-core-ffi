#!/usr/bin/env bash
# Run only the local mobile regression scenarios. No existing database required.
set -euo pipefail
cd "$(dirname "$0")/../.."
pg_bin=$(pg_config --bindir)
export PATH="$pg_bin:$PATH"
export CARGO_PROFILE_DEV_DEBUG="${CARGO_PROFILE_DEV_DEBUG:-0}"
work=$(mktemp -d)
cleanup() {
  if [[ -f "$work/db/postmaster.pid" ]]; then
    pg_ctl -D "$work/db" -m immediate -w stop >/dev/null || return 1
  fi
  rm -rf "$work"
}
trap cleanup EXIT
# pubky-testnet 0.20 needs a newer time crate. Isolate that dependency
# graph while compiling the real binding source and its current manifest.
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target/mobile}"
cp -R src "$work/src"
mkdir "$work/src/mobile_testnet"
cp tests/native/mobile/*.rs "$work/src/mobile_testnet/"
cp -R tests/native/mobile/fixtures "$work/src/mobile_testnet/"
printf '\n#[cfg(test)] mod mobile_testnet;\n' >>"$work/src/lib.rs"
{ cat Cargo.toml; echo; cat tests/native/mobile/dependencies.toml; } > "$work/Cargo.toml"
cp tests/native/mobile/Cargo.lock "$work/Cargo.lock"
mkdir -p "$work/tests/native"
cp tests/native/grants.rs "$work/tests/native/"
args=(--locked --lib --manifest-path "$work/Cargo.toml")
if [[ "${1:-}" == --clippy ]]; then
  cargo clippy --tests --locked --manifest-path "$work/Cargo.toml"
  exit
fi
binary=$(cargo test "${args[@]}" --no-run --message-format=json-render-diagnostics | python3 -c '
import json, sys
[path] = [row["executable"] for row in map(json.loads, sys.stdin)
          if row.get("executable") and row["profile"]["test"]]
print(path)
')
# Another invocation may rebuild the shared Cargo artifact during this run.
cp "$binary" "$work/mobile-tests"
binary="$work/mobile-tests"
port=$(python3 -c 'import socket; s=socket.socket(); s.bind(("127.0.0.1",0)); print(s.getsockname()[1])')
password=$(openssl rand -hex 24)
printf '%s\n' "$password" >"$work/password"
initdb -D "$work/db" -U mobile --auth-host=scram-sha-256 --auth-local=trust --pwfile="$work/password" --locale=C --encoding=UTF8 >/dev/null
pg_ctl -D "$work/db" -l "$work/log" -o "-h 127.0.0.1 -k $work -p $port" -w start >/dev/null
export TEST_PUBKY_CONNECTION_STRING="postgresql://mobile:$password@127.0.0.1:$port/postgres"

# Each case owns the global binding client, a fresh identity and its own database.
export NO_PROXY=127.0.0.1,localhost no_proxy=127.0.0.1,localhost
python3 tests/native/mobile/run.py "$binary" "$@"
