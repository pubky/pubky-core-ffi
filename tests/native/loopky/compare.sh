#!/usr/bin/env bash
# Optional reproduction of the comparison. No checkout changes in either repo.
set -euo pipefail
fork=$(cd "${1:?pass the path to the Loopky FFI checkout}" && pwd)
shift
cd "$(dirname "$0")/../../.."
rev=e3f6831ab5741ef22b665a2d339dc94fe90c530a
export CARGO_TARGET_DIR="${CARGO_TARGET_DIR:-$PWD/target/mobile}"
stage=$(mktemp -d)
trap 'rm -rf "$stage"' EXIT
git -C "$fork" archive "$rev" Cargo.toml src | tar -x -C "$stage"
mkdir -p "$stage/tests/native"
cp -R tests/native/{mobile,grants.rs,mobile-testnet.sh} "$stage/tests/native/"
cp tests/native/loopky/cases.rs "$stage/tests/native/mobile/loopky.rs"
cd "$stage"
echo 'mod loopky;' >> tests/native/mobile/mod.rs
cat >>src/auth_flow_handles.rs <<'RS'
#[cfg(test)]
pub(crate) fn waiting_for_test(id: &str) -> bool {
    flows().get(id).is_some_and(|entry| entry.flow.is_none())
}
RS
# Equivalent of the upstream TEST_HTTP injection. Keep the fork's actual
# session cache, storage and auth functions. Never use its default network.
python3 - <<'PY'
from pathlib import Path
src = Path("src/lib.rs")
s = src.read_text()
old = "client: Mutex::new(build_pubky_or_panic(false)),"
assert s.count(old) == 1
src.write_text(s.replace(old, "client: Mutex::new(Arc::new(Pubky::with_client(TEST_HTTP.get().unwrap().clone()))),")
    + "\nstatic TEST_HTTP: std::sync::OnceLock<PubkyHttpClient> = std::sync::OnceLock::new();\n")
PY
# Start from the mobile lock and resolve the fork's additional dependencies
# in this temporary directory only. The runner then builds with --locked.
cat Cargo.toml tests/native/mobile/dependencies.toml > combined.toml
cp tests/native/mobile/Cargo.lock Cargo.lock
mv Cargo.toml original.toml
mv combined.toml Cargo.toml
cargo tree -p pubkycore --depth 0
mv Cargo.lock tests/native/mobile/
mv original.toml Cargo.toml
export RUST_LOG=off
bash tests/native/mobile-testnet.sh "$@"
