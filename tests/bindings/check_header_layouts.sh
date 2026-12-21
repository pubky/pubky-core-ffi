#!/usr/bin/env bash
# Offline check that pubkycoreFFI.h fails to compile next to a UniFFI 0.25
# header, in either include order, and still compiles next to another unpatched
# UniFFI 0.29.5 header such as pubky-dispatch-signer-ffi's.
set -euo pipefail
cd "$(dirname "$0")/../.."

CC="${CC:-cc}"
headers=(bindings/ios/pubkycoreFFI.h)
for slice in ios-arm64 ios-arm64-simulator; do
    root="bindings/ios/PubkyCore.xcframework/$slice/Headers"
    if [[ -e "$root/module.modulemap" ]]; then
        echo "FAIL: $slice would overwrite the shared include/module.modulemap" >&2
        exit 1
    fi
    cmp bindings/ios/module.modulemap "$root/pubkycoreFFI/module.modulemap"
    cmp bindings/ios/pubkycoreFFI.h "$root/pubkycoreFFI/pubkycoreFFI.h"
    headers+=("$root/pubkycoreFFI/pubkycoreFFI.h")
done
legacy="$PWD/tests/bindings/fixtures/uniffi_0_25_header.h"
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

# Another crate's header as UniFFI 0.29.5 generates it: no layout check, its own
# function names, and the shared definitions every 0.29.5 header carries.
awk '/^\/\/ pubkycore: reject UniFFI headers/ { skip = 1 }
     skip && /\*UniFfiRustFutureContinuation;$/ { skip = 0; next }
     !skip' "${headers[0]}" | sed 's/pubkycore/otherlib/g' > "$work/otherlib_029.h"
if grep -q "UniFfiRustFutureContinuation" "$work/otherlib_029.h"; then
    echo "FAIL: could not derive an unpatched 0.29.5 header" >&2
    exit 1
fi

failures=0
# compile LANGUAGE EXPECTATION NAME HEADER...
compile() {
    local language="$1" expect="$2" name="$3"
    shift 3
    local source="$work/$name.$language" include
    : > "$source"
    for include in "$@"; do
        printf '#include "%s"\n' "$include" >> "$source"
    done
    local flag=()
    case "$language" in
        c) flag=(-x c -std=c11) ;;
        m) flag=(-x objective-c) ;;
        cpp) flag=(-x c++ -std=c++17) ;;
    esac
    if "$CC" "${flag[@]}" -fsyntax-only "$source" > "$work/$name.$language.log" 2>&1; then
        result=compiles
    else
        result=fails
    fi
    if [[ "$result" == "$expect" ]]; then
        echo "PASS $name ($language): $result"
    else
        echo "FAIL $name ($language): expected $expect, got $result"
        sed 's/^/    /' "$work/$name.$language.log"
        failures=$((failures + 1))
    fi
}

for header in "${headers[@]}"; do
    header="$PWD/$header"
    for language in c m cpp; do
        compile "$language" compiles alone "$header"
        compile "$language" compiles with-0.29.5-after "$header" "$work/otherlib_029.h"
        compile "$language" compiles with-0.29.5-before "$work/otherlib_029.h" "$header"
        compile "$language" fails with-0.25-before "$legacy" "$header"
        compile "$language" fails with-0.25-after "$header" "$legacy"
    done
done

# Each mixed failure names the layout problem, not an unrelated error.
grep -q "older than 0.26" "$work/with-0.25-before.c.log" || {
    echo "FAIL: 0.25-first error does not explain the layout mismatch"; failures=$((failures + 1)); }
grep -q "pubkycore_requires_uniffi_0_26_or_newer_headers" "$work/with-0.25-after.c.log" || {
    echo "FAIL: 0.25-after error does not point at the layout check"; failures=$((failures + 1)); }

if ((failures)); then
    echo "$failures header layout check(s) failed"
    exit 1
fi
echo "All header layout checks passed."
