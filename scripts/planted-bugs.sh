#!/bin/sh
# Plants five realistic bugs in the fuzzer, one at a time, in a scratch copy of
# the crate, and checks that the test suite catches every one of them.
set -eu
root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/gorsefuzz-bugs.XXXXXX")
# Always a private target directory: the scratch copy has the crate's name and
# version, so in a shared one its test binary would replace the real one and
# the next `cargo test` there would run a planted build as if it were fresh.
export CARGO_TARGET_DIR="$work/target"
fail=0

plant() {
    name=$1 file=$2 from=$3 to=$4 tests=$5
    rm -rf "$work/crate"
    mkdir -p "$work/crate"
    cp -R "$root/src" "$root/targets" "$root/tests" "$root/Cargo.toml" "$work/crate/"
    if ! FROM=$from TO=$to perl -0pi -e '$n += s/\Q$ENV{FROM}\E/$ENV{TO}/g; END { exit($n == 1 ? 0 : 3) }' "$work/crate/$file"; then
        echo "could not plant: $name"
        fail=1
        return
    fi
    if cargo test --quiet --manifest-path "$work/crate/Cargo.toml" --lib "$tests" >"$work/log" 2>&1; then
        echo "MISSED: $name"
        fail=1
    elif grep -q '^test result: FAILED' "$work/log"; then
        echo "caught: $name ($(grep -c 'panicked at' "$work/log") failing tests)"
    else
        echo "did not build or run: $name"
        tail -n 20 "$work/log"
        fail=1
    fi
}

plant "hit-count bucket off by one" src/coverage.rs \
"        3 => 4,
        4..=7 => 8," \
"        3..=4 => 4,
        5..=7 => 8," coverage::

plant "CmpLog patches the wrong operand side" src/redqueen.rs \
"cand.extend_from_slice(&replacement);" \
"cand.extend_from_slice(&pattern);" redqueen::

plant "splice uses the same parent twice" src/mutate.rs \
"    let mut j = rng.below(n - 1);
    if j >= cur {
        j += 1;
    }" \
"    let j = cur;
    let _ = rng.below(n - 1);" mutate::

plant "tmin removes bytes without re-checking" src/minimize.rs \
"            if !cand.is_empty() && check(&cand) {" \
"            if !cand.is_empty() && (cand.len() > 1 || check(&cand)) {" minimize::

plant "crash dedup hashes the whole stack with frame addresses" src/dedup.rs \
"    for f in folded.iter().rev().take(TOP_FRAMES) {
        h = mix(h, f.func as u64);" \
"    for f in c.stack.iter() {
        h = mix(h, f.base as u64);
        h = mix(h, f.func as u64);" dedup::

rm -rf "$work"
exit $fail
