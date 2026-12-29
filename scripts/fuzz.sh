#!/usr/bin/env bash
# Fuzzes the parsers (fuzz/): scripts/fuzz.sh [seconds per target, default 60] [target ...]
#
# Needs cargo-fuzz (cargo install cargo-fuzz). The pinned stable toolchain is enough: our crates
# forbid `unsafe`, so what the sanitizers (nightly only) look for can't be in them.
#
# As many targets at once as there are processors. Inputs with new coverage are kept in fuzz/corpus
# and used by the next run. A failing input is saved in fuzz/artifacts/<target>; repeat it with
#   fuzz/target/x86_64-unknown-linux-gnu/release/<target> <file>
# then fix the cause and add a unit test with it to the parser's crate.
set -euo pipefail
cd "$(dirname "$0")/.."

export SECONDS_EACH=${1:-60}
shift || true
targets=("$@")
if [ ${#targets[@]} = 0 ]; then
    for f in fuzz/fuzz_targets/*.rs; do targets+=("$(basename "$f" .rs)"); done
fi

cargo fuzz build --sanitizer none --target x86_64-unknown-linux-gnu

one() {
    t=$1
    mkdir -p "fuzz/corpus/$t" "fuzz/artifacts/$t"
    log=fuzz/artifacts/$t.log
    # 5 s for one input is an endless loop: they take well under a millisecond.
    if "fuzz/target/x86_64-unknown-linux-gnu/release/$t" \
        -max_total_time="$SECONDS_EACH" -max_len=32768 -timeout=5 -rss_limit_mb=1024 \
        -artifact_prefix="fuzz/artifacts/$t/" -print_final_stats=1 \
        "fuzz/corpus/$t" "fuzz/seeds/$t" >"$log" 2>&1; then
        echo "ok      $t: $(sed -n 's/^stat::number_of_executed_units: *//p' "$log") inputs," \
            "coverage $(grep -o 'cov: [0-9]*' "$log" | tail -1 | cut -d' ' -f2)"
    else
        echo "FAILED  $t ($log):"
        grep -v '^#' "$log" | tail -40
        # From CI the log is all there is.
        for f in "fuzz/artifacts/$t"/*-*; do [ -e "$f" ] && echo "$f as base64: $(base64 -w0 "$f")"; done
        return 1
    fi
}
export -f one
printf '%s\n' "${targets[@]}" | xargs -P "$(nproc)" -I{} bash -c 'one {}'
