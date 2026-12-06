# Fuzzing Vault

Five libFuzzer targets. They build on **stable** Rust (no nightly needed):

    cd fuzz
    export RUSTFLAGS="--cfg fuzzing -Cpasses=sancov-module -Cllvm-args=-sanitizer-coverage-level=4 \
      -Cllvm-args=-sanitizer-coverage-inline-8bit-counters -Cllvm-args=-sanitizer-coverage-pc-table \
      -Cllvm-args=-sanitizer-coverage-trace-compares -Cdebug-assertions -Coverflow-checks"
    cargo build --release --target x86_64-unknown-linux-gnu --bins
    ./target/x86_64-unknown-linux-gnu/release/v3_reader corpus/v3_reader -max_total_time=600

`--cfg fuzzing` replaces Argon2id with a cheap hash so millions of inputs can be tried; that code is
never compiled into the real program.

| Target | Input |
|---|---|
| `v3_reader` | arbitrary bytes as a v3 vault or index file |
| `legacy_reader` | arbitrary bytes as a v1/v2 vault or index file |
| `archive` | arbitrary bytes as the 7z archive inside a vault; checks nothing is written outside the destination |
| `index_db` | arbitrary bytes as a decrypted index database |
| `tamper` | valid encrypted data, then fuzzer-chosen changes; every change must be refused |

Seeds: `cargo test --release dump_fuzz_seeds -- --ignored` (from the real test vaults).
Inputs that once crashed a target live in `../tests_data/fuzz-regressions/` and are tested on every
`cargo test`.
