# Gorsefuzz

[Open the live demo](https://videogameoutlaw.github.io/gorsefuzz/)

Gorsefuzz is a coverage-guided fuzzer in dependency-free Rust, in the AFL and libFuzzer tradition, that fuzzes programs written in its own small instrumented language so that coverage, comparisons and crashes are fully observable without compiler support.

![The browser demo after finding the palette overflow in the PNG-like target, with its checksums repaired](docs/hero.png)

> Built by Claude Opus 5.5, published as an experiment.

## Features

- **Target language.** Integers, byte arrays, `if`/`while`/`break`, functions, recursion, `assert`, bounds-checked indexing, trapping integer overflow. It compiles to bytecode for a small VM. No source text panics the compiler (nesting deeper than 200 levels is a compile error) and no program panics the VM; both are fuzzed in the test suite.
- **Instrumentation.** AFL-style hashed edge counters with hit-count buckets, a CmpLog trace of every comparison's operands, and crash reports for failed assertions, out-of-bounds access, overflow, division by zero, type errors, timeouts (an instruction budget) and stack depth.
- **Fuzzer.** Corpus kept by coverage novelty; three power schedules (AFL `explore`, AFLFast `fast`, libFuzzer-style `entropic`); havoc mutators (bit and byte flips, arithmetic, interesting values, block delete/insert/duplicate/overwrite, splicing, dictionary tokens learned from comparisons); RedQueen-style input-to-state replacement; a checksum-bypass mode that repairs inputs before reporting them.
- **Tools.** `tmin` (delta debugging to a 1-minimal input, optionally re-fixing checksums as it goes), `cmin` (coverage set cover), `show-coverage` (per-line block counts), crash deduplication by a hash of the stack with recursion folded out, parallel workers sharing a corpus, a `--blind` baseline without coverage feedback, and determinism: one worker with a fixed seed and an execution limit replays exactly.
- **Browser page.** The same engine compiled to `wasm32-unknown-unknown` with hand-written JS glue, a live coverage heat map over the target's source, corpus and speed charts on Canvas 2D, and the found crash with its minimized input in hex.

## How it works

**The VM.** The compiler inserts a `Cov` instruction at the start of every block a branch can reach: function entry, both arms of `if`, loop body and loop exit, the right side of `&&` and `||`. Each block gets a fixed pseudo-random id, and no two blocks of a program share one while there are fewer blocks than map slots. At run time the VM does what AFL's compiler pass does: `map[cur ^ prev]++; prev = cur >> 1`, so the map counts edges, not blocks. The 8-bit counters saturate at 255; a wrapping counter would report an edge taken 256 times as never taken. Every comparison has a site number, and with CmpLog on the VM appends `(site, op, a, b)` to a log. Faults never panic the host; they end the run with a `Crash` holding the kind, the faulting instruction, its source line and the call stack.

**Novelty.** After a run, each nonzero counter is replaced by its AFL bucket (1, 2, 3, 4-7, 8-15, 16-31, 32-127, 128+). A *feature* is an (edge, bucket) pair. An input joins the corpus if it has a feature the "virgin" map has never seen.

**Schedules.** `explore` gives each entry AFL's performance score (faster, wider and deeper entries get more havoc iterations). `fast` multiplies that by `2^s / f`, where `s` counts how often the entry was picked and `f` how often its path was executed, so rarely exercised paths get exponentially more energy. The table of path counts stops growing at about a million paths. `entropic` follows libFuzzer: each entry keeps a histogram of the rare features (seen fewer than 256 times overall) its mutants reached; energy is the Shannon entropy of that histogram with Laplace smoothing for the rare features it never reached, and entries are sampled in proportion to energy. The logarithm is computed with plain IEEE arithmetic, not libm.

**Input-to-state.** The first time an entry is picked, it is run with CmpLog. For each comparison `a op b`, the encodings of `a` (1, 2, 4 or 8 bytes, little and big endian) are searched for in the input, and each hit is replaced by the encoding of `b` (and `b±1` for ordered comparisons), and the other way round. This solves 32-bit magic numbers and single checksums in one step. The same operands also feed the dictionary; each comparison site may add at most 8 tokens, so a site that produces a new value on every run (a checksum) cannot fill it with noise.

**Checksum bypass.** A comparison is classed as a checksum check when one operand is a 32-bit value that is read from the input (flipping one of its bytes changes the operand) and the other operand changes when an unrelated input byte is flipped. The test runs on every new corpus entry and on one mutant in 64, because an input that fails a check adds no coverage and is never kept. Such sites are then forced to succeed, so havoc can explore behind them. A crash found that way is repaired before it is reported: the input is re-run with CmpLog, the first failing forced comparison is patched (stored value replaced with the computed one, at whichever occurrence makes that comparison hold), and this repeats until no forced check fails, which handles nested checksums in dependency order. The repaired input must crash with no forcing at all; if it does not, it is counted as a false positive and dropped.

**Minimization.** `tmin` runs ddmin down to single bytes and only stops after a pass that could remove no byte, so the result is 1-minimal for the same crash id. When checksum sites are known, each candidate is repaired before it is judged, so bytes can be removed from a checksummed input. `cmin` keeps, for every feature, the smallest input that has it, skipping features an already-kept input covers; the union of features is preserved by construction.

**Crash ids.** A crash id hashes the crash kind, the faulting instruction and the call sites of the three innermost frames, after recursion has been folded out of the stack: when a function is entered that is already on the stack, the frames above its first activation are dropped, so what is hashed is a path through the call graph that visits each function once. Without folding, the single `json` bug got six ids, one for each way `value` had last called itself; with it, it gets one. Frame base offsets are left out: like stack addresses they change with call depth, and including them splits one bug into many. All timeouts share one id.

**Parallel workers.** Each worker owns a VM and a corpus. Every 2,000 executions it publishes its new entries to a shared list and imports the others', keeping only those that are new to it. Workers are scoped threads, at most 64, 4 by default.

**Determinism.** There is no wall clock, hash-map order or libm call in the fuzzing loop, and a campaign does not depend on how it is cut into calls. The WebAssembly build finds the `chunks` bug with seed 1 at execution 45,689 and the `maze` bug at execution 650, the same executions as the native build.

## Benchmark targets

| target | bug |
|---|---|
| `maze` | an assertion behind five magic-number gates (32-, 16- and 8-bit) |
| `checksums` | out-of-bounds write in the third record of a message with a CRC-32 per record and one over the whole message |
| `chunks` | a PNG-like container (signature, chunk length, type and CRC-32); the palette chunk never checks its entry count |
| `json` | a JSON parser whose 16-byte key buffer check is off by one, only for keys in nested objects |
| `regex` | a backtracking-free matcher whose 8-slot quantifier frame table overflows on the ninth quantifier of a pattern |
| `lava` | four independent LAVA-style triggers; one guard is a transformed input value that input-to-state cannot see |

## Measured results

All numbers are from one run of the commands shown, on an Intel Mac that was busy with other work, Rust 1.94.0. Execution counts are exact and repeatable; seconds and rates are not.

**Time to the first bug**, `gorsefuzz bench --seeds 5 --execs 300000`: one worker, seeds 1000 to 1004, a budget of 300,000 executions. Each cell is runs that found a bug out of 5, then the median executions to the first one (a dash: the median run did not find it). Timeouts are not counted as bugs.

| target | blind | havoc only | +dict | +cmplog | +cmplog +dict | same, `explore` | same, `entropic` | same, `fast` +bypass |
|---|---|---|---|---|---|---|---|---|
| `maze` | 0/5 | 0/5 | 5/5, 171,070 | 5/5, 662 | 5/5, 648 | 5/5, 1,604 | 5/5, 260 | 5/5, 823 |
| `checksums` | 0/5 | 0/5 | 0/5 | 0/5 | 0/5 | 0/5 | 0/5 | 5/5, 10,550 |
| `chunks` | 0/5 | 0/5 | 0/5 | 0/5 | 0/5 | 0/5 | 0/5 | 2/5, - |
| `json` | 0/5 | 5/5, 25,015 | 3/5, 53,490 | 5/5, 5,646 | 5/5, 5,505 | 5/5, 7,062 | 5/5, 8,190 | 5/5, 5,537 |
| `regex` | 4/5, 110,847 | 4/5, 67,224 | 3/5, 41,451 | 2/5, - | 2/5, - | 2/5, - | 3/5, 134,949 | 2/5, - |
| `lava` | 5/5, 5,102 | 5/5, 1,544 | 5/5, 329 | 5/5, 76 | 5/5, 76 | 5/5, 116 | 5/5, 42 | 5/5, 77 |

"blind" mutates only the seed and never keeps an input; "havoc only" adds coverage feedback and nothing else. Columns without a schedule name use `fast`. In `lava` the median run found 1 of the 4 bugs in the first two columns and 3 of 4 in the others; the fourth was never found. With a budget of 2,000,000 executions, `chunks` with bypass was found in 3 of 5 runs (median 870,041 executions) and in 0 of 5 for every other configuration.

What the table shows, including what it does not: coverage feedback is what finds `json` (0/5 blind; 5/5 with feedback in every configuration but the dictionary without comparison logging, 3/5); comparison logging is what opens `maze`; bypass is what reaches both checksum targets. On `regex` feedback does not help: blind mutation of the 16-byte seed found the bug in 4 of 5 runs, the default configuration in 2 of 5, and the median blind run needed 0.4 seconds where the median havoc-only run needed 8.6, because kept inputs grow towards the 4,096-byte limit and the matcher is quadratic. No schedule is clearly better than the others on these targets.

**Coverage feedback against blind mutation, same time budget.** `gorsefuzz run json --workers 1 --time 5s --seed N` with `--blind`, with `--no-cmplog --no-dict`, and with the defaults, for seeds 1, 2 and 3:

| configuration | executions in 5 s | edges reached | first bug at execution |
|---|---|---|---|
| `--blind` | 1,126,000 / 1,132,000 / 1,128,000 | 22 / 22 / 22 | never |
| coverage feedback, havoc only | 792,000 / 668,000 / 756,000 | 189 / 191 / 196 | 27,591 / 67,382 / 105,762 |
| defaults (CmpLog and dictionary) | 636,921 / 648,305 / 653,146 | 202 / 202 / 201 | 5,889 / 5,522 / 6,512 |

**Default command line, 10 seconds.** `gorsefuzz run <target> --seed N --time 10s` (4 workers; `--bypass` for the two checksum targets), seeds 1, 2 and 3. Every planted bug except the fourth `lava` trigger was found in all three runs, with one exception: the `regex` run with seed 2 did not find its bug in 10 seconds. Every bug was reported under exactly one crash id. Executions of the finding worker at the first report: `maze` 645 / 637 / 660; `json` 6,084 / 5,677 / 5,919; `regex` 58,416 / not found / 12,660; `lava` three bugs within 314 / 187 / 173; `checksums` 1,485 / 6,021 / 1,466; `chunks` 688,652 / 516,318 / 88,170. On `regex` every run also reported a timeout and two of them a stack-depth crash: the matcher has quadratic running time and unbounded recursion besides the planted bug.

**Speed**, `gorsefuzz bench --speed` (havoc only, 3 seconds each), executions per second in total:

| target | 1 worker | 2 workers | 4 workers |
|---|---|---|---|
| `maze` | 371,925 | 702,125 | 1,341,305 |
| `json` | 147,908 | 316,774 | 546,011 |
| `regex` | 33,100 | 65,966 | 72,268 |

## Usage

```sh
cargo build --release
./target/release/gorsefuzz run targets/maze.gorse --corpus out/corpus --seed 1 --workers 4 --time 60s
./target/release/gorsefuzz run chunks --bypass --execs 500000 --first-crash   # bundled targets by name
./target/release/gorsefuzz run json --blind --time 5s                         # baseline without feedback
./target/release/gorsefuzz tmin targets/json.gorse out/crashes/crash-0123456789abcdef
./target/release/gorsefuzz tmin chunks crash-file --bypass                    # keep checksums valid
./target/release/gorsefuzz cmin targets/json.gorse out/corpus -o out/corpus.min
./target/release/gorsefuzz show-coverage targets/json.gorse out/corpus.min
./target/release/gorsefuzz bench --seeds 5 --execs 300000   # time-to-bug table
./target/release/gorsefuzz bench --speed                     # execs/s with 1, 2, 4 workers
```

`run` loads seeds from `--corpus` (every regular file that is not hidden; seeds longer than 4,096 bytes are cut to that length) and writes every entry the workers kept back to it. Files are written under a temporary name and renamed, so an interrupted run leaves no half-written entry. An option that is not known is an error. Each new crash and its minimized form go to `--crashes` (by default a `crashes` folder next to the corpus; without either option nothing is written). `--schedule fast|explore|entropic`, `--no-cmplog`, `--no-dict`, `--bypass` and `--blind` select the configuration. `--first-crash` also stops at a timeout.

## Tests

```sh
cargo test --release            # 67 tests: VM semantics, mutators, schedules, tmin, cmin, end-to-end bug finding,
                                # the command line, and property tests of the compiler and VM
sh scripts/planted-bugs.sh      # plants five fuzzer bugs and checks that the tests catch each one
sh scripts/build-web.sh         # builds web/dist with the wasm module
node scripts/check-page.mjs     # runs the page in Chromium at 1280 and 375 px (needs Playwright)
```

The end-to-end tests use fixed seeds and execution budgets. For `regex` and `chunks` the seed is one that finds the bug early; the table above shows that not every seed does.

The planted bugs are: a hit-count bucket off by one, input-to-state patching the wrong operand side, splicing an entry with itself, `tmin` removing bytes without re-running, and crash ids that hash every frame including its base offset.

`tests/robustness.rs` fuzzes the fuzzer's own substrate with a seeded generator: 400 generated programs and about 11,000 malformed sources (token soup, mutated copies of the bundled targets, raw bytes) must neither panic the compiler or the VM nor run past the step budget, runs must repeat exactly with and without tracing, and every crash a campaign reports on 80 generated programs, with and without checksum bypass, must reproduce in a fresh VM under the same id before and after `tmin`. `tests/cli.rs` runs the binary: bad arguments are error messages, odd seed files are handled, and a one-worker run replays exactly.

## Limitations

- Finding `chunks` and `regex` depends on the seed: 2 of 5 single-worker runs found each of them within 300,000 executions (`chunks` with bypass, `regex` with the defaults).
- The `checksums` and `chunks` bugs are only reachable with `--bypass`; plain input-to-state fixes a checksum on a corpus entry, but every later mutation breaks it again.
- Bug C in `lava` compares a transformed input value, which input-to-state cannot solve; havoc must hit 32 bits by chance, and no run here did.
- Checksum detection only recognises 32-bit values stored verbatim (little or big endian) in the input.
- Corpus entries found under checksum bypass are saved unrepaired; only crashes are repaired.
- `tmin` only deletes bytes. It cannot shrink a field whose length is stored elsewhere in the input: the repaired `chunks` crash in the picture stays at 94 bytes.
- Crash ids fold recursion but still hash three call sites: a bug in a helper that is called from several places gets one id per caller.
- `--time` is checked when a worker syncs, every 2,000 executions, so a target that times out on most inputs overruns the limit.
- There is no trimming of corpus entries, so inputs tend to grow. `lava`, which loops over its whole input, ran at about 80,000 executions per second with 4 workers, against 1,300,000 for `maze`.
- With several workers, or with `--time` instead of `--execs`, a run is not repeatable.
- The language is small and dynamically typed; type confusion in a target is reported as a crash.

## License

MIT
