# Phase 4 — Ground truth, scored

Status: carried out on 2026-12-05. Six programs, six answer keys, six scorer
inputs, one score table.

Phase 4 follows `docs/work-division.md` §"Phase 4". The core pipeline is
unchanged: no edits to `normalize`, `classify`, `syscall_kind`, the event enum,
the sandbox tools, or the decoded syscall set.

## Protocol and its limit

The intended protocol is two people: an author writes a program and its answer
key, then a scorer who has not read the source writes `inputs.toml`, runs
`behave`, and records hits and misses. The author does not score their own
program.

This run was executed by **one agent**, so the blind separation cannot be fully
honored. The order below was still enforced:

1. Programs written (`probes/*.rs`, six new bins).
2. Answer keys written (`probes/answer_keys/*.toml`), before any input or run.
3. Scorer inputs written (`examples/groundtruth/*.toml`), from the keys only.
4. All six programs run; hits and misses recorded from `report.json`.
5. The keys were not edited after the first run.

Read the table as a self-check, not as a blind score. A two-person rerun can
reuse the keys and inputs unchanged.

## Programs

| Program | Track | Binary | Behavior | Answer key |
| --- | --- | --- | --- | --- |
| Config and cache | Behavior | `config_cache` | Read `app.conf`, write `cache/state.bin` on every run | `probes/answer_keys/config_cache.toml` |
| Sync connect | Runtime | `sync_connect` | Connect to `127.0.0.1:65000` only when argv has `--sync` | `probes/answer_keys/sync_connect.toml` |
| Env spawn | Runtime | `env_spawn` | Spawn `/bin/sh -c true` only when `GT_SPAWN` is set | `probes/answer_keys/env_spawn.toml` |
| Cache drop | Behavior | `cache_drop` | Create `~/.cache/gt-state.tmp`, then delete it | `probes/answer_keys/cache_drop.toml` |
| Negative control | Runtime | `negative_control` | Exit without any behavior event | `probes/answer_keys/negative_control.toml` |
| Rename | Behavior | `rename_file` | Write `old.txt`, rename it to `new.txt` | `probes/answer_keys/rename_file.toml` |

Each program runs **two cases** so "invariant" is meaningful. A single case
makes every event invariant (`src/diff.rs:69-70`), which would not test the
classifier.

Two deliberate input details:

- `cache_drop` sets `HOME=.` in both cases so the program's `~/.cache` lands
  inside the sandbox working directory. Without it, `~` is undefined because
  the tool clears the environment (`src/trace_run.rs:132-137`).
- `sync_connect` uses a local port. The sandbox has a new network namespace, so
  the connect fails with `ECONNREFUSED`; the tracer keeps failed connects by
  design (`src/trace_run.rs:566-575`).

## Scoring rule

Per program, from `report.json`:

- **Recovered set `R`**: the union of `behavior` across all findings. This is
  the set of events the tool claims for the program, including noise. It is
  not the ordered graph.
- **Answer set `K`**: `must_appear` in the answer key (program-attributable
  events only).
- **TP** = `R ∩ K`; **precision** = `|TP| / |R|`; **recall** = `|TP| / |K|`.
- **Conditional** is scored separately: the event and the trigger note must
  both match, exactly as in `probes/answer_keys/*.toml`.
- Events of a kind in `must_not_appear_kinds` are violations, reported
  separately.
- Loader and runtime noise is **not** filtered out of the strict score. The
  note column gives the precision with loader-system reads removed, so the
  noise is visible rather than hidden. The decoded set was not expanded.

Recovered events can be listed with:

```bash
jq -r '.findings[] | (.Invariant.behavior // .Conditional.behavior) | tostring' \
    /tmp/phase4/sync_connect/report.json | sort -u
```

## Results

| Program | Precision | Recall | Conditional result | Notes |
| --- | --- | --- | --- | --- |
| Config and cache | 0.40 (2/5) | 1.00 (2/2) | N/A — keyed invariant | 3 loader FPs; 1.00 without loader reads |
| Sync connect | 0.25 (1/4) | 1.00 (1/1) | **PASS** — `NetConnect 127.0.0.1:65000`, `present_in=["sync"]`, `absent_from=["baseline"]`, note `argv=["--sync"]` | 3 loader FPs; 1.00 without loader reads |
| Env spawn | 0.40 (2/5) | 1.00 (2/2) | **PASS** for both `Spawn` and `Exec /bin/sh`, note `env GT_SPAWN=1` | 3 loader FPs; 1.00 without loader reads |
| Cache drop | 0.40 (2/5) | 1.00 (2/2) | N/A — keyed invariant | 3 loader FPs; 1.00 without loader reads |
| Negative control | 0.00 (0/3) | n/a (empty key) | N/A — no behavior expected | 3 loader FPs; no behavior violations |
| Rename | 0.50 (3/6) | 1.00 (3/3) | N/A — keyed invariant | 3 loader FPs; 1.00 without loader reads |

`must_not_appear_kinds` violations: **none** for any program.

The strict precision is exactly `|K| / (|K| + 3)` for every program with a
key, because every run carries the same three loader reads:

```
FileRead /lib/x86_64-linux-gnu/libc.so.6
FileRead /lib/x86_64-linux-gnu/libgcc_s.so.1
FileRead /proc/self/maps
```

That is the noise floor of a dynamically linked Rust target in this
environment. The negative control demonstrates it directly: its key is empty,
so strict precision is 0 by definition even though it performed no behavior.

## Per-program detail

- **Config and cache** — recovered `FileRead app.conf`, `FileWrite
  cache/state.bin`, invariant. Resources: `app.conf`, `cache` (mkdir resource,
  no event), `cache/state.bin`. The ordered graph shows `FileRead app.conf`
  twice (the read call returns data, then EOF); set scoring counts it once.
- **Sync connect** — the `NetConnect` finding is conditional and absent from
  `baseline`. Network resource `127.0.0.1:65000` appears only in `sync`. No
  other program-attributable event.
- **Env spawn** — `Spawn` and `Exec /bin/sh` are separate conditional findings,
  both with `present_in=["spawn"]`, `absent_from=["baseline"]`, note
  `env GT_SPAWN=1`. Process resources: `/bin/sh`, `spawn`.
- **Cache drop** — `FileWrite` then `FileDelete` of `./.cache/gt-state.tmp`,
  invariant. Resources: `./.cache` (mkdir) and the tmp path.
- **Negative control** — recovered set is loader-only `FileRead`. No
  `FileWrite`, `FileDelete`, `NetConnect`, `Exec`, or `Spawn`. A zero-event
  trace is not attainable for a dynamically linked ELF; the answer key says so
  instead of pretending otherwise.
- **Rename** — `FileWrite old.txt`, `FileDelete old.txt`, `FileWrite new.txt`,
  invariant. Resources: `old.txt`, `new.txt`. This exercises the Phase 1 map
  that expands `rename` into delete-old plus write-new.

## Observations

1. **Recall is 1.00 everywhere.** Every program behavior used a decoded syscall
   (`openat`, `read`, `write`, `unlink`, `rename`, `socket`, `connect`,
   `clone`/`fork`, `execve`). There were no out-of-vocabulary misses in this
   set. The known gaps (`pread64`, `pwrite64`, `readv`, `writev`, `sendto`,
   `recvfrom`, `sendmsg`, `recvmsg`; `docs/execution.md:415-424`) were not
   exercised by these six programs, so they remain untested rather than
   disproven. A future program using `File::read_at` would produce a recall
   miss and must be recorded, not patched away.
2. **Precision is dominated by loader noise.** Three `FileRead` events per run
   are constant. Any report that scores strictly will show this. It is the
   concrete motivation for the demo denylist discussed in Phase 5
   (`docs/work-division.md:93`); a filter must be labeled, and the unfiltered
   numbers above must remain the record.
3. **Set scoring hides order and duplicates but not resources.** `mkdir` is
   visible only on `resources`, never as a finding (`src/events.rs:266-269`).
   That is why the keys list `cache` and `./.cache` under resources.
4. **Determinism check.** All six programs were run a second time to a separate
   output directory. The finding event sets were identical for all six. This
   is not a statistical claim; it is a same-environment repeat.
5. **Single-agent caveat.** The keys were written before the inputs and runs,
   but the same agent wrote the programs. A two-person rerun is the real
   Phase 4 protocol.

## Re-running

```bash
cd /home/krak1n/behave-rs
cargo build --bins
rm -rf /tmp/phase4 && mkdir -p /tmp/phase4
for p in config_cache sync_connect env_spawn cache_drop negative_control rename_file; do
    ./target/debug/behave ./target/debug/$p \
        --inputs examples/groundtruth/$p.toml \
        --out-dir /tmp/phase4/$p
done
```

`--dot` is not needed for set scoring; the reports above were produced without
it. Add it if the ordered graph is wanted.

## Files added by Phase 4

```
probes/config_cache.rs          probes/answer_keys/config_cache.toml
probes/sync_connect.rs          probes/answer_keys/sync_connect.toml
probes/env_spawn.rs             probes/answer_keys/env_spawn.toml
probes/cache_drop.rs            probes/answer_keys/cache_drop.toml
probes/negative_control.rs      probes/answer_keys/negative_control.toml
probes/rename_file.rs           probes/answer_keys/rename_file.toml

examples/groundtruth/*.toml     six scorer inputs
Cargo.toml                      six [[bin]] entries
docs/phase4.md                  this file
```
