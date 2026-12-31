# untwin: why did this fork stop sharing memory? (spec v1, 2026-12-27)

A Virtax machine started from a point shares the point's memory copy-on-write. Each page it writes becomes private for good.
untwin names, for every private page: how the bytes changed, which guest process and mapping owns it, and which guest
instruction first wrote it. It then measures, from the same point, whether a fix keeps more pages shared.

## Assumptions, and what breaks them
| Assumption | What must happen when it is false |
|---|---|
| `/sys/module/virtax_host/parameters/abi` is `2` | refuse before any ioctl; exit 3 |
| guest physical address / 4096 == page offset in the region (holds below the PCI hole) | refuse machines larger than 3 GiB; exit 3 |
| a page is 4096 bytes; x86-64 | refuse other architectures; exit 3 |
| the trace was attached before the workload | pages private at attach are only counted (`private_before`), never explained |
| `fault_address` is a guest physical address (EPT or NPT is on) | `kvm_intel.ept` or `kvm_amd.npt` must read `Y` or `1`, otherwise refuse with exit code 3 |
| one VMM process per machine; no public mapping machine->pid | the collector keeps faults per tgid; core picks the tgid (see "Choosing the VMM") |
| the witness wakes at the subject's last instant | processes that exited earlier own nothing: such pages are named by kernel flags |

`written` (ioctl nr 6) must never be called or even defined as callable: it clears dirty marks and breaks live moves.
Only read-only ioctls are allowed: regions(16), holds(8), read(14), held(12).

## Workspace (Rust 2024, stable; Apache-2.0 except where said)
- `crates/untwin-core`   pure library: no I/O, no unsafe. Formats, classification, join, report model.
- `crates/untwin-host`   ioctl client for `/dev/virtax-control` (layouts ported from Virtax `abi.zig`, GPL-2.0-only OR MIT; we take MIT, see THIRD_PARTY.md).
- `crates/untwin-trace`  loads the eBPF program and returns faults. The eBPF source itself is GPL-2.0-only OR MIT.
- `crates/untwin-witness` static x86_64-unknown-linux-musl binary that runs only inside a disposable fork.
- `crates/untwin`        the CLI (and `untwin mcp`), using the `virtax` crate from crates.io.

## Wire formats
### Request to the witness (stdin, text, one item per line, `END` last)
`P <pfn hex>` a page to name. `R <pfn hex> <rip hex>` the first writer's instruction pointer for that page. `END`.
### Answer from the witness (stdout, JSON Lines, in this order, last line is `end`)
```
{"t":"hello","v":1,"kernel":"7.0.0"}
{"t":"proc","pid":1,"ppid":0,"comm":"postgres","exe":"/usr/lib/postgresql/17/bin/postgres"}
{"t":"page","pfn":4711,"flags":1099511627884,"owners":[{"pid":1,"va":94255,"map":"/dev/zero (deleted)","kind":"file"}],"owners_total":1}
{"t":"rip","rip":94255123,"pfn":4711,"space":"user","pid":1,"map":"/usr/.../postgres","off":6644017,"sym":"PinBuffer","sym_off":33,"match":"owner"}
{"t":"rip","rip":18446744071562067768,"pfn":4711,"space":"kernel","sym":"clear_page_erms","sym_off":11,"match":"kernel"}
{"t":"end","pages":1,"rips":2,"skipped_procs":0}
```
- One `page` line per distinct `P`, one `rip` line per distinct (rip, pfn) from `R`; an `R` alone does not produce a `page` line.
- `owners_total` and `shared_by` count mappings, not processes. `off` is the byte offset in the file. `flags` is 0 when they could not be read.
- `ppid` and `exe` are null when they could not be read.
- `kind`: `anon` | `heap` | `stack` | `file` | `other`. `owners` holds at most 8; `owners_total` is the true count. `va` is the virtual address in bytes.
- `match`: `owner` (the RIP lies in an executable mapping of a process that owns the page), `other` (only in processes that
  do not own it, and all of them agree on the same file and offset), `ambiguous` (they disagree), `none`, `kernel`.
- `sym` is null when unknown; never a guess. Nearest ELF symbol counts only when the offset lies inside the symbol's size
  (size 0: up to the next symbol). `.symtab` is preferred to `.dynsym`. Kernel symbols come from /proc/kallsyms.
- The command line and environment of a process are never read: they hold secrets.
- Answer lines are sorted by pid, pfn, then (rip, pfn). The witness's own process is left out of `proc` and `owners`.
- Input of up to 1,000,000 items works in under 200 MB of memory. A process that exits during a sweep counts as skipped.
  With any skips, the witness repeats enumeration and scanning after 50 ms, up to five sweeps total. It uses the first
  sweep with zero skips, or the fifth sweep and its `skipped_procs` count.
### Faults from the collector
`Fault { tgid: u32, pfn: u64, rip: u64, first_ns: u64, hits: u32 }`, one per (tgid, pfn): the FIRST write, meaning the first one the map accepted; `hits` stops at `u32::MAX`. Plus `lost: u64`,
the number of write faults that could not be recorded, for any reason (map full, busy, no memory). `lost > 0` must reach the report.

## untwin-core API
```rust
pub const PAGE: usize = 4096;
pub struct Run { pub first: u64, pub count: u64 }                       // pages
pub fn runs_from_bytes(raw: &[(u64, u64)]) -> Result<Vec<Run>, CoreError>; // (byte offset, byte size); unaligned, zero-size, overflowing or overlapping => Err; sorted and merged
pub fn pages(runs: &[Run]) -> impl Iterator<Item = u64>;
pub enum Change { Same, Zeroed, Counter, FewWords, Rewritten }
pub fn classify(base: &[u8; PAGE], now: &[u8; PAGE]) -> Change;
```
`classify`, checked in this order: bytes equal => `Same`. `now` all zero => `Zeroed`. Otherwise look at the 512 little-endian u64 words that
differ: every differing word has `0 < base < 2^32` and `|now - base| <= 4096` => `Counter`; at most 8 differing words => `FewWords`; else `Rewritten`.
```rust
pub struct Fault { pub tgid: u32, pub pfn: u64, pub rip: u64, pub first_ns: u64, pub hits: u32 }
pub struct Chosen { pub tgid: u32, pub named: u64, pub outside: u64 }
pub fn choose_vmm(grown: &BTreeSet<u64>, held_after: &BTreeSet<u64>, faults: &[Fault]) -> Result<Chosen, CoreError>;
```
Choosing the VMM: for each tgid count `named` = its pages in `grown`, `outside` = its pages not in `held_after`. Candidates need `named > 0`
and `outside * 100 <= (named + outside) * 5`. Most `named` wins. A second candidate with `named * 2 > best` => `Err(AmbiguousVmm)`.
None => `Err(NoVmm)`. If `grown` is empty => `Err(NothingGrew)`.
```rust
pub fn parse_witness(lines: &str) -> Result<Witness, CoreError>;  // no `end`, unknown version, or counts that do not match => Err; unknown fields are ignored
pub struct Input<'a> { pub before: &'a [Run], pub after: &'a [Run], pub changes: &'a BTreeMap<u64, Change>, pub faults: &'a [Fault], pub lost: u64, pub witness: &'a Witness }
pub fn explain(input: Input) -> Result<Report, CoreError>;
```
`Report` (serde, `schema: 1`) has `private_before`, `private_after`, `grown` (after minus before, as sets), `named` (grown pages with a write fault),
`unnamed`, `shrunk` (before minus after), `lost`, `rows`, `pages`. Invariants, for every input: `named + unnamed == grown`; the `pages` fields of
`rows` sum to `grown`; every grown page is in exactly one row. Missing facts become the explicit value `unknown`, never a dropped page.
`traced` is false when `faults` is empty and `lost` is 0 (a machine that already ran): `explain` then skips the choice of a VMM and reports every grown page as unnamed.
With faults, `explain` calls `choose_vmm` and uses only that tgid's faults; its errors are returned. If nothing grew, the report is valid and has no rows.
Pages private before the trace are the count `private_before`; they get no row (the CLI prints them as "before the trace").
A row key is `(owner, writer, change)`; rows are sorted by pages descending, then key ascending.
- `owner`: from the page's owners: the lowest pid's `comm` + `kind` + `map`, with `shared_by` = `owners_total`. No owners: `kernel:` + the first match among the
  /proc/kpageflags bits: 10 buddy => `free`, 7 slab => `slab`, 26 pgtable => `pgtable`, 12 anon => `anon`, 5 lru => `pagecache`, else `other`.
- `writer`: `symbol+?` form is not used; it is `{space, map, sym, off, match}`; without a symbol, `sym` is null and `off` is kept. No fault => `space: "unknown"`.
```rust
pub struct Arm { pub name: String, pub grown: Vec<u64> }                  // one entry per repeat
pub fn compare(idle: &Arm, before: &Arm, after: &Arm) -> Result<Comparison, CoreError>;
```
Medians (even count: mean of the middle two, as f64). `caused_before = median(before) - median(idle)`, `caused_after` likewise, each floored at 0 with `below_idle: true` when it was
negative. `saved_pages = caused_before - caused_after` may be negative (the fix made it worse) and is reported as such. `saved_percent` is null when `caused_before == 0`.
`below_idle` is one flag: at least one of the two arms was below idle. `saved_percent = 100 * saved_pages / caused_before`.
`verdict`: `better` only if max(after) < min(before); `worse` only if min(after) > max(before); else `not_shown`. Any empty arm => Err. All three spreads (min, max) are in the output.

## CLI (exit codes: 0 done, 1 failed, 2 bad arguments, 3 this host cannot be measured, 4 measured but incomplete: lost faults or a missing witness)
- `untwin doctor`                              what this host allows, one line per check
- `untwin trace --point P [--repeat N] -- CMD…`     fork P, attach, run CMD inside, pause, compare with P, witness, report
- `untwin explain MACHINE --point P`           for a machine that already ran: owner and change, no writer
- `untwin compare --point P [--point-after Q] --before CMD --after CMD [--repeat 3]`   plus an idle arm, interleaved
- `untwin page --before FILE --after FILE [--compare FILE] [--title T] [--before-label A] [--after-label B] [--highlight FUNCTION]`   write a self-contained HTML page to stdout from saved trace JSON Lines and optional comparison JSON, offline
- `untwin mcp`                                 the same operations as MCP tools over stdio
Every command takes `--json`. Everything untwin creates carries the label `untwin=<run id>` and is removed at the end, also after Ctrl-C and after an error; `untwin clean` removes leftovers by the ids recorded in the journal (see G1).

## Known limits (say them in the report and the README)
- The writer is the instruction that stored first, not its caller. When the kernel clears or copies a page on behalf of a program, the writer is
  `clear_page_erms` or similar, and the report says "kernel, clearing a page"; it does not claim to know which program asked for it.
- Owners are read after the workload stopped. A page freed by then is `kernel:free`; its writer is still known.
- Pages written by the VMM itself (device DMA) cause no guest fault, so they stay unnamed.

## Settle time
About 4 seconds after a machine starts from a point, Virtax 0.1.21 drops the open connection to the guest's init once, and an exec in progress
fails with `Unavailable::Unreachable` (seen with `vx machine exec` too, 3 of 3 runs on one nested test host). So every fork waits `--settle` seconds
(default 6) after it is running and before anything is measured or executed. `idle`, `before` and `after` wait equally, and the trace attaches after
the wait. Idle then runs for as long as the median `before` command took, unless `--idle-seconds` is given.

## Decisions after the first review
These win over earlier sections where they differ.

**D1. Pick the VMM before the trace, never by overlap.** On a Virtax 0.1.21 host: each `virtax-vmm` process holds one `/dev/net/tun` fd;
`/proc/<pid>/fdinfo/<fd>` has `iff:\t<tap>`; `/sys/class/net/<tap>/ifindex` gives the index; the BPF hash map named `VIRTAX_TAPS` maps that index
(u32, host order) to the guest IPv4 (4 bytes, network order); the API gives the same address for the fork's `eth0`. Resolve address -> pid after the
fork runs and has settled. Open the map read-only (`BPF_F_RDONLY`) and only look keys up. Record pid and its start time (`/proc/<pid>/stat` field 22)
and check both again after the command. The eBPF program keeps only events of that tgid (set through a read-only global before load), so other
machines cannot fill the map. An upgrade can leave the previous
worker's `VIRTAX_TAPS` loaded, so look in every map of that name: a pid matches when any of them ties its tap to the address. Zero or several matches, a missing map, or a changed start time means: no writer names, every writer `unknown`, a
clear reason in the report, exit 4. Do not fall back to overlap. `choose_vmm` goes away or stays only as a consistency check.
`doctor` reports whether the map is found.

**D2. `explain` does not pause by surprise.** A machine that is already paused or stopped is read as it is and left as it is. A running machine is refused
(exit 2, with the reason) unless `--pause` is given. With `--pause`: write the journal (D3) with the source machine id first, print to stderr the id
and the exact `untwin clean --run <id>` that resumes it, then read the phase again directly before pausing. Resume only if this run's own pause was
accepted. If the outcome of the pause or resume is unknown, poll for up to 30 s, and if it is still unknown say so and exit 3. Take a per-machine lock file so
two runs cannot pause the same machine.

**D3. Journal.** Before the first create or pause, write `<state dir>/<run id>.json` (mode 0600, directory 0700, fsync file and directory): run id, point,
source machine if any, whether this run paused it, start time. State dir: `--state-dir`, else `$UNTWIN_STATE_DIR`, else `/var/lib/untwin`. Update it as
steps finish and delete it only when cleanup is verified. `untwin clean` with no `--run` lists unfinished runs and changes nothing;
`untwin clean --run <id>` finishes one, including resuming the source it paused.

**D4. Cleanup is verified, not assumed.** If any create had an unknown outcome, list again every second for 10 s and remove what appears. Report
`cleanup.verified: true|false`. False means a non-zero exit, a kept journal and a printed `clean` command. Every resource gets a second label
`untwin-nonce=<random>` that is stored only in the journal; `clean` needs both labels, except with `--force-run`. Re-read the labels directly before each stop and
each remove. The remaining gap between that read and the call cannot be closed with the API: state it in Known limits.

**D5. Memory budget.** Intern guest strings once per report. Add `--max-memory <MiB>` (default 512) as an estimate over witness records, page records and
strings; passing it ends the run through normal cleanup with a clear error. `trace --repeat` writes each report as it finishes (JSON Lines with `--json`)
and keeps only counts.

**D6. Say what is compared.** Content change is "against a fresh fork of the same point", not "against the point". Rename the field to `versus_fork` and
fix every sentence. `explain` checks that the machine was started from the given point when the API can tell, and refuses a known mismatch.
Read `region` and `own` names again after the byte read; if they changed, mark `versus_fork` as `unknown` for that run.

**D7. Say when owners were seen.** The report has `owners_seen: "in a fork taken after the command, <seconds> s after it resumed"`. Never merge process facts
across witness batches: key them by (batch, pid).

**D8. Verdict words.** `better` and `worse` need at least 3 samples per arm, ranges that do not overlap, and a difference that remains after idle is taken
off. Otherwise the verdict is `not_shown`. With `--point-after`, measure an idle arm for that point too and subtract each arm's own idle. Text output always
says "in this run".

**D9. Missing facts reach the report.** The witness reports `skipped_procs` and hidden PFNs (present but PFN 0) from
the selected sweep and counts unreadable kpageflags afterward. These counts are shown and give `unknown` owners, never
`kernel:other`. Any of them above 0 gives `complete: false`; exit 4 only when a grown page is affected.

**D10. Guest text and help.** JSON escapes control and bidirectional characters in guest text. MCP leaves out file paths by default (base name only) and has
an explicit `include_paths` argument. `trace`, `compare` accept `--command-file <file|->` so secrets need not be in argv. Top-level `--help` shows
the two environment variables, a first run with `doctor`, and that untwin must run on the worker as root; `explain --help` says to pause the machine first, and
`clean --help` says where the run id comes from.

## Decisions after the second review
These win over everything above.

**E1. untwin never pauses or resumes a machine it did not create.** The API cannot prove who paused a machine, so every recovery scheme can either leave
it paused or undo someone else's pause. Remove `--pause`, the pause and resume requests for source machines, the source fields in the journal and the
per-machine lock. `explain` accepts only a machine whose phase and wanted phase are both `paused`. Anything else, `stopped` too, exits 2 and says to run
`vx machine pause` first and `vx machine resume` after. It reads the phase again directly before the capture. If the machine was resumed in that gap Virtax
still accepts the capture, which stops it briefly: state this in Known limits.

**E2. Use the live tap map.** Take the `VIRTAX_TAPS` map that belongs to the program attached to that tap: query the tcx ingress programs on the
candidate's interface index, take their map ids, and look the index up in the map of that name among them. No such map, several, or a program that cannot be
read: no match. Do not consult other maps. `doctor` needs only to find at least one map of that name.

**E3. The journal belongs to one cluster.** Store the normalized API address without credentials. `clean --run` refuses (exit 2, naming both
addresses) when it differs from the current one. `--force-run` does not override this.

**E4. A recorded resource that still exists is never "gone".** If its labels no longer match, leave it alone, list it under `remaining` with the reason, and
report `verified: false`. After an unknown create, the last inventory must start at least 10 s after the failed request and must succeed; listing has its own 5 s
deadline and does not wait behind removals. Otherwise `verified: false`.

**E5. Memory.** MCP cuts rows to its limit after each attempt and caps `repeat` at 10. `compare` counts from sorted ranges and never expands pages into a set.

**E6. `Machine.from` can change** when Virtax moves a machine. A mismatch prints a warning and sets `origin: "unconfirmed"`; it does not refuse. The core
report serializes `versus_fork` and still reads `change`.

**E7. `owners_seen`** covers the first request to the last answer of the successful witness calls. For `explain` it says "in a fork taken from the
paused machine".

**E8. Incomplete owners.** If a batch skipped processes or hid PFNs, an owner found for a grown page is a lower bound: show it with `owner_complete: false`,
and exit 4. Unreadable kpageflags alone do not matter for a page with a mapped owner.

**E9. Package.** eBPF sources and `faults.o` stay GPL-2.0-only OR MIT with both texts in `crates/untwin-trace/bpf/LICENSES/`. Crate `license` fields match
what each crate ships: untwin-host `Apache-2.0 AND MIT`, untwin-trace `Apache-2.0 AND (GPL-2.0-only OR MIT)`. `fixtures/README.md` must not refer to files
that are not in the repository.

## Decisions after the third review
These win over everything above.

**F1. Labels do not prove ownership.** Virtax copies a point's labels to a machine made from it, and a machine's labels to a point captured from it, unless
the caller passes its own. It never copies the name. So every create gets its own name, `untwin-<run id>-<random id>`, and the journal records the kind and that
name before the request is sent. Cleanup may stop or remove only (a) an ID that a create call returned to this run, or (b) a resource of the recorded kind that has
exactly the recorded name of a create whose result is unknown, and both labels. `--force-run` without a journal requires the run label and a name that starts with
`untwin-<run id>-`. Ownership is read again directly before each stop and remove, name included. Anything else that carries the labels is left alone. It is
listed on stderr and in JSON as `not_ours`, and does not make cleanup fail.

**F2. An unknown create stays open.** A create whose result is unknown is settled only when its resource is found by F1 and removed, or when a complete inventory
that started at least 10 minutes after the request does not show it. Until then cleanup reports `verified: false`, says that a create may still appear, keeps the
journal and names the command to run later. It does not wait for the 10 minutes: the existing 10 s of scans stay. A clock that went backwards counts as not elapsed.

**F3. `explain` with a point of another size.** Region sizes that differ make `versus_fork` `unknown` with one stated reason. Owners, the origin warning and
`origin: "unconfirmed"` are still reported.

**F4. MCP keeps no ranges.** MCP results carry the count of pages that were private before, not the ranges, and drop the ranges after each attempt. The CLI's JSON
keeps them.

**F5. The known-writer example checks pages.** `known_writers serve` writes, for each region, the function name and guest page number of every page it will touch,
read from its own pagemap after warming and before it reports ready. `examples/check_known.py` compares that list with the JSON report page by page.

## Decisions after the fourth review
These win over everything above, F1 and F2 included.

**G1. untwin stops and removes only an ID that one of its own create calls returned.** No name, label, prefix or age ever makes a resource removable. Before each
stop and remove the resource must still carry the run's two labels; if not, it is left alone and listed under `remaining` (E4). Remove `--force-run`, the
label inventories, `not_ours`, the wait for late creates, the 10-minute rule and `observed_ids`.

**G2. A create whose answer was lost is handed to the operator.** The journal records the kind and the unique name before each request (as in F1) and drops the
record when the call gives a definite answer. If the record is still there at cleanup, untwin lists resources of that kind with exactly that name, removes none of
them, reports `verified: false` with `unanswered_create: {kind, name, candidates: [id...]}`, exits 1 and keeps the journal. The text says what may have been left,
that it may still appear, how to look (`vx <kind> list`) and that `untwin clean --run ID --forget` closes the journal once the operator has dealt with it. If the
listing fails, `candidates` is null and the text says so.

**G3. `--forget`** first removes the journal's known IDs as usual. If that succeeds it deletes the journal without asking about the unanswered create, and prints the kind
and name it stopped tracking. If a known ID remains, it keeps the journal. It is a CLI option only, not in MCP. A journal of an older form with an unknown create and no
name follows the same path, with the run label in place of the name in the text.

## Decisions after the fifth review

**G4. Separate idle arms.** Rotate all four arms. Start each idle arm after its matching command first runs and use that command's running median time.
`--idle-seconds` sets both durations. Subtract each workload's idle median. Show both idle rows and summaries. JSON `samples` is ordered `idle`, `before`, `after`, `idle_after`.

**G5. Stable trace regions.** Like compare, trace fails measurement and cleans up if the subject's region, private layer, or size changes across the command.

**G6. Authoritative absence.** GET NoSuch still requires a remove for a journaled create ID. Check labels whenever GET finds the resource. A remove NoSuch
confirms absence. A failed remove stays unverified even if GET returns NoSuch.

**G7. Other-process symbols.** Mark names resolved from another process in the text table. Page cause names keep the original symbol grouping.

**G8. Per-page instruction details.** Include the recorded hexadecimal `rip` and any known `sym_off` under each page's writer. Row keys stay the same.

**G9. Forgotten creates.** After closing the journal with `--forget`, list the forgotten kind and name in JSON and set `verified: false`. The exit code stays 0 on success.

**G10. Unknown create errors.** Treat the SDK's detailed `Unavailable::Other` on create as an unanswered create and retain the journal entry.

**G11. Lab creates.** Append the kind and name before creating a resource, and the returned ID when it comes; only cleanup removes lines. A create without an answer is named and left alone, the known IDs are still removed, and cleanup exits 1. An ID leaves the file only when its remove succeeded or said there is no such thing.
`UNTWIN_WORKER` sets the worker for the example machine create.

**G12. Redis reads.** The scripts differ only in `CLIENT NO-TOUCH` and require 300,000 GET hits on the same connection.

**G13. Freed pages.** The known-writer checker shows how many observed freed pages still match the original owner. Owner and byte changes for those pages
are not checked for the verdict.
