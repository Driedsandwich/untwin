# untwin

Virtax forks start by sharing all their memory with the point (the saved machine) they came from. Then they stop sharing it, page by page. Virtax can count those pages, but not say what wrote to them. **untwin runs a command in a fresh fork, lists the pages that are private afterwards and were not before, and names the instruction behind the first write fault it saw on each one.** The few pages where it saw none are counted too. The fault event on the host has only a guest physical address and an instruction pointer. So after the command, untwin forks the paused machine once more and looks up in that copy which process has the page and which function the instruction belongs to. Then it measures whether your fix helped. On our test host, one Redis setting cut the loss of shared pages from read-only `GET`s by 72.9%, a different data layout in Python cut it by 92.7%, and capturing a Postgres point after its cache was warm cut it by 86% to 91%.

## What it finds

Redis 7.4 with 300,000 keys. The workload is 300,000 `GET`s from one Lua script with no write command, yet the fork still loses 3,200 shared pages (12.5 MiB). In [`examples/`](examples):

    $ untwin trace --point "$POINT" --command-file get.sh
    Private pages: 1091 before the trace | 4291 after | 3200 grown | 0 shrunk
    Writers: 3190 named | 10 unnamed | 0 faults lost
    Byte changes are against a fresh fork of the same point.
       Pages  Owner                                  First writer                          Versus fork
        2303  redis-server anon (1)                  user lookupKey                        rewritten
         188  kernel:anon                            kernel copy_mc_enhanced_fast_string   rewritten
          70  kernel:other                           kernel copy_mc_enhanced_fast_string   rewritten
          47  kernel:other                           kernel, clearing a page (clear_page…  same
         ...

A *named* writer is an instruction that untwin saw trigger a first-write fault. The function name can still be `unknown`. In the Redis source, `lookupKey` is where a read stamps the access time into the object it found. Redis has a switch to disable that, `CLIENT NO-TOUCH on`:

| Pages made private (5 forks each) | Median | Range |
|---|---:|---:|
| 300,000 `GET` | 3,194 | 3,187–3,214 |
| Idle for about as long | 33 | 27–34 |
| The same `GET`s with `CLIENT NO-TOUCH on` | 886 | 854–915 |
| Idle for about as long | 30 | 23–35 |

Subtracting each idle median lowers the count from 3,161 pages to 856, **72.9% fewer**. A second point, captured from a new machine and measured the same way, dropped from 3,137 to 833, or 73.4%. The trace above and three more traces of the plain `GET`s all attributed 2,303 pages to `lookupKey`. With the switch on, three of three traces attributed no pages to `lookupKey`. Most of the remaining pages came from the kernel copying and clearing memory. Starting any command creates some of those pages: three traces of `sleep 3` on the same point grew by 414 to 431 pages.

[![untwin page: two maps of guest memory, before and after. The pages first written by lookupKey are gone after the change.](docs/redis.png)](https://driedsandwich.github.io/untwin/redis.html)

`untwin page` draws this from the saved JSON as one HTML file.

The moment of the capture matters. In an earlier round (whose reports we did not keep), points taken while Redis was still growing its key table made every fork repeat part of that work. In those runs, the same change showed only a 55% to 68% reduction. The [example](examples/README.md) waits for that key-table growth to finish.

Python 3.13, a loop that only reads 400,000 numbers, first with each one in its own small list and then all in one array:

| Pages made private (5 forks each) | Median | Range |
|---|---:|---:|
| Each number in its own `list` | 10,334 | 10,253–10,358 |
| Idle for about as long | 127 | 88–137 |
| All numbers in one `array` | 759 | 700–793 |
| Idle for about as long | 15 | 2–39 |

In three traces of the `list` version, untwin attributed 9,463 pages to `_PyEval_EvalFrameDefault`, the interpreter loop. Afterwards, all but two of those pages hold the same bytes as in a fresh fork. That fits how CPython works: the loop raises an object's reference count and lowers it again, and the write alone ends the sharing. Subtracting idle growth lowers the count from 10,207 pages to 744, **92.7% fewer**.

Postgres 17, 40,000 `pgbench -S` transactions, which only run `SELECT`s. This time the first writer says little. In three traces, 89% of the new private pages were first written by the kernel clearing or copying a page, and untwin cannot tell who asked for that. The owner column says more: 82% to 84% of the pages were `kernel:pagecache`, which is what untwin prints for a page that no process maps and that the kernel's flags put on its page lists. Postgres's shared buffers look like that when no running process has touched them. So we asked Postgres, on another machine built the same way. The table and its index are 19,139 blocks of 8 KiB, and 2,318 of those were in shared buffers at the capture. In each of three forks, the workload then read about 15,600 of the table's and index's blocks, or 122 MiB, into shared buffers. In three forks of a point captured after `pg_prewarm`, it read none. The effect on private pages:

| Pages made private (5 forks each) | Median | Range |
|---|---:|---:|
| Point captured before `pg_prewarm` | 39,449 | 39,049–39,626 |
| Idle for about as long | 2,035 | 1,626–2,083 |
| Point captured after `pg_prewarm` | 5,659 | 5,367–6,388 |
| Idle for about as long | 2,176 | 1,819–2,407 |

Subtracting idle growth lowers the count from 37,414 pages (146 MiB) to 3,483, **90.7% fewer**. A second pair of points, from a new machine, dropped from 35,398 to 5,083, or 85.6%, and measured again from 35,570 to 4,315, or 87.9%. Both points of a pair come from one machine, and the forks before and after run the same seeded `pgbench` command. The forks of the second point start with the table and its index, 150 MiB, already in the shared buffers they inherit.

These numbers come from one nested x86-64 test host running Virtax 0.1.26. The host was busy with other work at the time. Yours will differ, and `untwin compare` gives you your own. [examples/](examples/README.md) has the commands that build these machines, and [measurements/](measurements) has the reports behind these tables and a script that recomputes them. The three HTML pages, also in [docs/](docs), are [redis.html](https://driedsandwich.github.io/untwin/redis.html), [python.html](https://driedsandwich.github.io/untwin/python.html) and [postgres.html](https://driedsandwich.github.io/untwin/postgres.html).

## Is the name right?

[`known_writers.c`](examples/known_writers.c) answers that with a program whose writes are known in advance: two processes, each function writing its own shuffled set of pages. Before the point is captured, the program records which guest pages each function will touch. [`check_known.py`](examples/check_known.py) then compares that list with untwin's report page by page. Three traces gave the same result:

| What the program did | Pages | Right function | Right process | Byte change reported |
|---|---:|---:|---:|---|
| Wrote new bytes, then a second function wrote again | 1,000 | 1,000 | 1,000 | `rewritten` |
| Wrote back the bytes already there | 700 | 700 | 700 | `same` |
| Wrote one byte per page, in the second process | 300 | 300 | 300 | `few_words` |
| Wrote, then gave the pages back to the kernel | 400 | 400 | **0** | not checked |
| Only read | 4,000 | none reported | | |

The second function was never named, which is correct: only the first write counts. The only other pages attributed to these functions were 32 page tables, which the CPU itself updates when a store dirties a page. The fourth row is the weak spot: the owner is looked up after the command, when the kernel has already reused those pages, so the row shows the right function next to a `kernel:` owner.

## Use it

You need root access on an x86-64 Virtax worker that will hold the forks, and a point of an **OCI** machine with up to 3 GiB of memory. EFI machines are not supported. To name writers, the machine also needs an `eth0` with an IPv4 address. The guest needs a `/tmp` that can hold and run a small program, and `compare` and `--command-file` use the guest's `sh`. We tested on Virtax 0.1.26. If you have no Virtax yet, start with its [one-server guide](https://docs.virtax.dev/setup/install/one-server), which also covers installing `vx`.

    # build one static binary (Rust 1.100+, a C compiler and a musl C compiler,
    # which are gcc and musl-tools on Debian and Ubuntu; rustup is at https://rustup.rs)
    rustup target add x86_64-unknown-linux-musl
    cargo build --release --locked -p untwin --target x86_64-unknown-linux-musl
    sudo install target/x86_64-unknown-linux-musl/release/untwin /usr/local/bin/

    # the API address (on one server, its own IP) and the key that virtax-install left
    # in .virtax-state/api-key; being logged in with vx is not enough.
    # Put your own values in. The alias works in an interactive shell
    export VIRTAX_API=... VIRTAX_API_KEY=...
    alias untwin='sudo --preserve-env=VIRTAX_API,VIRTAX_API_KEY untwin'

    untwin doctor                                # can this host be measured?
    vx point list                                # pick a pnt_... id
    untwin trace --point pnt_... -- sleep 3      # what changes when nothing happens
    untwin trace --point pnt_... -- your-command
    untwin compare --point pnt_... --before 'old command' --after 'new command'

The command runs inside the fork, so it must exist in that image. No point yet? Pick a machine from `vx machine list`: `vx machine capture mch_... --name warm` makes one, and stops a running machine briefly. Or start with the [examples](examples), which make their own machines.

- With several workers, pass `--worker NAME` to every command using this host's name from `vx node list`. untwin must run where the fork runs.
- `compare` takes `--point-after` when the fix is in the image and not in the command.
- For a fork that already has many private pages, pause it yourself, inspect it, and resume it:

      vx machine pause mch_... --wait
      untwin explain --point pnt_... mch_...
      vx machine resume mch_...

  `--point` is the point that fork started from. `explain` shows who owns each private page and how its bytes differ from a fresh fork of that point. Pass the right point: Virtax often no longer reports where a running fork came from, and the JSON then says `"origin": "unconfirmed"`. `explain` cannot name writers, because the writes happened before it ran. **Save the output, because you get one look.** `explain` captures the machine, and from then on Virtax counts its private pages from that capture, so a second `explain` no longer sees the earlier private pages.
- Commands are visible in the host's process list. If yours holds a secret, pass `--command-file` to `trace` or `compare`. For `trace` the file is a shell script. For `compare` it is JSON: `{"before": "...", "after": "..."}`.

## What it does to your machines

- untwin sends pause, resume, stop and remove calls only for machines it created. `trace` and `compare` copy the point's disks and work in throwaway forks. `explain` captures the machine you paused.
- Each measurement gets a new network with outside access off. **Host services that Virtax offers to guests stay reachable**, so do not trace a command that changes something through those services.
- Every measurement writes a journal in `/var/lib/untwin` before it creates anything. If untwin is killed, `untwin clean` lists unfinished runs and `untwin clean --run ID` removes what they left. It refuses a journal that was written for another API address. That check compares the address only, so clean up before you point the same name at another cluster.
- untwin stops and removes only the ids that its own create calls returned. When the API returns such a resource, that resource must still carry the run's labels too. Labels or names alone never count: Virtax copies labels to every machine made from a point. If untwin is killed during a create call and never receives the response, `clean` shows you what may be left and exits 1. You decide how to handle it, then close the journal with `untwin clean --run ID --forget`. With `--json`, that last command lists the unanswered create under `forgotten` and says `"verified": false`.
- untwin only makes read-only calls to `/dev/virtax-control`. It never calls `written`, which would clear the marks that live migration needs.

## How it works

1. Start a fork, let it settle, and work out which `virtax-vmm` process runs it: guest address → TAP device → process, read from the network program attached to that TAP. If this lookup does not identify a single process, untwin names no writers and exits 4. It does not guess.
2. Attach a small eBPF program to `kvm:kvm_page_fault` for that process only. The first write to a shared page faults, and the event has the guest address and the instruction pointer.
3. Run the command, pause the fork, and ask Virtax which pages are private now.
4. Fork the measured machine once more, and use that copy to look up who owns each page and which function each instruction belongs to. The measured machine is never entered for this.
5. Compare the bytes with a fresh fork: `same`, `counter`, `few_words`, `zeroed`, `rewritten`, or `unknown`.

[SPEC.md](SPEC.md) has the details.

## Reading the results

`compare` runs four measurement arms: before, after, and an idle arm for each. It uses a fresh fork for every measurement and rotates which arm starts each round. Each idle arm starts after the first run of its matching workload and runs for that workload's median duration so far. `--idle-seconds` sets both idle durations. Each workload uses its own idle median, including when both use the same point. `compare` reports whether the fix helped only when each arm has at least three samples, the before and after ranges do not overlap, and the idle-corrected medians point in the same direction. Otherwise the verdict is `not_shown`.

In comparison JSON, `comparison.idle` is the idle summary for before and `comparison.idle_after` is the one for after. The four arrays in `samples` are ordered `idle`, `before`, `after`, `idle_after`.

With `--json`, repeated traces print one JSON line per run, including the private page ranges from before the command. Progress and recovery messages go to stderr.

| Exit code | Meaning |
|---:|---|
| 0 | Success. `explain` also exits 0 when the point has another memory size: the owners stand, and every byte change is `unknown` |
| 1 | An operation or the cleanup failed |
| 2 | Invalid arguments |
| 3 | This host or machine cannot be measured |
| 4 | Measured, but incomplete: faults were lost, the VMM could not be identified, or owners could not be read for some of the new private pages |

## MCP

`untwin mcp` is a stdio MCP server, so an agent can measure a fork, try a fix and compare. Start it as root with the same two environment variables:

    untwin mcp --worker WORKER

The tools are `untwin_doctor`, `untwin_trace`, `untwin_explain`, `untwin_compare` and `untwin_clean`. Commands are argument arrays. Each run in a result includes at most 20 cause rows plus the full row and page counts, and shows paths by base name unless `include_paths` is true. The server speaks MCP 2026-07-28, 2025-11-25 and 2025-06-18.

## What is new here

Everything in this repository was written during the virtax holiday hackathon (21 December 2026 to 2 January 2027). It started from an empty repository. Apart from the license texts, two things come from elsewhere: the structure layouts and request numbers in `crates/untwin-host/src/abi.rs`, ported from Virtax ([THIRD_PARTY.md](THIRD_PARTY.md)), and the Rust crates in `Cargo.lock`. The Git repository is the only thing we distribute. The crates are not packaged for crates.io.

## Known limits

- **A page has one named writer: the instruction of the first write fault that was recorded.** Later writes are not named. The event fires just before KVM handles the fault, so when two guest CPUs fault on the same page at once, the recorded writer may not be the one whose write landed first.
- Only the before and after states are compared. A page that was private before the command and written again, or that became private and was gone by the end, is not in the list.
- **When the kernel clears or copies a page, the program that asked for it is not named.** In the Postgres traces above that was 89% of the pages. The owner column suggested a cache there, and Postgres's own counters, on a separate machine, fit that. It will not always be that easy.
- Owners are read after the command in a copy of the paused fork, once that copy has run for the settle time (see `--settle` below). `owners_seen` gives the measured interval. A page freed by then shows as `kernel:free`, or as whatever the kernel used it for next. If a process replaces its memory map while it is being read, for example with `exec`, its pages can get the wrong owner. A name marked `(other process)` was found in a process that does not own the page. That is normal for page tables and reused pages. If the writing process has exited, the name can be wrong.
- Writes by the VMM itself, such as device DMA, cause no guest fault and stay unnamed.
- Each fork waits 6 seconds before it is measured (`--settle`). On our host, forks of points captured on an older Virtax release dropped a command a few seconds after starting. Points captured on the release that runs them did not. If you see this, capture the point again.
- Growth includes what the guest does in the background. Compare with an idle run, as `compare` does.
- If someone resumes a machine just before `explain` captures it, Virtax stops it briefly for the capture.
- Limited to x86-64 and guests up to 3 GiB. Measured on Virtax 0.1.26. Earlier builds of untwin ran on 0.1.21 and 0.1.22. Finding the VMM relies on a Virtax internal, the `VIRTAX_TAPS` map, which a later version may change. `untwin doctor` checks for it.

## License

Apache-2.0, except the eBPF program in `crates/untwin-trace/bpf`, which is GPL-2.0-only OR MIT. The Virtax ABI layouts are used under MIT, see [THIRD_PARTY.md](THIRD_PARTY.md).
