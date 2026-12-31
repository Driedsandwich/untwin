# untwin-witness

Run the witness as root with the capabilities required to read guest PFNs, from inside a disposable Linux guest fork. The caller is responsible for choosing the fork. The witness uses read-only procfs interfaces.

```sh
rustup target add x86_64-unknown-linux-musl
CARGO_PROFILE_RELEASE_STRIP=symbols cargo build --release --target x86_64-unknown-linux-musl -p untwin-witness
```

Send the request defined in SPEC.md on standard input, ending with `END`. The witness streams JSON Lines on standard output. For fixtures, `--root DIR` substitutes a procfs tree with numeric PID directories, `stat` for PPID and process state, `comm`, `exe`, `maps`, and `pagemap`. The root can also supply `sys/kernel/osrelease`, `kpageflags`, and `kallsyms`.

Process metadata comes from `stat`, `comm`, and the `exe` symlink. Executable images are opened through `map_files` or the process root and validated against the device and inode from `maps`. The CLI fixture monitors actual opens and reads of `cmdline` and `environ` using inotify, with an open of `comm` as the positive control.

On large mappings, read-only `PAGEMAP_SCAN` selects present virtual ranges for batched PFN reads. On kernels without the ioctl, batched reads cover the mapping directly.

A failed process read counts as a skip. With any skips, the witness waits 50 ms and repeats process enumeration and scanning, up to five sweeps total. Process records, ownership, RIP mapping choices, and `skipped_procs` come from the first sweep with zero skips, or the fifth sweep.

Present page entries with PFN zero are counted in `hidden_pfns`. The witness reads kpageflags after selecting a sweep. Each unreadable entry sets `flags_readable: false` on the page record and increments `unreadable_kpageflags` in the end record. An unavailable mapped image leaves its symbol unknown. An `R` request uses page ownership even when there is no corresponding `P` request.

```sh
cargo test -p untwin-witness
cargo clippy -p untwin-witness --all-targets -- -D warnings
```

The live test asks a child to write an anonymous page at a known instruction and prints a `SKIP live_child_writer` message if the kernel hides that page's PFN. The fixture suite exercises both successful matches and missing or conflicting evidence.
