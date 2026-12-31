# 0001. Ship a prebuilt C eBPF object
A small freestanding C program compiled by Zig 0.17.1's Clang gives us a reproducible object that stable `cargo build` embeds without running a BPF compiler.
We passed over Rust with `aya-ebpf` because regenerating that object needs nightly and a BPF linker. Run `crates/untwin-trace/bpf/rebuild.sh --check` to rebuild, run the collector tests, and compare bytes.
