# postgres_select: one real recording (Virtax 0.1.20, kernel 7.0, 2026-12-27)
A fork of a PostgreSQL 17 machine ran `pgbench -S -c 4 -T 5`.
- [A.json](postgres_select/A.json), [B.json](postgres_select/B.json): private page numbers before and after. 1,058 and 7,134; 6,076 grew.
- [tr.txt.gz](postgres_select/tr.txt.gz): every kvm_page_fault event: `W <guest physical address hex> <guest rip hex> <error code hex> <tgid>`. Bit 1 (value 2) of the error code = write. The first line is `ON`.
  Known answer: 6,070 of the grown pages have a write event; no written page is outside `B`.
- [w.txt.gz](postgres_select/w.txt.gz): the prototype witness output. `M pid comm start end offset path`, `P pfn pid vpn`, `F pfn flags` (hex except pid).

## postgres_fork
Recorded with the real collector and witness (Virtax 0.1.21, guest kernel 6.18, `pgbench -S -c 4 -T 5`, one run).
[probe.json.gz](postgres_fork/probe.json.gz) is the output of [probe.rs](../crates/untwin-trace/examples/probe.rs); [witness.jsonl.gz](postgres_fork/witness.jsonl.gz) is the witness's answer. Known answer: 13,891 grown pages,
13,885 with a first writer, nothing lost; `match`: kernel 13,350, owner 463, other 48, none 23, ambiguous 1.
