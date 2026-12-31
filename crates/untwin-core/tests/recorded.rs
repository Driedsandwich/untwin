use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;

use flate2::read::GzDecoder;
use serde_json::{Value, json};
use untwin_core::{
    Fault, Input, Kind, PAGE, Run, WitnessOwner, choose_vmm, explain, parse_witness,
};

const BEFORE: &str = include_str!("../../../fixtures/postgres_select/A.json");
const AFTER: &str = include_str!("../../../fixtures/postgres_select/B.json");
const TRACE: &[u8] = include_bytes!("../../../fixtures/postgres_select/tr.txt.gz");
const WITNESS: &[u8] = include_bytes!("../../../fixtures/postgres_select/w.txt.gz");

fn snapshot(text: &str) -> BTreeSet<u64> {
    serde_json::from_str(text).expect("recorded snapshot PFNs")
}

fn runs(snapshot: &BTreeSet<u64>) -> Vec<Run> {
    let mut runs: Vec<Run> = Vec::new();
    for &pfn in snapshot {
        if let Some(last) = runs.last_mut().filter(|run| run.first + run.count == pfn) {
            last.count += 1;
        } else {
            runs.push(Run {
                first: pfn,
                count: 1,
            });
        }
    }
    runs
}

fn gunzip(data: &[u8]) -> String {
    let mut text = String::new();
    GzDecoder::new(data)
        .read_to_string(&mut text)
        .expect("gzip recording");
    text
}

fn hex(text: &str) -> u64 {
    u64::from_str_radix(text, 16).expect("recorded hexadecimal value")
}

fn trace_faults() -> Vec<Fault> {
    let text = gunzip(TRACE);
    let mut lines = text.lines();
    assert_eq!(lines.next(), Some("ON"));
    let mut writes = BTreeMap::new();
    for (index, line) in lines
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
    {
        let fields: Vec<_> = line.split_whitespace().collect();
        let ["W", address, rip, error, tgid] = fields.as_slice() else {
            panic!("unrecognized recorded fault: {line}");
        };
        if hex(error) & 2 == 0 {
            continue;
        }
        let tgid = tgid.parse().expect("recorded tgid");
        let pfn = hex(address) / PAGE as u64;
        // The prototype has no timestamps. The line number preserves event order.
        let fault = writes.entry((tgid, pfn)).or_insert_with(|| Fault {
            tgid,
            pfn,
            rip: hex(rip),
            first_ns: index as u64,
            hits: 0,
        });
        fault.hits += 1;
    }
    writes.into_values().collect()
}

struct Mapping<'a> {
    start: u64,
    end: u64,
    path: &'a str,
    kind: Kind,
}

fn mapping_kind(path: &str) -> Kind {
    match path {
        "anon" => Kind::Anon,
        "[heap]" => Kind::Heap,
        "[stack]" => Kind::Stack,
        path if path.starts_with('[') => Kind::Other,
        _ => Kind::File,
    }
}

fn line(out: &mut String, value: Value) {
    out.push_str(&value.to_string());
    out.push('\n');
}

fn witness_json_lines(requested: &BTreeSet<u64>) -> String {
    let text = gunzip(WITNESS);
    let mut procs = BTreeMap::new();
    let mut maps = BTreeMap::<u32, Vec<Mapping<'_>>>::new();
    let mut ownership = Vec::new();
    let mut flags = BTreeMap::new();
    for row in text.lines() {
        if row.starts_with("M ") {
            // This recording has single-token comms and mapping names with spaces.
            let columns: Vec<_> = row.splitn(7, ' ').collect();
            let ["M", pid, comm, start, end, _offset, path] = columns.as_slice() else {
                panic!("unrecognized recorded mapping: {row}");
            };
            let pid = pid.parse().expect("recorded pid");
            procs.insert(pid, *comm);
            maps.entry(pid).or_default().push(Mapping {
                start: hex(start),
                end: hex(end),
                path,
                kind: mapping_kind(path),
            });
        } else {
            let columns: Vec<_> = row.split_whitespace().collect();
            match columns.as_slice() {
                ["P", pfn, pid, vpn] => {
                    let pfn = hex(pfn);
                    if requested.contains(&pfn) {
                        ownership.push((pfn, pid.parse::<u32>().expect("recorded pid"), hex(vpn)));
                    }
                }
                ["F", pfn, bits] => {
                    let pfn = hex(pfn);
                    if requested.contains(&pfn) {
                        flags.insert(pfn, hex(bits));
                    }
                }
                _ => panic!("unrecognized recorded witness line: {row}"),
            }
        }
    }
    for mappings in maps.values_mut() {
        mappings.sort_by_key(|map| map.start);
    }

    let mut owners: BTreeMap<u64, Vec<WitnessOwner>> = BTreeMap::new();
    for (pfn, pid, vpn) in ownership {
        let va = vpn * PAGE as u64;
        let mappings = &maps[&pid];
        let index = mappings.partition_point(|map| map.start <= va);
        let mapping = index
            .checked_sub(1)
            .map(|index| &mappings[index])
            .filter(|map| va < map.end)
            .expect("the prototype emits a mapping for each owner address");
        owners.entry(pfn).or_default().push(WitnessOwner {
            pid,
            va,
            map: mapping.path.into(),
            kind: mapping.kind,
        });
    }

    let mut out = String::new();
    line(&mut out, json!({"t":"hello", "v":1, "kernel":"7.0"}));
    for (pid, comm) in procs {
        // The prototype does not record parent PIDs or executable paths.
        line(
            &mut out,
            json!({"t":"proc", "pid":pid, "ppid":null, "comm":comm, "exe":null}),
        );
    }
    for pfn in requested {
        let mut names = owners.remove(pfn).unwrap_or_default();
        names.sort_by_key(|owner| (owner.pid, owner.va));
        let owners_total = names.len();
        names.truncate(8);
        line(
            &mut out,
            json!({"t":"page", "pfn":pfn, "flags":flags[pfn], "owners":names, "owners_total":owners_total}),
        );
    }
    // The recording has no RIP answers or skipped-process count.
    line(
        &mut out,
        json!({"t":"end", "pages":requested.len(), "rips":0, "skipped_procs":0}),
    );
    out
}

#[test]
fn recorded_postgres_select_reports_the_growth_breakdown() {
    let before = snapshot(BEFORE);
    let after = snapshot(AFTER);
    let grown = after.difference(&before).copied().collect();
    let witness = parse_witness(&witness_json_lines(&grown)).expect("converted prototype witness");
    let report = explain(Input {
        before: &runs(&before),
        after: &runs(&after),
        changes: &BTreeMap::new(),
        faults: &trace_faults(),
        lost: 0,
        witness: &witness,
    })
    .expect("recorded PostgreSQL report");
    assert_eq!(
        (report.grown, report.named, report.unnamed),
        (6076, 6070, 6)
    );
}

#[test]
fn recorded_postgres_select_vmm_has_no_outside_pages() {
    let before = snapshot(BEFORE);
    let after = snapshot(AFTER);
    let grown = after.difference(&before).copied().collect();
    let chosen = choose_vmm(&grown, &after, &trace_faults()).expect("recorded PostgreSQL VMM");
    assert_eq!(chosen.outside, 0);
}
