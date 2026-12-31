#[path = "common/rng.rs"]
mod rng;

use std::collections::BTreeMap;

use rng::Rng;
use untwin_core::{
    Change, Fault, Input, Kind, Report, Run, Witness, WitnessOwner, WitnessPage, WitnessProc,
    explain,
};

const SEED: u64 = 0x58ce_5eed_11a7_0001;
const CASES: usize = 256;

struct Case {
    before: Vec<Run>,
    after: Vec<Run>,
    grown: Vec<u64>,
    changes: BTreeMap<u64, Change>,
    faults: Vec<Fault>,
    witness: Witness,
    lost: u64,
}

impl Case {
    fn report(&self) -> Report {
        explain(Input {
            before: &self.before,
            after: &self.after,
            changes: &self.changes,
            faults: &self.faults,
            lost: self.lost,
            witness: &self.witness,
        })
        .expect("generated case has one eligible VMM")
    }
}

fn fault(tgid: u32, pfn: u64, hits: u32) -> Fault {
    Fault {
        tgid,
        pfn,
        rip: 0x1000 + pfn,
        first_ns: pfn + 1,
        hits,
    }
}

fn generate(rng: &mut Rng) -> Case {
    let mut case = Case {
        before: Vec::new(),
        after: Vec::new(),
        grown: Vec::new(),
        changes: BTreeMap::new(),
        faults: Vec::new(),
        witness: Witness {
            kernel: "7.0.0".into(),
            procs: [2, 7]
                .into_iter()
                .map(|pid| {
                    (
                        pid,
                        WitnessProc {
                            pid,
                            ppid: Some(0),
                            comm: format!("proc {pid}"),
                            exe: Some(format!("/bin/p{pid}")),
                        },
                    )
                })
                .collect(),
            pages: BTreeMap::new(),
            rips: BTreeMap::new(),
            skipped_procs: 0,
        },
        lost: rng.below(6),
    };
    let start = rng.below(30_000);
    for offset in 0..(4 + rng.below(28)) {
        let pfn = start + offset * 3;
        let run = Run {
            first: pfn,
            count: 1,
        };
        let membership = match offset {
            0 | 1 => 2,
            2 => 1,
            3 => 3,
            _ => rng.below(4),
        };
        if membership & 1 != 0 {
            case.before.push(run);
        }
        if membership & 2 != 0 {
            case.after.push(run);
        }
        if membership == 2 {
            case.grown.push(pfn);
        }
        if offset < 2 || (membership & 2 != 0 && rng.below(2) == 0) {
            case.faults.push(fault(100, pfn, 1 + rng.below(20) as u32));
        }
        if offset == 1 {
            case.faults.push(fault(200, pfn, 100));
        }
        if let Some(change) = [
            Some(Change::Same),
            Some(Change::Counter),
            Some(Change::Rewritten),
            None,
        ][rng.below(4) as usize]
        {
            case.changes.insert(pfn, change);
        }
        let owners = match rng.below(4) {
            0 => continue,
            1 => vec![],
            _ => [7, 2]
                .into_iter()
                .map(|pid| WitnessOwner {
                    pid,
                    va: pfn * 4096,
                    map: "shared map".into(),
                    kind: Kind::File,
                })
                .collect(),
        };
        case.witness.pages.insert(
            pfn,
            WitnessPage {
                pfn,
                flags: [0, 1 << 5, 1 << 10][rng.below(3) as usize],
                owners_total: owners.len() as u64,
                owners,
            },
        );
    }
    case
}

fn check_cases(mut check: impl FnMut(usize, Case, &mut Rng)) {
    let mut rng = Rng::new(SEED);
    for index in 0..CASES {
        let case = generate(&mut rng);
        check(index, case, &mut Rng::new(SEED ^ index as u64));
    }
}

#[test]
fn prop_named_and_unnamed_partition_the_growth() {
    check_cases(|index, case, _| {
        let report = case.report();
        assert_eq!(
            report.named + report.unnamed,
            case.grown.len() as u64,
            "case {index}"
        );
        assert_eq!(report.named + report.unnamed, report.grown, "case {index}");
    });
}

#[test]
fn prop_row_counts_sum_to_the_growth() {
    check_cases(|index, case, _| {
        let report = case.report();
        let total = report.rows.iter().map(|row| row.pages).sum::<u64>();
        assert_eq!(total, case.grown.len() as u64, "case {index}");
        assert_eq!(total, report.grown, "case {index}");
    });
}

#[test]
fn prop_each_grown_page_belongs_to_exactly_one_row() {
    check_cases(|index, case, _| {
        let report = case.report();
        let mut row_counts = vec![0; report.rows.len()];
        for pfn in case.grown {
            let mut entries = report.pages.iter().filter(|page| page.pfn == pfn);
            let page = entries
                .next()
                .unwrap_or_else(|| panic!("case {index}: missing PFN {pfn}"));
            assert!(entries.next().is_none(), "case {index}: repeated PFN {pfn}");
            let mut matching_rows = report
                .rows
                .iter()
                .enumerate()
                .filter(|(_, row)| row.attribution == page.attribution);
            let (row_index, _) = matching_rows
                .next()
                .unwrap_or_else(|| panic!("case {index}: PFN {pfn} has no matching row"));
            assert!(
                matching_rows.next().is_none(),
                "case {index}: PFN {pfn} matches multiple rows"
            );
            row_counts[row_index] += 1;
        }
        assert_eq!(
            row_counts,
            report.rows.iter().map(|row| row.pages).collect::<Vec<_>>(),
            "case {index}"
        );
    });
}

fn shuffle<T>(items: &mut [T], rng: &mut Rng) {
    for index in (1..items.len()).rev() {
        items.swap(index, rng.below(index as u64 + 1) as usize);
    }
}

#[test]
fn prop_reordering_inputs_leaves_the_report_unchanged() {
    check_cases(|index, mut case, rng| {
        let original = case.report();
        shuffle(&mut case.before, rng);
        shuffle(&mut case.after, rng);
        shuffle(&mut case.faults, rng);
        for page in case.witness.pages.values_mut() {
            page.owners.reverse();
        }
        assert_eq!(case.report(), original, "case {index}");
    });
}
