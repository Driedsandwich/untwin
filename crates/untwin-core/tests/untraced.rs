use std::collections::BTreeMap;

use untwin_core::{CoreError, Fault, Input, Run, Space, Witness, explain};

fn witness() -> Witness {
    Witness {
        kernel: "7.0.0".to_owned(),
        procs: BTreeMap::new(),
        pages: BTreeMap::new(),
        rips: BTreeMap::new(),
        skipped_procs: 0,
    }
}

const BEFORE: [Run; 1] = [Run { first: 4, count: 1 }];
const AFTER: [Run; 1] = [Run { first: 4, count: 3 }];

fn run(
    before: &[Run],
    after: &[Run],
    faults: &[Fault],
    lost: u64,
) -> Result<untwin_core::Report, CoreError> {
    explain(Input {
        before,
        after,
        changes: &BTreeMap::new(),
        faults,
        lost,
        witness: &witness(),
    })
}

#[test]
fn without_a_trace_every_grown_page_is_reported_unnamed() {
    let report = run(&BEFORE, &AFTER, &[], 0).unwrap();
    assert!(!report.traced);
    assert_eq!((report.grown, report.named, report.unnamed), (2, 0, 2));
    assert!(
        report
            .rows
            .iter()
            .all(|row| row.attribution.writer.space == Space::Unknown)
    );
}

#[test]
fn an_empty_trace_that_lost_faults_is_not_an_untraced_run() {
    assert_eq!(run(&BEFORE, &AFTER, &[], 3), Err(CoreError::NoVmm));
}

#[test]
fn faults_of_another_machine_are_an_error_not_an_untraced_run() {
    let other = Fault {
        tgid: 9,
        pfn: 900,
        rip: 1,
        first_ns: 1,
        hits: 1,
    };
    assert_eq!(run(&BEFORE, &AFTER, &[other], 0), Err(CoreError::NoVmm));
}

#[test]
fn nothing_grown_is_a_valid_report_without_rows() {
    let fault = Fault {
        tgid: 9,
        pfn: 4,
        rip: 1,
        first_ns: 1,
        hits: 1,
    };
    let report = run(&AFTER, &AFTER, &[fault], 0).unwrap();
    assert!(report.traced && report.rows.is_empty());
    assert_eq!((report.grown, report.private_before), (0, 3));
}
