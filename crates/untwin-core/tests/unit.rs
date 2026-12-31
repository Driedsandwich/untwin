use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Value, json};
use untwin_core::{
    Arm, Change, Chosen, Comparison, CoreError, Fault, Input, Kind, Owner, PAGE, Report, RipMatch,
    Run, Space, Verdict, Witness, WitnessOwner, WitnessPage, WitnessProc, WitnessRip, choose_vmm,
    classify, compare, explain, pages, parse_witness, runs_from_bytes,
};

const HELLO: &str = r#"{"t":"hello","v":1,"kernel":"7.0.0"}"#;
const END: &str = r#"{"t":"end","pages":0,"rips":0,"skipped_procs":0}"#;

#[test]
fn runs_sort_and_merge_adjacent_ranges() {
    let raw = [(7 * 4096, 4096), (2 * 4096, 2 * 4096), (4096, 4096)];
    assert_eq!(
        runs_from_bytes(&raw).expect("valid byte ranges"),
        [Run { first: 1, count: 3 }, Run { first: 7, count: 1 }],
    );
}

#[test]
fn runs_reject_overlap() {
    assert!(runs_from_bytes(&[(8192, 4096), (4096, 8192)]).is_err());
}

#[test]
fn runs_reject_unaligned_offset() {
    assert!(runs_from_bytes(&[(4097, 4096)]).is_err());
}

#[test]
fn runs_reject_unaligned_size() {
    assert!(runs_from_bytes(&[(4096, 4097)]).is_err());
}

#[test]
fn runs_reject_zero_size() {
    assert!(runs_from_bytes(&[(4096, 0)]).is_err());
}

#[test]
fn runs_reject_an_aligned_range_whose_end_overflows_u64() {
    assert!(runs_from_bytes(&[(u64::MAX - 4095, 4096)]).is_err());
}

#[test]
fn pages_expand_ranges_without_filling_gaps() {
    let runs = [Run { first: 3, count: 2 }, Run { first: 9, count: 1 }];
    assert_eq!(pages(&runs).collect::<Vec<_>>(), [3, 4, 9]);
}

fn page_words(n: usize, word: u64) -> [u8; PAGE] {
    let mut page = [0; PAGE];
    for chunk in page.as_chunks_mut::<8>().0.iter_mut().take(n) {
        chunk.copy_from_slice(&word.to_le_bytes());
    }
    page
}

#[test]
fn classify_identical_zero_pages_as_same() {
    assert_eq!(classify(&[0; PAGE], &[0; PAGE]), Change::Same);
}

#[test]
fn classify_zeroing_before_checking_counter() {
    assert_eq!(classify(&page_words(1, 1), &[0; PAGE]), Change::Zeroed);
}

#[test]
fn classify_eight_changed_non_counter_words_as_few_words() {
    assert_eq!(classify(&[0; PAGE], &page_words(8, 1)), Change::FewWords);
}

#[test]
fn classify_nine_changed_non_counter_words_as_rewritten() {
    assert_eq!(classify(&[0; PAGE], &page_words(9, 1)), Change::Rewritten);
}

#[test]
fn classify_accepts_a_difference_of_4096() {
    assert_eq!(
        classify(&page_words(9, 1), &page_words(9, 4097)),
        Change::Counter
    );
}

#[test]
fn classify_rejects_a_difference_of_4097_for_a_counter() {
    assert_eq!(
        classify(&page_words(9, 1), &page_words(9, 4098)),
        Change::Rewritten
    );
}

#[test]
fn classify_accepts_decreasing_counters() {
    assert_eq!(
        classify(&page_words(9, 4097), &page_words(9, 1)),
        Change::Counter
    );
}

#[test]
fn classify_rejects_a_zero_base_for_a_counter() {
    assert_eq!(
        classify(&page_words(1, 0), &page_words(1, 1)),
        Change::FewWords
    );
}

#[test]
fn classify_accepts_a_counter_base_just_below_two_to_the_32() {
    assert_eq!(
        classify(&page_words(9, (1 << 32) - 1), &page_words(9, 1 << 32)),
        Change::Counter,
    );
}

#[test]
fn classify_rejects_a_counter_base_of_two_to_the_32() {
    assert_eq!(
        classify(&page_words(9, 1 << 32), &page_words(9, (1 << 32) + 1)),
        Change::Rewritten,
    );
}

fn fault(tgid: u32, pfn: u64, rip: u64, first_ns: u64) -> Fault {
    Fault {
        tgid,
        pfn,
        rip,
        first_ns,
        hits: 1,
    }
}

fn faults_for(tgid: u32, pfns: impl IntoIterator<Item = u64>) -> Vec<Fault> {
    pfns.into_iter()
        .map(|pfn| fault(tgid, pfn, 1, pfn))
        .collect()
}

#[test]
fn vmm_accepts_exactly_five_percent_outside() {
    let grown: BTreeSet<_> = (0..19).collect();
    // A fault on an already-private page does not increase the outside denominator.
    let held_after = (0..20).collect();
    let faults = faults_for(7, 0..21);
    assert_eq!(
        choose_vmm(&grown, &held_after, &faults),
        Ok(Chosen {
            tgid: 7,
            named: 19,
            outside: 1
        }),
    );
}

#[test]
fn vmm_rejects_the_first_integer_outside_count_above_five_percent() {
    let grown: BTreeSet<_> = (0..19).collect();
    let faults = faults_for(7, 0..21);
    assert_eq!(choose_vmm(&grown, &grown, &faults), Err(CoreError::NoVmm));
}

#[test]
fn vmm_rejects_a_ratio_just_above_five_percent_even_if_truncated_to_five() {
    let grown: BTreeSet<_> = (0..18).collect();
    let faults = faults_for(7, 0..19);
    assert_eq!(choose_vmm(&grown, &grown, &faults), Err(CoreError::NoVmm));
}

#[test]
fn vmm_allows_a_runner_up_with_exactly_half_as_many_pages() {
    let grown: BTreeSet<_> = (1..=6).collect();
    let mut faults = faults_for(7, 1..=6);
    faults.extend(faults_for(8, 1..=3));
    assert_eq!(
        choose_vmm(&grown, &grown, &faults),
        Ok(Chosen {
            tgid: 7,
            named: 6,
            outside: 0
        }),
    );
}

#[test]
fn vmm_rejects_a_runner_up_with_half_plus_one_page() {
    let grown: BTreeSet<_> = (1..=6).collect();
    let mut faults = faults_for(7, 1..=6);
    faults.extend(faults_for(8, 1..=4));
    assert_eq!(
        choose_vmm(&grown, &grown, &faults),
        Err(CoreError::AmbiguousVmm)
    );
}

#[test]
fn vmm_ignores_faults_on_already_private_pages_when_counting_named() {
    let faults = faults_for(7, [1]);
    assert_eq!(
        choose_vmm(&[2].into(), &[1, 2].into(), &faults),
        Err(CoreError::NoVmm)
    );
}

#[test]
fn vmm_reports_nothing_grew_for_an_empty_grown_set() {
    assert_eq!(
        choose_vmm(&BTreeSet::new(), &[1].into(), &[]),
        Err(CoreError::NothingGrew)
    );
}

fn comparison(idle: &[u64], before: &[u64], after: &[u64]) -> Comparison {
    compare(
        &arm("idle", idle),
        &arm("before", before),
        &arm("after", after),
    )
    .expect("nonempty arms")
}

fn arm(name: &str, grown: &[u64]) -> Arm {
    Arm {
        name: name.into(),
        grown: grown.to_vec(),
    }
}

#[test]
fn compare_averages_the_middle_two_in_an_even_arm() {
    assert_eq!(comparison(&[4], &[17, 6, 9, 8], &[6]).caused_before, 4.5);
}

#[test]
fn compare_floors_caused_pages_for_an_arm_below_idle() {
    assert_eq!(comparison(&[10], &[9], &[12]).caused_before, 0.0);
}

#[test]
fn compare_marks_an_arm_below_idle() {
    assert!(comparison(&[10], &[9], &[12]).below_idle);
}

#[test]
fn compare_serializes_undefined_savings_percent_as_null() {
    let result =
        serde_json::to_value(comparison(&[10], &[9], &[12])).expect("serialize comparison");
    assert_eq!(result.get("saved_percent"), Some(&Value::Null));
}

#[test]
fn compare_does_not_mark_equal_arms_as_below_idle() {
    assert!(!comparison(&[10, 10], &[10, 10], &[10, 10]).below_idle);
}

#[test]
fn compare_has_an_unclear_verdict_when_all_samples_are_equal() {
    assert_eq!(
        comparison(&[10, 10], &[10, 10], &[10, 10]).verdict,
        Verdict::NotShown
    );
}

#[test]
fn compare_reports_negative_saved_pages_when_the_fix_costs_more() {
    assert_eq!(comparison(&[4], &[6, 8], &[10, 12]).saved_pages, -4.0);
}

#[test]
fn compare_calls_disjoint_higher_after_samples_worse() {
    assert_eq!(
        comparison(&[4], &[6, 8], &[10, 12]).verdict,
        Verdict::NotShown
    );
}

#[test]
fn compare_calls_disjoint_lower_after_samples_better() {
    assert_eq!(
        comparison(&[4], &[12, 10], &[6, 8]).verdict,
        Verdict::NotShown
    );
}

#[test]
fn compare_calls_ranges_that_touch_unclear() {
    assert_eq!(
        comparison(&[3], &[8, 12], &[5, 8]).verdict,
        Verdict::NotShown
    );
}

#[test]
fn compare_reports_each_arms_spread() {
    let result = comparison(&[4, 2, 12], &[99, 42, 60], &[0, 6, 30]);
    assert_eq!(
        [
            (result.idle.min, result.idle.max),
            (result.before.min, result.before.max),
            (result.after.min, result.after.max)
        ],
        [(2, 12), (42, 99), (0, 30)],
    );
}

#[test]
fn compare_rejects_an_empty_arm_in_any_position() {
    let empty = arm("empty", &[]);
    let full = arm("full", &[1]);
    for (idle, before, after) in [
        (&empty, &full, &full),
        (&full, &empty, &full),
        (&full, &full, &empty),
    ] {
        assert!(compare(idle, before, after).is_err());
    }
}

#[test]
fn witness_rejects_a_truncated_line_before_an_end() {
    let lines = format!("{HELLO}\n{{\"t\":\"proc\",\"pid\":1,\"comm\":\"cut\n{END}\n");
    assert!(parse_witness(&lines).is_err());
}

#[test]
fn witness_rejects_a_stream_without_an_end() {
    assert!(parse_witness(HELLO).is_err());
}

#[test]
fn witness_rejects_a_wrong_page_count() {
    let lines = format!(
        "{HELLO}\n{}\n{END}\n",
        r#"{"t":"page","pfn":42,"flags":0,"owners":[],"owners_total":0}"#
    );
    assert!(parse_witness(&lines).is_err());
}

#[test]
fn witness_rejects_a_wrong_rip_count() {
    let lines = format!(
        "{HELLO}\n{}\n{END}\n",
        r#"{"t":"rip","rip":18446744071562067768,"pfn":42,"space":"kernel","sym":null,"match":"kernel"}"#
    );
    assert!(parse_witness(&lines).is_err());
}

#[test]
fn witness_rejects_an_unknown_version() {
    let lines = format!("{{\"t\":\"hello\",\"v\":2,\"kernel\":\"7.0.0\"}}\n{END}\n");
    assert!(parse_witness(&lines).is_err());
}

#[test]
fn witness_ignores_unknown_fields() {
    let lines = r#"{"t":"hello","v":1,"kernel":"7.0.0","extra":true}
{"t":"proc","pid":1,"ppid":0,"comm":"db","exe":"/bin/db","extra":null}
{"t":"page","pfn":1,"flags":0,"owners":[{"pid":1,"va":4096,"map":"/bin/db","kind":"file","extra":[1]}],"owners_total":1,"extra":1}
{"t":"rip","rip":100,"pfn":1,"space":"user","pid":1,"map":"/bin/db","off":13,"sym":null,"match":"owner","extra":"extension"}
{"t":"end","pages":1,"rips":1,"skipped_procs":2,"extra":{"flag":false}}"#;
    let witness = parse_witness(lines).expect("unknown fields are permitted");
    assert_eq!(
        (
            &witness.kernel[..],
            witness.procs.len(),
            witness.pages.len(),
            witness.rips.len(),
            witness.skipped_procs
        ),
        ("7.0.0", 1, 1, 1, 2),
    );
}

#[test]
fn witness_preserves_japanese_names_with_spaces() {
    let lines = r#"{"t":"hello","v":1,"kernel":"7.0.0"}
{"t":"proc","pid":1,"ppid":0,"comm":"日本語 の仕事","exe":"/bin/日本語 の仕事"}
{"t":"page","pfn":1,"flags":0,"owners":[{"pid":1,"va":4096,"map":"/tmp/共有 領域 (deleted)","kind":"file"}],"owners_total":1}
{"t":"end","pages":1,"rips":0,"skipped_procs":0}"#;
    let witness = parse_witness(lines).expect("valid UTF-8 witness");
    assert_eq!(
        (
            witness.procs[&1].comm.as_str(),
            witness.procs[&1].exe.as_deref(),
            witness.pages[&1].owners[0].map.as_str()
        ),
        (
            "日本語 の仕事",
            Some("/bin/日本語 の仕事"),
            "/tmp/共有 領域 (deleted)"
        ),
    );
}

#[test]
fn witness_distinguishes_the_same_rip_for_two_pages() {
    let lines = r#"{"t":"hello","v":1,"kernel":"7.0.0"}
{"t":"rip","rip":18446744071562067768,"pfn":5,"space":"kernel","sym":"clear_page_erms","sym_off":11,"match":"kernel"}
{"t":"rip","rip":18446744071562067768,"pfn":6,"space":"kernel","sym":"clear_page_erms","sym_off":11,"match":"kernel"}
{"t":"end","pages":0,"rips":2,"skipped_procs":0}"#;
    let witness = parse_witness(lines).expect("valid kernel RIPs on distinct pages");
    let rip = 18_446_744_071_562_067_768;
    assert_eq!(
        witness.rips.keys().copied().collect::<Vec<_>>(),
        [(rip, 5), (rip, 6)]
    );
}

struct ExplainCase<'a> {
    before: &'a [Run],
    after: &'a [Run],
    faults: &'a [Fault],
    lost: u64,
    witness: Witness,
}

impl ExplainCase<'_> {
    fn report(&self) -> Report {
        explain(Input {
            before: self.before,
            after: self.after,
            changes: &BTreeMap::new(),
            faults: self.faults,
            lost: self.lost,
            witness: &self.witness,
        })
        .expect("report with an unambiguous VMM")
    }
}

fn empty_witness() -> Witness {
    Witness {
        kernel: "7.0.0".into(),
        procs: BTreeMap::new(),
        pages: BTreeMap::new(),
        rips: BTreeMap::new(),
        skipped_procs: 0,
    }
}

fn proc_record(pid: u32, comm: &str) -> WitnessProc {
    WitnessProc {
        pid,
        ppid: Some(0),
        comm: comm.into(),
        exe: Some(format!("/bin/{comm}")),
    }
}

fn owner_record(pid: u32, kind: Kind, map: &str) -> WitnessOwner {
    WitnessOwner {
        pid,
        va: 4096,
        map: map.into(),
        kind,
    }
}

#[test]
fn explain_counts_growth_as_a_set_difference() {
    let report = ExplainCase {
        before: &[Run { first: 1, count: 3 }],
        after: &[Run { first: 2, count: 1 }, Run { first: 4, count: 2 }],
        faults: &[fault(7, 4, 100, 1)],
        lost: 0,
        witness: empty_witness(),
    }
    .report();
    assert_eq!(report.grown, 2);
}

#[test]
fn explain_counts_shrinking_as_the_reverse_set_difference() {
    let report = ExplainCase {
        before: &[Run { first: 1, count: 3 }],
        after: &[Run { first: 2, count: 1 }, Run { first: 4, count: 2 }],
        faults: &[fault(7, 4, 100, 1)],
        lost: 0,
        witness: empty_witness(),
    }
    .report();
    assert_eq!(report.shrunk, 2);
}

#[test]
fn explain_carries_lost_faults_into_the_report() {
    let report = ExplainCase {
        before: &[],
        after: &[Run { first: 4, count: 1 }],
        faults: &[fault(7, 4, 100, 1)],
        lost: 17,
        witness: empty_witness(),
    }
    .report();
    assert_eq!(report.lost, 17);
}

#[test]
fn explain_reports_unknown_for_a_grown_page_without_facts() {
    let report = ExplainCase {
        before: &[],
        after: &[Run { first: 4, count: 2 }],
        faults: &[fault(7, 4, 100, 1)],
        lost: 0,
        witness: empty_witness(),
    }
    .report();
    let json = serde_json::to_value(report).expect("serialize report");
    let page = json["pages"]
        .as_array()
        .expect("page array")
        .iter()
        .find(|page| page["pfn"] == 5)
        .expect("grown page without facts");
    assert_eq!(
        (
            &page["owner"],
            &page["writer"]["space"],
            &page["versus_fork"]
        ),
        (&json!("unknown"), &json!("unknown"), &json!("unknown")),
    );
}

fn writer_witness() -> Witness {
    let first = WitnessRip {
        rip: 100,
        pfn: 4,
        space: Space::User,
        pid: Some(8),
        map: Some("/bin/db".into()),
        off: Some(73),
        sym: None,
        sym_off: None,
        resolution: RipMatch::Owner,
    };
    let later = WitnessRip {
        rip: 120,
        pfn: 4,
        space: Space::User,
        pid: Some(9),
        map: Some("/bin/other".into()),
        off: Some(97),
        sym: Some("later".into()),
        sym_off: Some(3),
        resolution: RipMatch::Other,
    };
    Witness {
        procs: [(8, proc_record(8, "db")), (9, proc_record(9, "other"))].into(),
        pages: [(
            4,
            WitnessPage {
                pfn: 4,
                flags: 0,
                owners: vec![owner_record(8, Kind::File, "/bin/db")],
                owners_total: 1,
            },
        )]
        .into(),
        rips: [
            ((first.rip, first.pfn), first),
            ((later.rip, later.pfn), later),
        ]
        .into(),
        ..empty_witness()
    }
}

#[test]
fn explain_uses_the_first_writer_fault_from_the_chosen_vmm() {
    let report = ExplainCase {
        before: &[],
        after: &[Run { first: 4, count: 3 }],
        faults: &[
            fault(7, 4, 100, 1),
            fault(7, 5, 100, 2),
            fault(7, 6, 100, 3),
            fault(8, 4, 120, 4),
        ],
        lost: 0,
        witness: writer_witness(),
    }
    .report();
    let page = report
        .pages
        .iter()
        .find(|page| page.pfn == 4)
        .expect("grown page");
    assert_eq!(page.attribution.writer.map.as_deref(), Some("/bin/db"));
}

#[test]
fn explain_preserves_a_known_offset_for_an_unknown_symbol() {
    let report = ExplainCase {
        before: &[],
        after: &[Run { first: 4, count: 1 }],
        faults: &[fault(7, 4, 100, 1)],
        lost: 0,
        witness: writer_witness(),
    }
    .report();
    let writer =
        serde_json::to_value(&report.pages[0].attribution.writer).expect("serialize writer");
    assert_eq!(
        writer,
        json!({"space":"user","map":"/bin/db","sym":null,"off":73,"match":"owner"})
    );
}

#[test]
fn explain_uses_the_lowest_pid_and_true_owner_count() {
    let mut owners = vec![
        owner_record(3, Kind::Anon, "high map"),
        owner_record(2, Kind::File, "low map"),
    ];
    owners.extend((4..10).map(|pid| owner_record(pid, Kind::Anon, "other map")));
    let procs = (4..=11)
        .map(|pid| (pid, proc_record(pid, "other")))
        .chain([(2, proc_record(2, "low")), (3, proc_record(3, "high"))])
        .collect();
    let report = ExplainCase {
        before: &[],
        after: &[Run { first: 4, count: 1 }],
        faults: &[fault(7, 4, 100, 1)],
        lost: 0,
        witness: Witness {
            procs,
            pages: [(
                4,
                WitnessPage {
                    pfn: 4,
                    flags: 1 << 7,
                    owners,
                    owners_total: 10,
                },
            )]
            .into(),
            ..empty_witness()
        },
    }
    .report();
    let owner = serde_json::to_value(&report.pages[0].attribution.owner).expect("serialize owner");
    assert_eq!(
        owner,
        json!({"comm":"low","kind":"file","map":"low map","shared_by":10})
    );
}

#[test]
fn explain_uses_kernel_flags_in_specified_precedence() {
    let mut flags = (1 << 10) | (1 << 7) | (1 << 26) | (1 << 12) | (1 << 5);
    let pages = (4..10)
        .zip([1 << 10, 1 << 7, 1 << 26, 1 << 12, 1 << 5, 0])
        .map(|(pfn, clear)| {
            let page = WitnessPage {
                pfn,
                flags,
                owners: vec![],
                owners_total: 0,
            };
            flags &= !clear;
            (pfn, page)
        })
        .collect();
    let report = ExplainCase {
        before: &[],
        after: &[Run { first: 4, count: 6 }],
        faults: &[fault(7, 4, 100, 1)],
        lost: 0,
        witness: Witness {
            pages,
            ..empty_witness()
        },
    }
    .report();
    for (pfn, label) in (4..10).zip(["free", "slab", "pgtable", "anon", "pagecache", "other"]) {
        let page = report
            .pages
            .iter()
            .find(|page| page.pfn == pfn)
            .expect("grown page");
        assert_eq!(
            serde_json::to_value(&page.attribution.owner).expect("serialize owner"),
            json!(format!("kernel:{label}"))
        );
    }
}

#[test]
fn explain_orders_rows_by_descending_count_then_ascending_key() {
    let procs = [(1, "zeta"), (2, "beta"), (3, "alpha")]
        .into_iter()
        .map(|(pid, comm)| (pid, proc_record(pid, comm)))
        .collect();
    let pages = [(4, 1), (5, 2), (6, 3), (7, 1), (8, 2)]
        .into_iter()
        .map(|(pfn, pid)| {
            (
                pfn,
                WitnessPage {
                    pfn,
                    flags: 0,
                    owners: vec![owner_record(pid, Kind::Anon, "anon")],
                    owners_total: 1,
                },
            )
        })
        .collect();
    // The only fault is on the alpha page, leaving both rows of two pages tied.
    let report = ExplainCase {
        before: &[],
        after: &[Run { first: 4, count: 5 }],
        faults: &[fault(7, 6, 100, 1)],
        lost: 0,
        witness: Witness {
            procs,
            pages,
            ..empty_witness()
        },
    }
    .report();
    let keys: Vec<_> = report
        .rows
        .iter()
        .map(|row| {
            let Owner::Process { comm, .. } = &row.attribution.owner else {
                panic!("expected process row for a named owner");
            };
            (row.pages, comm.as_str())
        })
        .collect();
    assert_eq!(keys, [(2, "beta"), (2, "zeta"), (1, "alpha")]);
}

#[test]
fn explain_serializes_report_schema_one() {
    let report = ExplainCase {
        before: &[],
        after: &[Run { first: 4, count: 1 }],
        faults: &[fault(7, 4, 100, 1)],
        lost: 0,
        witness: empty_witness(),
    }
    .report();
    let json = serde_json::to_value(report).expect("serialize report");
    assert_eq!(json["schema"], 1);
}
