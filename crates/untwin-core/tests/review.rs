use untwin_core::{Arm, compare};

fn arm(name: &str, samples: &[u64]) -> Arm {
    Arm {
        name: name.into(),
        grown: samples.to_vec(),
    }
}

#[test]
fn d8_two_samples_do_not_show_an_improvement() {
    let result = compare(
        &arm("idle", &[1, 1]),
        &arm("before", &[10, 11]),
        &arm("after", &[5, 6]),
    )
    .unwrap();
    assert_eq!(
        serde_json::to_value(result).unwrap()["verdict"],
        "not_shown"
    );
}

#[test]
fn d8_disjoint_ranges_below_idle_do_not_show_a_difference() {
    let result = compare(
        &arm("idle", &[20; 3]),
        &arm("before", &[10; 3]),
        &arm("after", &[5; 3]),
    )
    .unwrap();
    assert_eq!(
        serde_json::to_value(result).unwrap()["verdict"],
        "not_shown"
    );
}

#[test]
fn d7_witness_batches_keep_reused_pids_local_and_share_report_strings() {
    use std::collections::BTreeMap;
    use untwin_core::{
        Owner, ReportFacts, ResolvedInput, Run, explain_resolved, parse_witness_batch,
    };
    let mut facts = ReportFacts::default();
    for (pfn, comm) in [(2, "before"), (3, "after")] {
        let lines = [
            serde_json::json!({"t":"hello","v":1,"kernel":"test"}),
            serde_json::json!({"t":"proc","pid":1,"comm":comm}),
            serde_json::json!({"t":"page","pfn":pfn,"flags":0,"owners":[{"pid":1,"va":0,"map":"/same/path","kind":"file"}],"owners_total":1}),
            serde_json::json!({"t":"end","pages":1,"rips":0,"skipped_procs":0}),
        ].map(|line| line.to_string()).join("\n");
        facts.add_batch(parse_witness_batch(&lines).unwrap(), &BTreeMap::new());
    }
    let report = explain_resolved(ResolvedInput {
        before: &[],
        after: &[Run { first: 2, count: 2 }],
        changes: &BTreeMap::new(),
        traced: false,
        first_rips: &BTreeMap::new(),
        lost: 0,
        facts,
    })
    .unwrap();
    let owners: Vec<_> = report
        .pages
        .iter()
        .map(|page| {
            let Owner::Process { comm, map, .. } = &page.attribution.owner else {
                panic!("owner missing")
            };
            (comm.as_str(), map.as_str())
        })
        .collect();
    assert_eq!([owners[0].0, owners[1].0], ["before", "after"]);
    assert!(std::ptr::eq(owners[0].1, owners[1].1));
}

#[test]
fn d8_each_workload_uses_its_own_idle_and_must_keep_the_same_direction() {
    use untwin_core::{Verdict, compare_with_idle_after};
    let idle = arm("idle", &[10; 3]);
    let before = arm("before", &[12, 13, 14]);
    let after = arm("after", &[6, 7, 8]);
    let idle_after = arm("idle_after", &[3; 3]);
    let result = compare_with_idle_after(&idle, &before, &after, Some(&idle_after)).unwrap();
    assert_eq!((result.caused_before, result.caused_after), (3.0, 4.0));
    assert_eq!(result.verdict, Verdict::NotShown);
    let idle_after = arm("idle_after", &[7; 3]);
    let result = compare_with_idle_after(&idle, &before, &after, Some(&idle_after)).unwrap();
    assert_eq!(result.verdict, Verdict::Better);
}

#[test]
fn e6_core_report_writes_versus_fork_and_reads_legacy_change() {
    use untwin_core::{Change, Input, Report, Run, explain, parse_witness};

    let witness = parse_witness(concat!(
        "{\"t\":\"hello\",\"v\":1,\"kernel\":\"test\"}\n",
        "{\"t\":\"end\",\"pages\":0,\"rips\":0,\"skipped_procs\":0}\n"
    ))
    .unwrap();
    let report = explain(Input {
        before: &[],
        after: &[Run { first: 7, count: 1 }],
        changes: &[(7, Change::Same)].into(),
        faults: &[],
        lost: 0,
        witness: &witness,
    })
    .unwrap();
    let mut json = serde_json::to_value(&report).unwrap();
    for key in ["rows", "pages"] {
        let record = json[key][0].as_object_mut().unwrap();
        assert!(!record.contains_key("change"));
        let versus_fork = record.remove("versus_fork").unwrap();
        assert_eq!(versus_fork, "same");
        record.insert("change".into(), versus_fork);
    }
    assert_eq!(serde_json::from_value::<Report>(json).unwrap(), report);
}
