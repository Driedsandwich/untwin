use std::{
    fs,
    path::PathBuf,
    process::{Command, Output},
};

use serde_json::{Value, json};
use untwin_core::{Arm, compare_with_idle_after};

const TEMPLATE: &str = include_str!("../src/page.html");

fn untwin() -> Command {
    let mut command = Command::new(env!("CARGO_BIN_EXE_untwin"));
    command
        .env_remove("VIRTAX_API")
        .env_remove("VIRTAX_API_KEY");
    command
}

struct Files(PathBuf);

impl Files {
    fn new() -> Self {
        let dir = std::env::temp_dir().join(format!("untwin-page-{}", uuid::Uuid::new_v4()));
        fs::create_dir(&dir).unwrap();
        Self(dir)
    }

    fn traces(&self, name: &str, runs: &[Value]) {
        let lines: Vec<_> = runs.iter().map(Value::to_string).collect();
        fs::write(self.0.join(name), lines.join("\n")).unwrap();
    }

    fn page(&self) -> Command {
        let mut command = untwin();
        command.current_dir(&self.0).args([
            "page",
            "--before",
            "before.jsonl",
            "--after",
            "after.jsonl",
        ]);
        command
    }

    fn run(&self, before: &[Value], after: &[Value]) -> Output {
        self.traces("before.jsonl", before);
        self.traces("after.jsonl", after);
        self.page().output().unwrap()
    }
}

impl Drop for Files {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}

fn page(pfn: u64, space: &str, sym: Option<&str>, change: &str) -> Value {
    json!({"pfn": pfn, "owner": "unknown", "owner_complete": false,
        "writer": {"space": space, "sym": sym, "map": null, "off": null, "match": "unknown"},
        "versus_fork": change})
}

fn trace(total: u64, prior: &[(u64, u64)], pages: Vec<Value>) -> Value {
    let private_before = prior.iter().map(|&(_, count)| count).sum::<u64>();
    let private_before_pages: Vec<_> = prior
        .iter()
        .map(|&(first, count)| json!({"first": first, "count": count}))
        .collect();
    json!({
        "exit_code": 0, "schema": 1, "traced": true, "complete": true, "lost": 0, "shrunk": 0,
        "truncated": false, "total_pages": total, "private_before": private_before,
        "private_before_pages": private_before_pages, "grown": pages.len(), "pages_total": pages.len(),
        "private_after": private_before + pages.len() as u64, "pages": pages,
    })
}

fn simple(grown: u64) -> Value {
    trace(
        32,
        &[(0, 1)],
        (2..grown + 2)
            .map(|pfn| page(pfn, "user", Some("write"), "same"))
            .collect(),
    )
}

fn html(output: Output) -> String {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(output.stderr.is_empty());
    String::from_utf8(output.stdout).unwrap()
}

fn data(html: &str) -> Value {
    let (start, end) = TEMPLATE.split_once("/*DATA*/null").unwrap();
    serde_json::from_str(html.strip_prefix(start).unwrap().strip_suffix(end).unwrap()).unwrap()
}

fn diagnostic(output: Output, code: i32, expected: &[&str]) -> String {
    let text = String::from_utf8(output.stderr).unwrap();
    assert_eq!(output.status.code(), Some(code), "{text}");
    assert!(output.stdout.is_empty());
    for part in expected {
        assert!(text.contains(part), "missing {part:?} in {text:?}");
    }
    text
}

#[test]
fn page_map_and_causes_account_for_every_page_in_address_order() {
    let before = trace(
        16,
        &[(9, 1), (1, 2)],
        vec![
            page(12, "user", Some("zeta"), "same"),
            page(3, "user", Some("alpha.lto_priv.7"), "same"),
            page(5, "user", Some("alpha.lto_priv.10"), "counter"),
            page(13, "kernel", Some("copy_mc_fragile"), "same"),
            page(10, "kernel", Some("copy_page"), "rewritten"),
            page(4, "kernel", Some("clear_page_erms"), "same"),
            page(8, "kernel", None, "unknown"),
            page(11, "kernel", Some("clear_page_rep"), "zeroed"),
            page(14, "user", Some("zeta"), "same"),
        ],
    );
    let after = trace(16, &[], vec![]);
    let data = data(&html(Files::new().run(&[before], &[after])));
    let arm = &data["before"];
    assert_eq!(
        arm["map"],
        json!([
            [0, 1],
            [1, 2],
            [2, 1],
            [3, 1],
            [2, 1],
            [0, 2],
            [5, 1],
            [1, 1],
            [7, 1],
            [3, 1],
            [4, 1],
            [6, 1],
            [4, 1],
            [0, 1]
        ])
    );
    assert_eq!(
        arm["causes"],
        json!([
            {"kind":"program","name":"alpha","pages":2,"same_bytes":1},
            {"kind":"kernel","name":"kernel clearing a page","pages":2,"same_bytes":1},
            {"kind":"program","name":"zeta","pages":2,"same_bytes":2},
            {"kind":"unnamed","name":"function name unknown","pages":1,"same_bytes":0},
            {"kind":"kernel","name":"kernel copying a page","pages":1,"same_bytes":1},
            {"kind":"kernel","name":"other kernel code","pages":1,"same_bytes":0},
        ])
    );
    for arm in [arm, &data["after"]] {
        let map = arm["map"].as_array().unwrap();
        let sum = |tag: Option<u64>| {
            map.iter()
                .filter(|run| tag.is_none() || run[0].as_u64() == tag)
                .map(|run| run[1].as_u64().unwrap())
                .sum::<u64>()
        };
        assert_eq!(sum(None), arm["total_pages"]);
        assert_eq!(sum(Some(1)), arm["private_before"]);
        let causes = arm["causes"].as_array().unwrap();
        assert_eq!(
            causes
                .iter()
                .map(|c| c["pages"].as_u64().unwrap())
                .sum::<u64>(),
            arm["grown"]
        );
        for (i, cause) in causes.iter().enumerate() {
            assert_eq!(sum(Some(i as u64 + 2)), cause["pages"]);
        }
    }
    assert_eq!(data["highlight"], json!({"kind":"program","name":"alpha"}));
}

#[test]
fn page_keeps_the_symbol_name_for_a_writer_from_another_process() {
    let files = Files::new();
    let mut before = simple(1);
    before["pages"][0]["writer"]["match"] = json!("other");
    let data = data(&html(files.run(&[before], &[simple(1)])));
    assert_eq!(data["before"]["causes"][0]["name"], "write");
}

#[test]
fn page_without_comparison_selects_each_trace_median_and_prefers_the_earlier_tie() {
    let files = Files::new();
    let mut chosen = simple(5);
    chosen["command"] = json!("shell command from the trace");
    let data = data(&html(
        files.run(&[simple(9), simple(2), chosen], &[simple(6), simple(2)]),
    ));
    assert_eq!(data["before"]["run"], 3);
    assert_eq!(data["before"]["runs"], 3);
    assert_eq!(data["before"]["grown"], 5);
    assert_eq!(data["before"]["label"], "Before");
    assert_eq!(data["before"]["command"], "shell command from the trace");
    assert_eq!(data["after"]["run"], 1);
    assert_eq!(data["after"]["runs"], 2);
    assert_eq!(data["after"]["grown"], 6);
    assert_eq!(data["after"]["label"], "After");
    assert!(data["after"]["command"].is_null());
    assert!(data["compare"].is_null());
    assert!(data["title"].is_null());
}

#[test]
fn page_with_comparison_uses_workload_medians_and_retains_comparison_data() {
    let files = Files::new();
    files.traces("before.jsonl", &[simple(9), simple(2), simple(5)]);
    files.traces("after.jsonl", &[simple(6), simple(2)]);
    let [idle, before, after, idle_after] = [
        ("idle", vec![6, 6, 6, 6]),
        ("before", vec![8, 8, 9, 9]),
        ("after", vec![2, 2, 3, 3]),
        ("idle_after", vec![0, 0, 1, 1]),
    ]
    .map(|(name, grown)| Arm {
        name: name.into(),
        grown,
    });
    let comparison = compare_with_idle_after(&idle, &before, &after, Some(&idle_after)).unwrap();
    let doc = json!({"exit_code": 0, "comparison": comparison,
        "samples": [idle.grown, before.grown, after.grown, idle_after.grown]});
    fs::write(
        files.0.join("compare.json"),
        serde_json::to_string_pretty(&doc).unwrap(),
    )
    .unwrap();
    let data = data(&html(
        files
            .page()
            .args(["--compare", "compare.json"])
            .output()
            .unwrap(),
    ));
    assert_eq!(data["before"]["run"], 1);
    assert_eq!(data["after"]["run"], 2);
    let mut expected = doc["comparison"].clone();
    expected["repeat"] = json!(4);
    assert_eq!(data["compare"], expected);
}

#[test]
fn page_shows_after_pages_without_a_percentage_when_before_equals_idle() {
    if Command::new("node").arg("--version").output().is_err() {
        eprintln!("SKIP: Node.js is needed to run the page's script");
        return;
    }
    let files = Files::new();
    files.traces("before.jsonl", &[simple(4)]);
    files.traces("after.jsonl", &[simple(9)]);
    let [idle, before, after, idle_after] =
        [("idle", 4), ("before", 4), ("after", 9), ("idle_after", 2)].map(|(name, grown)| Arm {
            name: name.into(),
            grown: vec![grown; 3],
        });
    for (after_control, expected) in [(None, "5"), (Some(&idle_after), "7")] {
        let comparison = compare_with_idle_after(&idle, &before, &after, after_control).unwrap();
        let mut samples = vec![&idle.grown, &before.grown, &after.grown];
        samples.extend(after_control.map(|arm| &arm.grown));
        fs::write(
            files.0.join("compare.json"),
            json!({"exit_code": 0, "comparison": comparison, "samples": samples}).to_string(),
        )
        .unwrap();
        let report = html(
            files
                .page()
                .args(["--compare", "compare.json"])
                .output()
                .unwrap(),
        );
        let script = report
            .split_once("<script>")
            .unwrap()
            .1
            .split_once("</script>")
            .unwrap()
            .0;
        fs::write(files.0.join("page.js"), script).unwrap();
        // Run the generated script and inspect the two headline nodes in the comparison.
        let output = Command::new("node")
            .current_dir(&files.0)
            .args([
                "-e",
                r#"
const assert = require("node:assert/strict");
const mid = {replaceChildren: (...children) => { mid.children = children }};
const context = {scale() {}, fillRect() {}, strokeRect() {}, beginPath() {},
                 moveTo() {}, lineTo() {}, fill() {}};
const element = () => ({style: {}, dataset: {}, append() {}, replaceChildren() {},
                        setAttribute() {}, getContext: () => context});
const document = {
    createElement: element,
    querySelector: selector => selector === ".mid" ? mid : element(),
    querySelectorAll: selector => Array.from({length: selector === ".side" ? 2 : 3}, element),
    addEventListener() {},
};
const getComputedStyle = () => ({getPropertyValue: () => ""});
eval(require("node:fs").readFileSync("page.js", "utf8"));
assert.deepEqual(mid.children.slice(0, 2).map(node => node.textContent),
                 [process.argv[1], "pages, from none"]);
"#,
                expected,
            ])
            .output()
            .unwrap();
        assert!(
            output.status.success(),
            "{} arms: {}",
            samples.len(),
            String::from_utf8_lossy(&output.stderr)
        );
    }
}

#[test]
fn page_rejects_comparison_data_without_a_repeat_count() {
    let files = Files::new();
    files.traces("before.jsonl", &[simple(2)]);
    files.traces("after.jsonl", &[simple(2)]);
    fs::write(
        files.0.join("compare.json"),
        json!({
            "comparison": {"before": {"median": 2}, "after": {"median": 2},
            "caused_before": 2, "caused_after": 2}, "samples": [[0], [2], []],
        })
        .to_string(),
    )
    .unwrap();
    diagnostic(
        files
            .page()
            .args(["--compare", "compare.json"])
            .output()
            .unwrap(),
        4,
        &["compare file", "same nonzero sample count"],
    );
}

#[test]
fn page_highlight_defaults_to_the_largest_program_then_the_largest_cause() {
    let files = Files::new();
    let mut pages = vec![
        page(0, "kernel", Some("clear_page"), "same"),
        page(1, "kernel", Some("clear_page"), "same"),
    ];
    let kernel = trace(32, &[], pages.clone());
    pages.push(page(2, "user", Some("program"), "same"));
    let program = trace(32, &[], pages);
    let after = simple(0);
    for (before, kind, name) in [
        (program, "program", "program"),
        (kernel, "kernel", "kernel clearing a page"),
        (after.clone(), "unnamed", "no function selected"),
    ] {
        let data = data(&html(files.run(&[before], std::slice::from_ref(&after))));
        assert_eq!(data["highlight"], json!({"kind":kind,"name":name}));
    }
}

#[test]
fn page_highlight_error_shows_at_most_five_before_names_in_count_order() {
    let files = Files::new();
    let before = ["a", "b", "c", "d", "e", "f", "f"]
        .into_iter()
        .enumerate()
        .map(|(i, name)| page(i as u64, "user", Some(name), "same"))
        .collect();
    files.traces("before.jsonl", &[trace(32, &[], before)]);
    files.traces(
        "after.jsonl",
        &[trace(
            32,
            &[],
            vec![page(0, "user", Some("after-only"), "same")],
        )],
    );
    let error = files
        .page()
        .args(["--json", "--highlight", "after-only"])
        .output()
        .unwrap();
    let text = diagnostic(
        error,
        2,
        &[
            "--highlight \"after-only\"",
            "before run 1",
            "Available causes are \"f\", \"a\", \"b\", \"c\", \"d\".",
        ],
    );
    assert!(!text.contains("\"e\""));
    let data = data(&html(
        files.page().args(["--highlight", "c"]).output().unwrap(),
    ));
    assert_eq!(data["highlight"], json!({"kind":"program","name":"c"}));
}

fn reject_before(field: &str, value: Value, expected: &str) {
    let mut bad = simple(10);
    bad[field] = value;
    let output = Files::new().run(&[simple(2), bad, simple(2)], &[simple(2)]);
    diagnostic(output, 4, &["before run 2", "before.jsonl", expected]);
}

#[test]
fn page_rejects_incomplete_traces_even_when_they_would_not_be_selected() {
    reject_before("complete", json!(false), "complete is false");
}

#[test]
fn page_rejects_lost_faults() {
    reject_before("lost", json!(3), "lost is 3");
}

#[test]
fn page_rejects_shrunken_traces() {
    reject_before("shrunk", json!(6), "shrunk is 6");
}

#[test]
fn page_rejects_truncated_pages() {
    reject_before("truncated", json!(true), "truncated");
}

#[test]
fn page_rejects_other_schema_versions() {
    reject_before("schema", json!(2), "unsupported trace schema 2");
    let output = Files::new().run(&[json!({"schema": 2, "new_format": []})], &[simple(2)]);
    diagnostic(output, 4, &["before run 1", "unsupported trace schema 2"]);
}

#[test]
fn page_rejects_different_page_totals_in_either_arm() {
    reject_before("total_pages", json!(33), "total_pages is 33 (expected 32");
    let output = Files::new().run(&[simple(2)], &[simple(2), trace(31, &[], vec![])]);
    diagnostic(
        output,
        4,
        &["after run 2", "total_pages is 31 (expected 32"],
    );
}

#[test]
fn page_rejects_inconsistent_counts_and_out_of_bounds_pages() {
    reject_before(
        "private_before",
        json!(2),
        "map count for private-before pages is 1 (expected 2)",
    );
    reject_before("grown", json!(11), "page count does not match grown");
    reject_before("pages_total", json!(11), "page count does not match grown");
    reject_before(
        "private_before_pages",
        json!([{"first":31,"count":2}]),
        "private-before range at page 31",
    );
    let bad = trace(32, &[], vec![page(32, "user", Some("write"), "same")]);
    diagnostic(
        Files::new().run(&[simple(1)], &[bad]),
        4,
        &["after run 1", "grown page 32 is out of bounds"],
    );
}

#[test]
fn page_rejects_overlapping_or_repeated_page_records() {
    let p = page(2, "user", Some("write"), "same");
    for bad in [
        trace(32, &[(1, 2)], vec![p.clone()]),
        trace(32, &[], vec![p.clone(), p]),
        trace(32, &[(1, 2), (2, 2)], vec![]),
    ] {
        diagnostic(
            Files::new().run(&[bad], &[simple(2)]),
            4,
            &["before run 1", "page 2 has overlapping"],
        );
    }
}

#[test]
fn page_escapes_script_delimiters_and_preserves_marker_text_in_the_input() {
    let files = Files::new();
    let hostile = "</script><script>throw 1</script>&\u{2028}\u{2029}/*DATA*/null";
    let mut before = trace(32, &[], vec![page(0, "user", Some(hostile), "same")]);
    before["command"] = json!(hostile);
    files.traces("before.jsonl", &[before]);
    fs::write(
        files.0.join("after.jsonl"),
        serde_json::to_string_pretty(&simple(2)).unwrap(),
    )
    .unwrap();
    let html = html(
        files
            .page()
            .args([
                "--before-label",
                hostile,
                "--after-label",
                hostile,
                "--title",
                hostile,
                "--highlight",
                hostile,
            ])
            .output()
            .unwrap(),
    );
    assert_eq!(TEMPLATE.matches("/*DATA*/null").count(), 1);
    assert_eq!(html.matches("</script>").count(), 1);
    for escaped in [r"\u003c", r"\u003e", r"\u0026", r"\u2028", r"\u2029"] {
        assert!(html.contains(escaped));
    }
    let data = data(&html);
    assert_eq!(data["title"], hostile);
    assert_eq!(data["before"]["command"], hostile);
    assert_eq!(data["before"]["label"], hostile);
    assert_eq!(data["after"]["label"], hostile);
    assert_eq!(data["before"]["causes"][0]["name"], hostile);
    assert_eq!(data["highlight"]["name"], hostile);
}

#[test]
fn page_repeated_invocations_produce_identical_html() {
    let files = Files::new();
    let before = trace(
        32,
        &[],
        vec![
            page(0, "user", Some("z"), "same"),
            page(1, "user", Some("a"), "same"),
        ],
    );
    let first = html(files.run(&[before, simple(4)], &[simple(2)]));
    let second = html(files.page().arg("--json").output().unwrap());
    assert_eq!(first, second);
}

#[test]
fn page_reports_io_and_json_errors_on_stderr() {
    let files = Files::new();
    diagnostic(
        files.page().output().unwrap(),
        1,
        &["cannot read the before file"],
    );
    files.traces("before.jsonl", &[simple(2)]);
    fs::write(files.0.join("after.jsonl"), "{ this is not JSON").unwrap();
    diagnostic(
        files.page().output().unwrap(),
        1,
        &["after run 1", "key must be a string"],
    );
}

#[test]
fn page_reports_an_unsuccessful_trace_without_pages() {
    let files = Files::new();
    for code in [1, 4] {
        let output = files.run(&[json!({"exit_code": code, "errors": []})], &[simple(2)]);
        diagnostic(
            output,
            code,
            &["before run 1", &format!("trace reported exit code {code}")],
        );
    }
}

#[test]
fn page_help_describes_the_command_and_missing_arguments_are_reported_on_stderr() {
    let top_help = html(untwin().arg("--help").output().unwrap());
    assert!(top_help.contains("untwin page --before before.jsonl --after after.jsonl > page.html"));
    let help = html(untwin().args(["page", "--help"]).output().unwrap());
    assert!(help.contains("self-contained HTML"));
    assert!(help.contains(
        "untwin page --before before.jsonl --after after.jsonl --compare compare.json > page.html"
    ));
    for args in [["page", "--json"], ["--json", "page"]] {
        diagnostic(
            untwin().args(args).output().unwrap(),
            2,
            &["required argument is missing"],
        );
    }
}
