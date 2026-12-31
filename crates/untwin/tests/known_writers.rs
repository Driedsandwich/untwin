use std::{fs, path::PathBuf, process::Command};

use serde_json::{Value, json};

struct Inputs(PathBuf);

impl Drop for Inputs {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn page(pfn: u64, writer: &str, space: &str, owner: Value, change: &str) -> Value {
    json!({
        "pfn": pfn, "writer": {"sym": writer, "space": space, "map": "/known_writers"},
        "owner": owner, "versus_fork": change,
    })
}

fn run_check(edit: impl FnOnce(&mut Vec<Value>), code: i32) -> String {
    use std::fmt::Write;

    let inputs =
        Inputs(std::env::temp_dir().join(format!("untwin-known-{}", uuid::Uuid::new_v4())));
    fs::create_dir(&inputs.0).unwrap();
    let list = inputs.0.join("pages");
    let report = inputs.0.join("report.json");
    let first = json!({"comm": "kw-first"});
    let second = json!({"comm": "kw-second"});
    let mut pages = vec![
        page(1, "write_new_bytes", "user", first.clone(), "rewritten"),
        page(2, "write_same_bytes", "user", first, "same"),
        page(
            3,
            "write_then_free",
            "user",
            json!("kernel:free"),
            "unknown",
        ),
        page(4, "write_in_second_process", "user", second, "few_words"),
        page(
            5,
            "write_kernel_page",
            "kernel",
            json!("kernel:pgtable"),
            "zeroed",
        ),
    ];
    let mut listed = String::new();
    for pfn in 1000..5000 {
        writeln!(listed, "only_read {pfn}").unwrap();
    }
    let mut next = 10_000;
    for (index, count) in [1000, 700, 400, 300].into_iter().enumerate() {
        let sample = pages[index].clone();
        writeln!(
            listed,
            "{} {}",
            sample["writer"]["sym"].as_str().unwrap(),
            sample["pfn"]
        )
        .unwrap();
        for pfn in next..next + count - 1 {
            writeln!(
                listed,
                "{} {pfn}",
                sample["writer"]["sym"].as_str().unwrap()
            )
            .unwrap();
            let mut copy = sample.clone();
            copy["pfn"] = json!(pfn);
            pages.push(copy);
        }
        next += count;
    }
    edit(&mut pages);
    fs::write(&list, listed).unwrap();
    fs::write(
        &report,
        json!({"complete": true, "pages": pages}).to_string(),
    )
    .unwrap();
    let script = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../examples/check_known.py");
    let output = Command::new("python3")
        .args([script, report, list])
        .output()
        .unwrap();
    let stdout = String::from_utf8(output.stdout).unwrap();
    assert_eq!(
        output.status.code(),
        Some(code),
        "{stdout}{}",
        String::from_utf8_lossy(&output.stderr)
    );
    stdout
}

fn counts(table: &str, function: &str) -> Vec<u32> {
    table
        .lines()
        .find_map(|line| {
            let mut fields = line.split_whitespace();
            (fields.next() == Some(function))
                .then(|| fields.map(|field| field.parse().unwrap()).collect())
        })
        .unwrap()
}

#[test]
fn f5_matching_report() {
    let table = run_check(|_| {}, 0);
    assert_eq!(counts(&table, "only_read"), [4000, 4000, 0, 0, 0, 0, 0, 0]);
    assert!(table.contains("Unexpected pages with write_ symbols: 0"));
}

#[test]
fn g13_freed_pages_report_owner_matches_without_checking_owner_or_bytes() {
    let table = run_check(
        |pages| {
            pages[2]["owner"] = json!({"comm": "kw-first"});
            pages[2]["versus_fork"] = json!("rewritten");
        },
        0,
    );
    assert!(table.contains(
        "write_then_free: owner and byte changes not checked. Observed owner kw-first on 1 of 400 reported pages."
    ));
}

#[test]
fn f5_page_tables_are_counted_apart_from_unexpected_pages() {
    let extra = |owner| page(9, "write_new_bytes", "user", owner, "rewritten");
    let table = run_check(|pages| pages.push(extra(json!("kernel:pgtable"))), 0);
    assert!(table.contains("Page tables written by the same stores: 1"));
    let table = run_check(|pages| pages.push(extra(json!("kernel:slab"))), 1);
    assert!(table.contains("Unexpected pages with write_ symbols: 1"));
}

#[test]
fn f5_missing_page() {
    let table = run_check(
        |pages| {
            pages.remove(0);
        },
        1,
    );
    assert_eq!(
        counts(&table, "write_new_bytes"),
        [1000, 999, 1, 0, 0, 0, 0, 0]
    );
}

#[test]
fn f5_wrong_writer() {
    let table = run_check(
        |pages| pages[0]["writer"]["sym"] = json!("write_too_late"),
        1,
    );
    assert_eq!(
        counts(&table, "write_new_bytes"),
        [1000, 999, 0, 1, 0, 0, 0, 0]
    );
    assert!(table.contains("Pages attributed to write_too_late: 1"));
}

#[test]
fn f5_same_name_in_another_program_is_wrong() {
    let table = run_check(|pages| pages[0]["writer"]["map"] = json!("/other"), 1);
    assert_eq!(
        counts(&table, "write_new_bytes"),
        [1000, 999, 0, 1, 0, 0, 0, 0]
    );
    let table = run_check(|pages| pages[0]["writer"]["space"] = json!("kernel"), 1);
    assert_eq!(
        counts(&table, "write_new_bytes"),
        [1000, 999, 0, 1, 0, 0, 0, 0]
    );
}

#[test]
fn f5_read_only_page_appears() {
    let table = run_check(
        |pages| {
            pages.push(page(
                1000,
                "only_read",
                "user",
                json!({"comm": "kw-first"}),
                "same",
            ));
        },
        1,
    );
    assert_eq!(counts(&table, "only_read"), [4000, 3999, 0, 0, 0, 0, 0, 1]);
}
