use std::{fmt::Write, io, time::Duration};

use serde::{Serialize, Serializer};
use serde_json::{Value, json};
use unicode_width::{UnicodeWidthChar, UnicodeWidthStr};
use untwin_core::{Owner, RipMatch, Run, Space};

use crate::{
    backend::{Failure, LABEL},
    transaction::Cleanup,
    workflow::{Compared, Measurement, Origin},
};

const LIMITS: [&str; 5] = [
    "The first store is the writer. Kernel clearing or copying leaves the caller unknown.",
    "Owners are sampled after the workload. A kernel:free page can still have a writer.",
    "VMM writes, such as device DMA, produce no guest fault and remain unnamed.",
    "If a source resumes after the phase check, Virtax still captures it and stops it briefly.",
    "Cleanup uses returned create IDs only. Labels can change between check and stop or remove.",
];

pub const EXPLAIN_CAPTURE_LIMIT: &str = "Explain captures machines with private pages, resetting Virtax's private page count to zero so later reports for the same machine count only pages written since its last capture.";

pub const HELP_LIMITS: &str = "Known limits\n  Writer = first store, with no caller for kernel clearing or copying.\n  Owners are sampled afterward. Freed pages can be kernel:free.\n  VMM writes (device DMA) remain unnamed.\n  If a source resumes after the phase check, Virtax still captures it and stops it briefly.\n  Cleanup uses returned create IDs only. Labels can change between check and stop or remove.";

#[derive(Serialize)]
pub struct Check {
    pub name: &'static str,
    pub ok: bool,
    pub detail: String,
}

#[derive(Default)]
pub struct Output {
    pub code: u8,
    pub reports: Vec<Measurement>,
    pub settle_seconds: Option<u64>,
    pub comparison: Option<Compared>,
    pub checks: Vec<Check>,
    pub cleanup: Vec<Cleanup>,
    pub issues: Vec<Failure>,
    pub unfinished_runs: Option<Vec<String>>,
    pub include_paths: bool,
    pub emitted: bool,
    pub row_limit: Option<usize>,
}

impl Output {
    pub fn fail(error: Failure) -> Self {
        let mut out = Self::default();
        out.issue(error);
        out
    }

    pub fn issue(&mut self, error: Failure) {
        if self.code == 0
            || self.code == 4
            || error.code == 3
            || (self.code != 3 && error.code == 1)
        {
            self.code = error.code;
        }
        self.issues.push(error);
    }

    pub fn measurement(&mut self, mut measurement: Measurement) {
        for issue in measurement.issues.drain(..) {
            self.issue(issue);
        }
        if let Some(limit) = self.row_limit {
            if measurement.report.rows.len() > limit {
                measurement.report.rows.truncate(limit);
                measurement.report.rows.shrink_to_fit();
            }
            measurement.report.pages = Vec::new();
            measurement.private_before_pages = Vec::new();
        }
        self.reports.push(measurement);
    }

    pub fn cleaned(&mut self, cleanup: Cleanup) {
        if cleanup.failed()
            && !self
                .issues
                .iter()
                .any(|error| error.what == "Cleanup failed" && error.next == cleanup.failure().next)
        {
            self.issue(cleanup.failure());
        }
        if !cleanup.run_id.is_empty() {
            self.cleanup.push(cleanup);
        }
    }

    pub fn check(&mut self, name: &'static str, result: Result<(), Failure>) {
        let (ok, detail) = match result {
            Ok(()) => (true, "available".into()),
            Err(error) => {
                let detail = error.why.clone();
                // If local measurement is impossible, doctor returns 3 even
                // when the independent API check also failed.
                let local = error.code == 3 || self.code == 3;
                self.issue(error);
                if local {
                    self.code = 3;
                }
                (false, detail)
            }
        };
        self.checks.push(Check { name, ok, detail });
    }

    pub fn write_json(
        &self,
        output: impl std::io::Write,
        terminal: bool,
    ) -> serde_json::Result<()> {
        write_escaped_json(
            output,
            &JsonOutput {
                output: self,
                terminal,
                row_limit: None,
            },
        )
    }

    pub fn mcp_json(&self, row_limit: usize) -> Value {
        serde_json::to_value(JsonOutput {
            output: self,
            terminal: true,
            row_limit: Some(row_limit),
        })
        .expect("reports contain only serializable values")
    }

    fn known_limits(&self) -> impl Iterator<Item = &'static str> {
        let common: &[&str] = if self.reports.is_empty() && self.comparison.is_none() {
            &[]
        } else {
            &LIMITS
        };
        // Only explain reports include the paused machine's origin.
        let explain = self.reports.iter().any(|report| report.origin.is_some());
        explain
            .then_some(EXPLAIN_CAPTURE_LIMIT)
            .into_iter()
            .chain(common.iter().copied())
    }

    pub fn text(&self, row_limit: Option<usize>, color: bool) -> String {
        let mut text = String::new();
        for check in &self.checks {
            writeln!(
                text,
                "{}  {}  {}",
                if check.ok { "ok" } else { "fail" },
                check.name,
                check.detail
            )
            .unwrap();
        }
        for (index, report) in self.reports.iter().enumerate() {
            if self.reports.len() > 1 {
                writeln!(text, "Run {}", index + 1).unwrap();
            }
            report_text(
                &mut text,
                report,
                row_limit,
                color,
                row_limit.is_none() || self.include_paths,
            );
            if let Some(seen) = &report.owners_seen {
                writeln!(text, "Owners seen {seen}").unwrap();
            }
            writeln!(
                text,
                "Complete: {} | skipped processes: {} | hidden PFNs: {}",
                report.complete, report.missing.skipped_procs, report.missing.hidden_pfns
            )
            .unwrap();
            writeln!(
                text,
                "Unreadable kpageflags: {}",
                report.missing.unreadable_kpageflags
            )
            .unwrap();
            if let Some(reason) = report.versus_fork_reason {
                writeln!(text, "Comparison unavailable: {reason}").unwrap();
            }
        }
        if let Some(compared) = &self.comparison {
            let comparison = &compared.comparison;
            writeln!(
                text,
                "{:<12} {:>12} {:>12} {:>12}",
                "Arm", "Median", "Min", "Max"
            )
            .unwrap();
            for arm in [&comparison.idle, &comparison.before, &comparison.after]
                .into_iter()
                .chain(&comparison.idle_after)
            {
                writeln!(
                    text,
                    "{:<12} {:>12} {:>12} {:>12}",
                    arm.name, arm.median, arm.min, arm.max
                )
                .unwrap();
            }
            let percent = comparison
                .saved_percent
                .map_or_else(|| "n/a".into(), |value| format!("{value:+.1}%"));
            let idle = compared.idle_times.last().unwrap().as_secs_f64();
            let idle_label = if compared
                .idle_times
                .windows(2)
                .any(|pair| pair[0] != pair[1])
            {
                format!("last idle {idle} s")
            } else {
                format!("idle {idle} s")
            };
            writeln!(
                text,
                "Verdict {} in this run | saved {:+} pages ({percent}) | {idle_label}",
                enum_name(comparison.verdict),
                comparison.saved_pages,
            )
            .unwrap();
            writeln!(
                text,
                "Above idle: before {} | after {} | below idle: {}",
                comparison.caused_before, comparison.caused_after, comparison.below_idle
            )
            .unwrap();
        }
        for limit in self.known_limits() {
            writeln!(text, "Limit: {limit}").unwrap();
        }
        if self.reports.is_empty()
            && self.comparison.is_none()
            && self.checks.is_empty()
            && !self.cleanup.is_empty()
        {
            let removed: usize = self
                .cleanup
                .iter()
                .map(|cleanup| cleanup.removed.len())
                .sum();
            writeln!(text, "Removed {removed} resources created by untwin.").unwrap();
        }
        if let Some(runs) = &self.unfinished_runs {
            if runs.is_empty() {
                writeln!(text, "No unfinished runs.").unwrap();
            }
            for run in runs {
                writeln!(text, "{run}").unwrap();
            }
        }
        text
    }

    pub fn diagnostics(&self) -> String {
        let mut text = String::new();
        for report in &self.reports {
            if report.origin == Some(Origin::Mismatch) {
                writeln!(text, "Warning: the source's recorded point differs from the supplied point. Virtax can change the recorded point when a machine moves.").unwrap();
            }
        }
        for issue in &self.issues {
            writeln!(
                text,
                "{}. {}.\nRun: {}",
                safe(&issue.what),
                safe(&issue.why),
                safe(&issue.next)
            )
            .unwrap();
        }
        for cleanup in &self.cleanup {
            for resource in &cleanup.remaining {
                writeln!(
                    text,
                    "Remaining {} {}. {}",
                    resource.resource.kind.name(),
                    safe(&resource.resource.id),
                    safe(&resource.reason)
                )
                .unwrap();
            }
            if let Some(unanswered) = &cleanup.unanswered_create {
                if let (Some(kind), Some(name)) = (unanswered.kind, &unanswered.name) {
                    writeln!(
                        text,
                        "Unanswered create for {} {}. It may still appear. Look with vx {} list.",
                        kind.name(),
                        safe(name),
                        kind.name()
                    )
                    .unwrap();
                    match &unanswered.candidates {
                        Some(ids) if ids.is_empty() => {
                            writeln!(text, "No matching resources were listed.").unwrap();
                        }
                        Some(ids) => {
                            writeln!(text, "Candidate IDs: {}", safe(&ids.join(", "))).unwrap()
                        }
                        None => writeln!(text, "Could not list candidate IDs.").unwrap(),
                    }
                } else {
                    writeln!(
                        text,
                        "The legacy journal has an unanswered create with label {LABEL}={}. It may still appear. Look for that label with vx machine list, vx point list, vx disk list, and vx network list.",
                        cleanup.run_id
                    )
                    .unwrap();
                }
                writeln!(
                    text,
                    "After handling the resource, close the journal with {} --forget.",
                    safe(&cleanup.recovery)
                )
                .unwrap();
            }
            for forgotten in &cleanup.forgotten {
                let resource = match (forgotten.kind, &forgotten.name) {
                    (Some(kind), Some(name)) => format!("{} {name}", kind.name()),
                    _ => format!("a resource with label {LABEL}={}", cleanup.run_id),
                };
                writeln!(
                    text,
                    "Stopped tracking the unanswered create for {}.",
                    safe(&resource)
                )
                .unwrap();
            }
        }
        text
    }
}

struct JsonOutput<'a> {
    output: &'a Output,
    terminal: bool,
    row_limit: Option<usize>,
}

#[derive(Serialize)]
struct ReportView<'a> {
    schema: u32,
    traced: bool,
    private_before: u64,
    #[serde(
        skip_serializing_if = "Option::is_none",
        serialize_with = "serialize_page_runs"
    )]
    private_before_pages: Option<&'a [Run]>,
    total_pages: u64,
    private_after: u64,
    grown: u64,
    named: u64,
    unnamed: u64,
    shrunk: u64,
    lost: u64,
    complete: bool,
    #[serde(flatten)]
    missing: untwin_core::MissingFacts,
    owners_seen: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    origin: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    versus_fork_reason: Option<&'a str>,
    rows: Records<'a, untwin_core::Row>,
    pages: Records<'a, untwin_core::ReportedPage>,
    rows_total: usize,
    pages_total: usize,
    truncated: bool,
}

fn serialize_page_runs<S: Serializer>(
    runs: &Option<&[Run]>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    #[derive(Serialize)]
    struct PageRun {
        first: u64,
        count: u64,
    }
    serializer.collect_seq(runs.unwrap_or_default().iter().map(|run| PageRun {
        first: run.first,
        count: run.count,
    }))
}

struct Records<'a, T> {
    items: &'a [T],
    include_paths: bool,
}

impl<T: Serialize> Serialize for Records<'_, T> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        use serde::ser::{Error, SerializeSeq};
        let mut seq = serializer.serialize_seq(Some(self.items.len()))?;
        for item in self.items {
            let mut item = serde_json::to_value(item).map_err(Error::custom)?;
            if !self.include_paths
                && let Value::Object(fields) = &mut item
            {
                for key in ["owner", "writer"] {
                    if let Some(Value::String(path)) =
                        fields.get_mut(key).and_then(|field| field.get_mut("map"))
                    {
                        *path = basename(path).into();
                    }
                }
            }
            seq.serialize_element(&item)?;
        }
        seq.end()
    }
}

impl Serialize for JsonOutput<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        #[derive(Serialize)]
        struct Document<'a> {
            exit_code: u8,
            #[serde(skip_serializing_if = "Option::is_none")]
            settle_seconds: Option<u64>,
            #[serde(flatten)]
            report: Option<ReportView<'a>>,
            #[serde(skip_serializing_if = "Vec::is_empty")]
            reports: Vec<ReportView<'a>>,
            #[serde(flatten)]
            comparison: Option<ComparisonView<'a>>,
            #[serde(skip_serializing_if = "Vec::is_empty")]
            known_limits: Vec<&'static str>,
            #[serde(skip_serializing_if = "<[Check]>::is_empty")]
            checks: &'a [Check],
            #[serde(skip_serializing_if = "Option::is_none")]
            cleanup: Option<Value>,
            #[serde(skip_serializing_if = "Option::is_none")]
            errors: Option<Value>,
            #[serde(skip_serializing_if = "Option::is_none")]
            unfinished_runs: Option<&'a [String]>,
        }

        #[derive(Serialize)]
        struct ComparisonView<'a> {
            comparison: &'a untwin_core::Comparison,
            samples: &'a [Vec<u64>; 4],
            idle_seconds: Value,
            idle_sample_seconds: Vec<f64>,
            idle_after_samples: &'a [u64],
            idle_after_sample_seconds: Vec<f64>,
        }

        let output = self.output;
        let mut reports: Vec<_> = output
            .reports
            .iter()
            .map(|measurement| {
                let report = &measurement.report;
                let rows =
                    &report.rows[..self.row_limit.unwrap_or(usize::MAX).min(report.rows.len())];
                let pages = if self.row_limit.is_some() {
                    &[][..]
                } else {
                    report.pages.as_slice()
                };
                ReportView {
                    schema: report.schema,
                    traced: report.traced,
                    private_before: report.private_before,
                    private_before_pages: self
                        .row_limit
                        .is_none()
                        .then_some(measurement.private_before_pages.as_slice()),
                    total_pages: measurement.total_pages,
                    private_after: report.private_after,
                    grown: report.grown,
                    named: report.named,
                    unnamed: report.unnamed,
                    shrunk: report.shrunk,
                    lost: report.lost,
                    complete: measurement.complete,
                    missing: measurement.missing,
                    owners_seen: measurement.owners_seen.as_deref(),
                    origin: measurement.origin.map(Origin::name),
                    versus_fork_reason: measurement.versus_fork_reason,
                    rows: Records {
                        items: rows,
                        include_paths: self.row_limit.is_none() || output.include_paths,
                    },
                    pages: Records {
                        items: pages,
                        include_paths: self.row_limit.is_none() || output.include_paths,
                    },
                    rows_total: measurement.rows_total,
                    pages_total: report.grown as usize,
                    truncated: rows.len() < measurement.rows_total
                        || (pages.len() as u64) < report.grown,
                }
            })
            .collect();
        let cleanups = match output.cleanup.as_slice() {
            [] => None,
            [entry] => Some(json!(entry)),
            entries => Some(json!({
                "verified": entries.iter().all(|entry| entry.verified),
                "runs": entries,
            })),
        };
        let errors = (!output.issues.is_empty()).then(|| json!(output.issues));
        let sanitize = |mut value: Value| {
            if self.terminal {
                sanitize_json(&mut value);
            }
            value
        };
        Document {
            exit_code: output.code,
            settle_seconds: output.settle_seconds,
            report: if reports.len() == 1 {
                reports.pop()
            } else {
                None
            },
            reports,
            comparison: output.comparison.as_ref().map(|compared| {
                let last = *compared.idle_times.last().unwrap();
                ComparisonView {
                    comparison: &compared.comparison,
                    samples: &compared.samples,
                    idle_after_samples: &compared.samples[3],
                    idle_after_sample_seconds: compared
                        .idle_after_times
                        .iter()
                        .map(Duration::as_secs_f64)
                        .collect(),
                    idle_seconds: if last.subsec_nanos() == 0 {
                        json!(last.as_secs())
                    } else {
                        json!(last.as_secs_f64())
                    },
                    idle_sample_seconds: compared
                        .idle_times
                        .iter()
                        .map(|time| time.as_secs_f64())
                        .collect(),
                }
            }),
            known_limits: output.known_limits().collect(),
            checks: &output.checks,
            cleanup: cleanups.map(sanitize),
            errors: errors.map(sanitize),
            unfinished_runs: output.unfinished_runs.as_deref(),
        }
        .serialize(serializer)
    }
}

fn sanitize_json(value: &mut Value) {
    match value {
        Value::String(text) => *text = safe(text),
        Value::Array(items) => items.iter_mut().for_each(sanitize_json),
        Value::Object(items) => items.values_mut().for_each(sanitize_json),
        _ => {}
    }
}

fn basename(path: &str) -> &str {
    path.trim_end_matches('/')
        .rsplit('/')
        .next()
        .unwrap_or_default()
}

fn report_text(
    text: &mut String,
    measurement: &Measurement,
    row_limit: Option<usize>,
    color: bool,
    include_paths: bool,
) {
    let report = &measurement.report;
    writeln!(
        text,
        "Private pages: {} before the trace | {} after | {} grown | {} shrunk",
        report.private_before, report.private_after, report.grown, report.shrunk
    )
    .unwrap();
    writeln!(
        text,
        "Writers: {} named | {} unnamed | {} faults lost",
        report.named, report.unnamed, report.lost
    )
    .unwrap();
    writeln!(
        text,
        "Byte changes are against a fresh fork of the same point."
    )
    .unwrap();
    if color {
        text.push_str("\x1b[1m");
    }
    write!(
        text,
        "{:>8}  {:<37}  {:<36}  Versus fork",
        "Pages", "Owner", "First writer"
    )
    .unwrap();
    if color {
        text.push_str("\x1b[0m");
    }
    text.push('\n');
    let limit = row_limit
        .unwrap_or(report.rows.len())
        .min(report.rows.len());
    for row in &report.rows[..limit] {
        let owner = match &row.attribution.owner {
            Owner::Process {
                comm,
                kind,
                map,
                shared_by,
            } => {
                let map = if include_paths {
                    map.as_str()
                } else {
                    basename(map)
                };
                format!("{comm} {} ({shared_by}) {map}", enum_name(kind))
            }
            Owner::Label(label) => enum_name(label),
        };
        let owner = if !row.attribution.owner_complete
            && matches!(row.attribution.owner, Owner::Process { .. })
        {
            format!("[partial] {owner}")
        } else {
            owner
        };
        let writer = &row.attribution.writer;
        let map = writer.map.as_deref().unwrap_or("unknown");
        let map = if include_paths { map } else { basename(map) };
        let name = writer.sym.as_deref().map_or_else(
            || {
                writer
                    .off
                    .map_or_else(|| map.to_owned(), |off| format!("{map}+0x{off:x}"))
            },
            str::to_owned,
        );
        let suffix = if writer.sym.is_some() && writer.resolution == RipMatch::Other {
            " (other process)"
        } else {
            ""
        };
        let writer = match writer.space {
            Space::Kernel if name.starts_with("clear_page") => {
                format!("kernel, clearing a page ({name})")
            }
            Space::Kernel if name.starts_with("copy_page") || name.starts_with("copy_user") => {
                format!("kernel, copying a page ({name})")
            }
            Space::Unknown => "unknown".into(),
            space => format!("{} {name}", enum_name(space)),
        };
        writeln!(
            text,
            "{:>8}  {}  {}  {}",
            row.pages,
            column(&owner, 37, ""),
            column(&writer, 36, suffix),
            enum_name(row.attribution.change)
        )
        .unwrap();
    }
    if row_limit.is_some() && (limit < measurement.rows_total || report.grown > 0) {
        writeln!(
            text,
            "Truncated: showing {limit} of {} rows. {} per-page records omitted.",
            measurement.rows_total, report.grown
        )
        .unwrap();
    }
}

fn enum_name(value: impl Serialize) -> String {
    serde_json::to_value(value)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| "unknown".into())
}

pub fn write_escaped_json(
    output: impl io::Write,
    value: &impl Serialize,
) -> serde_json::Result<()> {
    value.serialize(&mut serde_json::Serializer::with_formatter(
        output,
        EscapedJson { script: false },
    ))
}

pub fn write_script_json(output: impl io::Write, value: &impl Serialize) -> serde_json::Result<()> {
    value.serialize(&mut serde_json::Serializer::with_formatter(
        output,
        EscapedJson { script: true },
    ))
}

struct EscapedJson {
    script: bool,
}

impl serde_json::ser::Formatter for EscapedJson {
    fn write_string_fragment<W: ?Sized + io::Write>(
        &mut self,
        writer: &mut W,
        fragment: &str,
    ) -> io::Result<()> {
        let mut start = 0;
        for (offset, c) in fragment
            .char_indices()
            .filter(|&(_, c)| unsafe_text(c) || (self.script && matches!(c, '<' | '>' | '&')))
        {
            writer.write_all(&fragment.as_bytes()[start..offset])?;
            for unit in c.encode_utf16(&mut [0; 2]) {
                write!(writer, "\\u{unit:04x}")?;
            }
            start = offset + c.len_utf8();
        }
        writer.write_all(&fragment.as_bytes()[start..])
    }
}

fn unsafe_text(c: char) -> bool {
    c.is_control()
        || matches!(c, '\u{061c}' | '\u{200b}'..='\u{200f}' | '\u{2028}'..='\u{202e}' | '\u{2060}'..='\u{206f}' | '\u{feff}')
}

pub fn safe(text: &str) -> String {
    let mut safe = String::with_capacity(text.len());
    for c in text.chars() {
        if unsafe_text(c) {
            write!(safe, "\\u{{{:04x}}}", c as u32).unwrap();
        } else {
            safe.push(c);
        }
    }
    safe
}

fn column(text: &str, width: usize, suffix: &str) -> String {
    let mut text = safe(text);
    let room = width - suffix.width();
    if text.width() > room {
        let mut cells = 0;
        let end = text
            .char_indices()
            .find(|&(_, c)| {
                cells += c.width().unwrap_or(0);
                cells >= room
            })
            .map_or(text.len(), |(index, _)| index);
        text.truncate(end);
        text.push('…');
    }
    text.push_str(suffix);
    text.push_str(&" ".repeat(width.saturating_sub(text.width())));
    text
}
