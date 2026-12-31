use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{BufRead, BufReader, BufWriter, Read, Write},
    path::{Path, PathBuf},
};

use clap::Args;
use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};
use untwin_core::{ReportChange, Space};

use crate::{
    backend::{Failure, Result},
    render::write_script_json,
};

const TEMPLATE: &str = include_str!("page.html");
const UNNAMED: &str = "function name unknown";
const TRACE_SCHEMA: u64 = 1;

#[derive(Args)]
pub struct PageArgs {
    /// Before trace JSON or JSON Lines file.
    #[arg(long, value_name = "FILE")]
    before: PathBuf,
    /// After trace JSON or JSON Lines file.
    #[arg(long, value_name = "FILE")]
    after: PathBuf,
    /// Optional comparison JSON file.
    #[arg(long, value_name = "FILE")]
    compare: Option<PathBuf>,
    /// Report heading.
    #[arg(long)]
    title: Option<String>,
    /// Label for the before map.
    #[arg(long, default_value = "Before")]
    before_label: String,
    /// Label for the after map.
    #[arg(long, default_value = "After")]
    after_label: String,
    /// Highlight a function or cause from the selected before run.
    #[arg(long, value_name = "FUNCTION")]
    highlight: Option<String>,
}

#[derive(Deserialize)]
struct Trace {
    schema: u64,
    #[serde(default)]
    exit_code: u8,
    traced: Option<bool>,
    complete: bool,
    lost: u64,
    shrunk: u64,
    truncated: bool,
    command: Option<String>,
    total_pages: u64,
    private_before: u64,
    private_before_pages: Vec<PrivateRange>,
    grown: u64,
    pages_total: Option<u64>,
    pages: Vec<TracePage>,
}

#[derive(Deserialize)]
struct PrivateRange {
    first: u64,
    count: u64,
}

#[derive(Deserialize)]
struct TracePage {
    pfn: u64,
    writer: PageWriter,
    #[serde(rename = "versus_fork", alias = "change")]
    change: ReportChange,
}

#[derive(Deserialize)]
struct PageWriter {
    space: Option<Space>,
    sym: Option<String>,
}

#[derive(Deserialize)]
struct ComparisonDocument {
    #[serde(default)]
    exit_code: u8,
    comparison: Option<Map<String, Value>>,
    samples: Option<Vec<Vec<u64>>>,
}

struct Comparison {
    data: Map<String, Value>,
    medians: [f64; 2],
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
enum CauseKind {
    Program,
    Kernel,
    Unnamed,
}

#[derive(Default, Serialize)]
struct Counts {
    pages: u64,
    same_bytes: u64,
}

#[derive(Serialize)]
struct Cause {
    kind: CauseKind,
    name: String,
    #[serde(flatten)]
    counts: Counts,
}

#[derive(Serialize)]
struct Arm<'a> {
    label: &'a str,
    #[serde(flatten)]
    trace: &'a MappedTrace,
    runs: usize,
}

#[derive(Serialize)]
struct MappedTrace {
    command: Option<String>,
    total_pages: u64,
    private_before: u64,
    grown: u64,
    run: usize,
    map: Vec<(usize, u64)>,
    causes: Vec<Cause>,
}

#[derive(Serialize)]
struct Highlight<'a> {
    kind: CauseKind,
    name: &'a str,
}

#[derive(Serialize)]
struct PageData<'a> {
    title: Option<&'a str>,
    before: Arm<'a>,
    after: Arm<'a>,
    highlight: Highlight<'a>,
    compare: Option<Map<String, Value>>,
}

pub fn write(args: PageArgs, output: impl Write) -> Result<()> {
    let before = read_traces(&args.before, "before", None)?;
    let after = read_traces(&args.after, "after", Some(before[0].total_pages))?;
    let compare = args.compare.as_deref().map(read_comparison).transpose()?;
    let (before_median, after_median) = compare.as_ref().map_or((None, None), |comparison| {
        (Some(comparison.medians[0]), Some(comparison.medians[1]))
    });
    let b = representative(&before, before_median);
    let a = representative(&after, after_median);
    let data = PageData {
        title: args.title.as_deref(),
        before: Arm {
            label: &args.before_label,
            trace: b,
            runs: before.len(),
        },
        after: Arm {
            label: &args.after_label,
            trace: a,
            runs: after.len(),
        },
        highlight: highlight(b, args.highlight.as_deref())?,
        compare: compare.map(|comparison| comparison.data),
    };

    let (start, end) = TEMPLATE
        .split_once("/*DATA*/null")
        .expect("page data marker");
    let mut output = BufWriter::new(output);
    output
        .write_all(start.as_bytes())
        .and_then(|()| write_script_json(&mut output, &data).map_err(std::io::Error::from))
        .and_then(|()| output.write_all(end.as_bytes()))
        .and_then(|()| output.flush())
        .map_err(|error| failure(1, format!("standard output could not be written: {error}")))
}

fn failure(code: u8, why: impl Into<String>) -> Failure {
    Failure::new(code, "Cannot build the page", why, "untwin page --help")
}

fn open(path: &Path, role: &str) -> Result<BufReader<File>> {
    File::open(path).map(BufReader::new).map_err(|error| {
        failure(
            1,
            format!("cannot read the {role} file {:?}: {error}", path),
        )
    })
}

fn read_traces(path: &Path, role: &str, mut total: Option<u64>) -> Result<Vec<MappedTrace>> {
    let mut input = open(path, role)?;
    let mut traces = Vec::new();
    let mut line = String::new();
    loop {
        let run = traces.len() + 1;
        let error = |code, reason| failure(code, format!("{role} run {run} in {path:?}: {reason}"));
        let read_error = |err: std::io::Error| error(1, err.to_string());
        line.clear();
        if input.read_line(&mut line).map_err(read_error)? == 0 {
            break;
        }
        if line.trim().is_empty() {
            continue;
        }
        let mut document = serde_json::from_str::<Trace>(&line);
        // A single JSON document may be formatted across several lines.
        if run == 1 && document.as_ref().is_err_and(serde_json::Error::is_eof) {
            input.read_to_string(&mut line).map_err(read_error)?;
            document = serde_json::from_str(&line);
        }
        let trace = document.map_err(|err| {
            let (code, why) = trace_parse_error(&line, err);
            error(code, why)
        })?;
        trace.validate(total).map_err(|why| error(4, why))?;
        if trace.exit_code != 0 {
            let (code, why) = trace_exit_error(trace.exit_code);
            return Err(error(code, why));
        }
        total = Some(trace.total_pages);
        traces.push(trace.map(run).map_err(|why| error(4, why))?);
    }
    if traces.is_empty() {
        return Err(failure(
            4,
            format!("the {role} file {path:?} has no trace runs"),
        ));
    }
    Ok(traces)
}

fn trace_parse_error(document: &str, err: serde_json::Error) -> (u8, String) {
    if !err.is_data() {
        return (1, err.to_string());
    }

    #[derive(Deserialize)]
    struct Header {
        schema: Option<u64>,
        exit_code: Option<u8>,
    }
    // A failed trace can have only an exit status, and another schema may omit our fields.
    if let Ok(header) = serde_json::from_str::<Header>(document) {
        if let Some(schema) = header.schema
            && schema != TRACE_SCHEMA
        {
            return (4, schema_error(schema));
        }
        if let (None, Some(code)) = (header.schema, header.exit_code)
            && code != 0
        {
            return trace_exit_error(code);
        }
    }
    (4, err.to_string())
}

fn schema_error(schema: u64) -> String {
    format!("unsupported trace schema {schema} (expected {TRACE_SCHEMA})")
}

fn trace_exit_error(code: u8) -> (u8, String) {
    (
        if code == 4 { 4 } else { 1 },
        format!("trace reported exit code {code}"),
    )
}

fn read_comparison(path: &Path) -> Result<Comparison> {
    let error = |code, reason| failure(code, format!("compare file {path:?}: {reason}"));
    let input: ComparisonDocument = serde_json::from_reader(open(path, "compare")?)
        .map_err(|err| error(if err.is_data() { 4 } else { 1 }, err.to_string()))?;
    if input.exit_code != 0 {
        return Err(error(
            if input.exit_code == 4 { 4 } else { 1 },
            format!("compare reported exit code {}", input.exit_code),
        ));
    }
    let invalid = |why: &str| error(4, why.to_owned());
    let mut data = input
        .comparison
        .ok_or_else(|| invalid("comparison is missing"))?;
    let samples = input
        .samples
        .ok_or_else(|| invalid("comparison samples are missing"))?;
    if !matches!(samples.len(), 3 | 4) {
        return Err(invalid(
            "the comparison must have three or four sample arms",
        ));
    }
    let repeat = samples[0].len();
    if repeat == 0 || samples.iter().any(|arm| arm.len() != repeat) {
        return Err(invalid(
            "the comparison arms must have the same nonzero sample count",
        ));
    }
    let median = |arm: &str| {
        data.get(arm)
            .and_then(|summary| summary.get("median"))
            .and_then(nonnegative)
            .ok_or_else(|| error(4, format!("the {arm} median is missing or invalid")))
    };
    let medians = [median("before")?, median("after")?];
    for key in ["caused_before", "caused_after"] {
        if data.get(key).and_then(nonnegative).is_none() {
            return Err(error(4, format!("{key} is missing or invalid")));
        }
    }
    data.insert("repeat".into(), repeat.into());
    Ok(Comparison { data, medians })
}

fn nonnegative(value: &Value) -> Option<f64> {
    value.as_f64().filter(|n| n.is_finite() && *n >= 0.0)
}

impl Trace {
    fn validate(&self, total: Option<u64>) -> std::result::Result<(), String> {
        if self.schema != TRACE_SCHEMA {
            return Err(schema_error(self.schema));
        }
        if self.traced == Some(false) {
            return Err("the measurement was not traced".into());
        }
        if self.lost != 0 {
            return Err(format!("lost is {} (expected 0)", self.lost));
        }
        if self.shrunk != 0 {
            return Err(format!("shrunk is {} (expected 0)", self.shrunk));
        }
        if self.truncated {
            return Err("the page records are truncated".into());
        }
        if !self.complete {
            return Err("complete is false".into());
        }
        if let Some(expected) = total
            && self.total_pages != expected
        {
            return Err(format!(
                "total_pages is {} (expected {expected} from before run 1)",
                self.total_pages
            ));
        }
        if self.pages.len() as u64 != self.grown
            || self.pages_total.is_some_and(|n| n != self.grown)
        {
            return Err(format!("page count does not match grown ({})", self.grown));
        }
        Ok(())
    }

    fn map(self, run: usize) -> std::result::Result<MappedTrace, String> {
        let mut by_writer = BTreeMap::<_, Counts>::new();
        for page in &self.pages {
            let counts = by_writer.entry(page.writer.cause()).or_default();
            counts.pages += 1;
            counts.same_bytes += u64::from(page.change == ReportChange::Same);
        }
        let mut by_writer: Vec<_> = by_writer.into_iter().collect();
        by_writer.sort_unstable_by(|((a_kind, a_name), a), ((b_kind, b_name), b)| {
            b.pages
                .cmp(&a.pages)
                .then_with(|| a_name.cmp(b_name))
                .then_with(|| a_kind.cmp(b_kind))
        });

        let mut tags = BTreeMap::new();
        let mut causes = Vec::with_capacity(by_writer.len());
        for ((kind, name), counts) in by_writer {
            tags.insert((kind, name), causes.len() + 2);
            causes.push(Cause {
                kind,
                name: name.to_owned(),
                counts,
            });
        }

        let mut ranges = Vec::with_capacity(self.private_before_pages.len() + self.pages.len());
        for range in self.private_before_pages {
            let end = range
                .first
                .checked_add(range.count)
                .filter(|&end| range.count != 0 && end <= self.total_pages)
                .ok_or_else(|| {
                    format!(
                        "private-before range at page {} is invalid or out of bounds",
                        range.first
                    )
                })?;
            ranges.push((range.first, end, 1));
        }
        for page in &self.pages {
            if page.pfn >= self.total_pages {
                return Err(format!("grown page {} is out of bounds", page.pfn));
            }
            ranges.push((page.pfn, page.pfn + 1, tags[&page.writer.cause()]));
        }
        ranges.sort_unstable();

        let mut map = Vec::new();
        let mut cursor = 0;
        for (start, end, tag) in ranges {
            if start < cursor {
                return Err(format!(
                    "page {start} has overlapping private-before or grown records"
                ));
            }
            push_segment(&mut map, 0, start - cursor);
            push_segment(&mut map, tag, end - start);
            cursor = end;
        }
        push_segment(&mut map, 0, self.total_pages - cursor);

        let sum_tag = |tag| {
            map.iter()
                .filter(|&&(t, _)| t == tag)
                .map(|&(_, n)| n)
                .sum::<u64>()
        };
        if map.iter().map(|&(_, n)| n).sum::<u64>() != self.total_pages {
            return Err("map count does not match total_pages".into());
        }
        if sum_tag(1) != self.private_before {
            return Err(format!(
                "map count for private-before pages is {} (expected {})",
                sum_tag(1),
                self.private_before
            ));
        }
        if causes.iter().map(|c| c.counts.pages).sum::<u64>() != self.grown {
            return Err("cause counts do not match grown".into());
        }
        Ok(MappedTrace {
            command: self.command,
            total_pages: self.total_pages,
            private_before: self.private_before,
            grown: self.grown,
            run,
            map,
            causes,
        })
    }
}

impl PageWriter {
    fn cause(&self) -> (CauseKind, &str) {
        let Some(name) = self.sym.as_deref() else {
            return (CauseKind::Unnamed, UNNAMED);
        };
        if self.space == Some(Space::Kernel) {
            let group = if name.starts_with("clear_page") {
                "kernel clearing a page"
            } else if name.starts_with("copy_mc") {
                "kernel copying a page"
            } else {
                "other kernel code"
            };
            (CauseKind::Kernel, group)
        } else {
            (
                CauseKind::Program,
                name.split_once(".lto_priv").map_or(name, |(base, _)| base),
            )
        }
    }
}

fn push_segment(map: &mut Vec<(usize, u64)>, tag: usize, count: u64) {
    if count == 0 {
        return;
    }
    if let Some((last_tag, last_count)) = map.last_mut()
        && *last_tag == tag
    {
        *last_count += count;
    } else {
        map.push((tag, count));
    }
}

fn representative(traces: &[MappedTrace], median: Option<f64>) -> &MappedTrace {
    let median = median.unwrap_or_else(|| {
        let mut grown: Vec<_> = traces.iter().map(|trace| trace.grown).collect();
        grown.sort_unstable();
        (grown[(grown.len() - 1) / 2] as f64 + grown[grown.len() / 2] as f64) / 2.0
    });
    traces
        .iter()
        .min_by(|a, b| {
            ((a.grown as f64 - median).abs()).total_cmp(&(b.grown as f64 - median).abs())
        })
        .expect("at least one trace was read")
}

fn highlight<'a>(trace: &'a MappedTrace, requested: Option<&str>) -> Result<Highlight<'a>> {
    let causes = &trace.causes;
    let cause = if let Some(name) = requested {
        let found = causes.iter().find(|cause| cause.name == name);
        if found.is_none() {
            let mut seen = BTreeSet::new();
            let names: Vec<_> = causes
                .iter()
                .filter(|c| seen.insert(&c.name))
                .take(5)
                .map(|c| format!("{:?}", c.name))
                .collect();
            let available = if names.is_empty() {
                "No causes were recorded".into()
            } else {
                format!("Available causes are {}", names.join(", "))
            };
            return Err(Failure::new(
                2,
                "Invalid arguments",
                format!(
                    "--highlight {name:?} is absent from before run {}. {available}",
                    trace.run
                ),
                "untwin page --help",
            ));
        }
        found
    } else {
        causes
            .iter()
            .find(|cause| cause.kind == CauseKind::Program)
            .or_else(|| causes.first())
    };
    Ok(cause.map_or(
        Highlight {
            kind: CauseKind::Unnamed,
            name: "no function selected",
        },
        |cause| Highlight {
            kind: cause.kind,
            name: &cause.name,
        },
    ))
}
