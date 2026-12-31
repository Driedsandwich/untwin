#![forbid(unsafe_code)]

use std::{
    borrow::Borrow,
    collections::{BTreeMap, BTreeSet},
    ops::Deref,
    sync::Arc,
};

use serde::{Deserialize, Serialize};

pub const PAGE: usize = 4096;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Run {
    pub first: u64,
    pub count: u64,
}

pub fn runs_from_bytes(raw: &[(u64, u64)]) -> Result<Vec<Run>, CoreError> {
    let page_size = PAGE as u64;
    let mut ranges = raw.to_vec();
    ranges.sort_unstable();
    let mut runs: Vec<Run> = Vec::new();

    for (offset, size) in ranges {
        if !offset.is_multiple_of(page_size) || !size.is_multiple_of(page_size) || size == 0 {
            return Err(CoreError::InvalidRun);
        }
        offset.checked_add(size).ok_or(CoreError::InvalidRun)?;
        let first = offset / page_size;
        let count = size / page_size;
        if let Some(last) = runs.last_mut() {
            let end = last.first + last.count;
            if first < end {
                return Err(CoreError::InvalidRun);
            }
            if first == end {
                last.count += count;
                continue;
            }
        }
        runs.push(Run { first, count });
    }
    Ok(runs)
}

pub fn pages(runs: &[Run]) -> impl Iterator<Item = u64> {
    runs.iter()
        .flat_map(|run| (0..run.count).map_while(|offset| run.first.checked_add(offset)))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Change {
    Same,
    Zeroed,
    Counter,
    FewWords,
    Rewritten,
}

pub fn classify(base: &[u8; PAGE], now: &[u8; PAGE]) -> Change {
    if base == now {
        return Change::Same;
    }
    if now.iter().all(|&byte| byte == 0) {
        return Change::Zeroed;
    }

    let mut changed_words = 0;
    let mut counter = true;
    for (old, new) in base.as_chunks::<8>().0.iter().zip(now.as_chunks::<8>().0) {
        if old != new {
            let old = u64::from_le_bytes(*old);
            let new = u64::from_le_bytes(*new);
            changed_words += 1;
            counter &= (1..(1 << 32)).contains(&old) && new.abs_diff(old) <= 4096;
            if changed_words > 8 && !counter {
                return Change::Rewritten;
            }
        }
    }
    if counter {
        Change::Counter
    } else {
        Change::FewWords
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Fault {
    pub tgid: u32,
    pub pfn: u64,
    pub rip: u64,
    pub first_ns: u64,
    pub hits: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Chosen {
    pub tgid: u32,
    pub named: u64,
    pub outside: u64,
}

pub fn choose_vmm(
    grown: &BTreeSet<u64>,
    held_after: &BTreeSet<u64>,
    faults: &[Fault],
) -> Result<Chosen, CoreError> {
    if grown.is_empty() {
        return Err(CoreError::NothingGrew);
    }
    choose_from_sorted_faults(grown, held_after, &sorted_faults(faults))
}

fn sorted_faults(faults: &[Fault]) -> Vec<&Fault> {
    let mut faults: Vec<_> = faults.iter().collect();
    // Count each PFN only once per VMM and retain its earliest known write.
    faults.sort_unstable_by_key(|fault| (fault.tgid, fault.pfn, fault.first_ns, fault.rip));
    faults.dedup_by_key(|fault| (fault.tgid, fault.pfn));
    faults
}

fn choose_from_sorted_faults(
    grown: &BTreeSet<u64>,
    held_after: &BTreeSet<u64>,
    faults: &[&Fault],
) -> Result<Chosen, CoreError> {
    let mut best: Option<Chosen> = None;
    let mut runner_up = 0;
    for group in faults.chunk_by(|left, right| left.tgid == right.tgid) {
        let Some(first) = group.first() else {
            continue;
        };
        let mut named = 0;
        let mut outside = 0;
        for fault in group {
            named += u64::from(grown.contains(&fault.pfn));
            outside += u64::from(!held_after.contains(&fault.pfn));
        }
        // The outside share is at most 5% iff 19 * outside <= named.
        if named == 0 || outside > named / 19 {
            continue;
        }
        let candidate = Chosen {
            tgid: first.tgid,
            named,
            outside,
        };
        if let Some(previous) = best {
            if named <= previous.named {
                runner_up = runner_up.max(named);
                continue;
            }
            runner_up = previous.named;
        }
        best = Some(candidate);
    }
    let best = best.ok_or(CoreError::NoVmm)?;
    if runner_up > best.named / 2 {
        return Err(CoreError::AmbiguousVmm);
    }
    Ok(best)
}

/// Parsed JSON Lines witness, indexed by PID, PFN, and `(rip, pfn)` respectively.
/// The wire format has no aggregate object. A `hello` line carries `v: 1` and
/// `kernel`; `proc`, `page`, and `rip` lines carry the corresponding record
/// fields below and a `t` tag. The last `end` line carries `pages`, `rips`, and
/// `skipped_procs`. Serde on record types describes the fields beside `t`.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Witness {
    pub kernel: String,
    pub procs: BTreeMap<u32, WitnessProc>,
    pub pages: BTreeMap<u64, WitnessPage>,
    pub rips: BTreeMap<(u64, u64), WitnessRip>,
    pub skipped_procs: u64,
}

/// A `proc` record has `pid`, `ppid`, `comm`, and `exe`. Optional fields can
/// represent absent parent and executable metadata in prototype recordings.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessProc {
    pub pid: u32,
    pub ppid: Option<u32>,
    pub comm: String,
    pub exe: Option<String>,
}

/// A `page` record has `pfn`, `flags`, `owners`, and `owners_total`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessPage {
    pub pfn: u64,
    pub flags: u64,
    pub owners: Vec<WitnessOwner>,
    pub owners_total: u64,
}

/// Each owner is an object with `pid`, byte address `va`, `map`, and `kind`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessOwner {
    pub pid: u32,
    pub va: u64,
    pub map: String,
    pub kind: Kind,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Anon,
    Heap,
    Stack,
    File,
    Other,
}

/// A `rip` record carries `rip`, `pfn`, `space`, `sym`, and `match`. Optional
/// `pid`, `map`, `off`, and `sym_off` may be omitted. An unknown `sym` is null.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct WitnessRip {
    pub rip: u64,
    pub pfn: u64,
    pub space: Space,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<u32>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub map: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub off: Option<u64>,
    pub sym: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sym_off: Option<u64>,
    #[serde(rename = "match")]
    pub resolution: RipMatch,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Space {
    User,
    Kernel,
    Unknown,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RipMatch {
    Owner,
    Other,
    Ambiguous,
    None,
    Kernel,
    Unknown,
}

#[derive(Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
enum WitnessLine {
    Hello {
        v: u64,
        kernel: String,
    },
    Proc(WitnessProc),
    Page {
        #[serde(flatten)]
        page: WitnessPage,
        #[serde(default = "flags_readable_default")]
        flags_readable: bool,
    },
    Rip(WitnessRip),
    End {
        pages: u64,
        rips: u64,
        skipped_procs: u64,
        #[serde(default)]
        hidden_pfns: u64,
        #[serde(default)]
        unreadable_kpageflags: u64,
    },
}

fn flags_readable_default() -> bool {
    true
}

#[derive(Clone, Copy, Debug, Default, Serialize)]
pub struct MissingFacts {
    pub skipped_procs: u64,
    pub hidden_pfns: u64,
    pub unreadable_kpageflags: u64,
}

impl MissingFacts {
    pub fn any(self) -> bool {
        self.skipped_procs != 0 || self.hidden_pfns != 0 || self.unreadable_kpageflags != 0
    }
}

pub struct WitnessBatch {
    pub witness: Witness,
    pub missing: MissingFacts,
    unreadable: BTreeSet<u64>,
}

pub fn parse_witness(lines: &str) -> Result<Witness, CoreError> {
    Ok(parse_witness_batch(lines)?.witness)
}

pub fn parse_witness_batch(lines: &str) -> Result<WitnessBatch, CoreError> {
    let mut records = lines.lines().map(serde_json::from_str::<WitnessLine>);
    let Some(Ok(WitnessLine::Hello { v, kernel })) = records.next() else {
        return Err(CoreError::InvalidWitness);
    };
    if v != 1 {
        return Err(CoreError::UnsupportedWitnessVersion);
    }
    let mut witness = Witness {
        kernel,
        procs: BTreeMap::new(),
        pages: BTreeMap::new(),
        rips: BTreeMap::new(),
        skipped_procs: 0,
    };

    let mut unreadable = BTreeSet::new();
    while let Some(record) = records.next() {
        let duplicate = match record.map_err(|_| CoreError::InvalidWitness)? {
            WitnessLine::Hello { .. } => return Err(CoreError::InvalidWitness),
            WitnessLine::Proc(proc) => witness.procs.insert(proc.pid, proc).is_some(),
            WitnessLine::Page {
                page,
                flags_readable,
            } => {
                if !flags_readable {
                    unreadable.insert(page.pfn);
                }
                witness.pages.insert(page.pfn, page).is_some()
            }
            WitnessLine::Rip(rip) => witness.rips.insert((rip.rip, rip.pfn), rip).is_some(),
            WitnessLine::End {
                pages,
                rips,
                skipped_procs,
                hidden_pfns,
                unreadable_kpageflags,
            } => {
                if pages != witness.pages.len() as u64
                    || rips != witness.rips.len() as u64
                    || unreadable_kpageflags != unreadable.len() as u64
                    || records.next().is_some()
                {
                    return Err(CoreError::InvalidWitness);
                }
                witness.skipped_procs = skipped_procs;
                return Ok(WitnessBatch {
                    witness,
                    missing: MissingFacts {
                        skipped_procs,
                        hidden_pfns,
                        unreadable_kpageflags,
                    },
                    unreadable,
                });
            }
        };
        if duplicate {
            return Err(CoreError::InvalidWitness);
        }
    }
    Err(CoreError::InvalidWitness)
}

pub struct Input<'a> {
    pub before: &'a [Run],
    pub after: &'a [Run],
    pub changes: &'a BTreeMap<u64, Change>,
    pub faults: &'a [Fault],
    pub lost: u64,
    pub witness: &'a Witness,
}

/// Serde object with `schema: 1`, snapshot and attribution totals, and the
/// `rows` and `pages` arrays. Each page carries the same key as its row.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Report {
    pub schema: u32,
    pub traced: bool,
    pub private_before: u64,
    pub private_after: u64,
    pub grown: u64,
    pub named: u64,
    pub unnamed: u64,
    pub shrunk: u64,
    pub lost: u64,
    pub rows: Vec<Row>,
    pub pages: Vec<ReportedPage>,
}

/// A row has a `pages` count beside the flattened attribution fields.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Row {
    pub pages: u64,
    #[serde(flatten)]
    pub attribution: Attribution,
}

/// A page has its `pfn` beside the flattened attribution fields. Its writer
/// also carries the recorded instruction address and any symbol offset.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "PageRecord", into = "PageRecord")]
pub struct ReportedPage {
    pub pfn: u64,
    pub attribution: Attribution,
    pub rip: Option<u64>,
    pub sym_off: Option<u64>,
}

#[derive(Serialize, Deserialize)]
struct PageRecord {
    pfn: u64,
    #[serde(flatten)]
    attribution: Attribution<PageWriter>,
}

#[derive(Serialize, Deserialize)]
struct PageWriter {
    #[serde(flatten)]
    writer: Writer,
    #[serde(default, skip_serializing_if = "Option::is_none", with = "hex_rip")]
    rip: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    sym_off: Option<u64>,
}

mod hex_rip {
    use serde::{Deserialize, Deserializer, Serializer, de::Error};

    pub fn serialize<S: Serializer>(rip: &Option<u64>, serializer: S) -> Result<S::Ok, S::Error> {
        match rip {
            Some(rip) => serializer.collect_str(&format_args!("{rip:#x}")),
            None => serializer.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Option<u64>, D::Error> {
        Option::<String>::deserialize(deserializer)?
            .map(|rip| {
                rip.strip_prefix("0x")
                    .and_then(|digits| u64::from_str_radix(digits, 16).ok())
                    .ok_or_else(|| D::Error::custom("invalid hexadecimal instruction address"))
            })
            .transpose()
    }
}

impl From<ReportedPage> for PageRecord {
    fn from(page: ReportedPage) -> Self {
        Self {
            pfn: page.pfn,
            attribution: page.attribution.map_writer(|writer| PageWriter {
                writer,
                rip: page.rip,
                sym_off: page.sym_off,
            }),
        }
    }
}

impl From<PageRecord> for ReportedPage {
    fn from(page: PageRecord) -> Self {
        Self {
            pfn: page.pfn,
            rip: page.attribution.writer.rip,
            sym_off: page.attribution.writer.sym_off,
            attribution: page.attribution.map_writer(|writer| writer.writer),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Attribution<W = Writer> {
    pub owner: Owner,
    /// False when the owner is unknown or additional mappings may have been missed.
    #[serde(default)]
    pub owner_complete: bool,
    pub writer: W,
    #[serde(rename = "versus_fork", alias = "change")]
    pub change: ReportChange,
}

impl<W> Attribution<W> {
    fn map_writer<T>(self, map: impl FnOnce(W) -> T) -> Attribution<T> {
        Attribution {
            owner: self.owner,
            owner_complete: self.owner_complete,
            writer: map(self.writer),
            change: self.change,
        }
    }
}

/// A process owner is an object. A kernel owner or missing owner is a string.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(untagged)]
pub enum Owner {
    Process {
        comm: ReportText,
        kind: Kind,
        map: ReportText,
        shared_by: u64,
    },
    Label(OwnerLabel),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum OwnerLabel {
    #[serde(rename = "kernel:free")]
    Free,
    #[serde(rename = "kernel:slab")]
    Slab,
    #[serde(rename = "kernel:pgtable")]
    Pgtable,
    #[serde(rename = "kernel:anon")]
    Anon,
    #[serde(rename = "kernel:pagecache")]
    Pagecache,
    #[serde(rename = "kernel:other")]
    Other,
    #[serde(rename = "unknown")]
    Unknown,
}

/// Serde object with `space`, `map`, `sym`, `off`, and `match`. Missing map,
/// symbol, and offset are null. An unknown space or match is `"unknown"`.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Writer {
    pub space: Space,
    pub map: Option<ReportText>,
    pub sym: Option<ReportText>,
    pub off: Option<u64>,
    #[serde(rename = "match")]
    pub resolution: RipMatch,
}

/// Serde string with the change name in snake case or `"unknown"`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReportChange {
    Same,
    Zeroed,
    Counter,
    FewWords,
    Rewritten,
    Unknown,
}

impl From<Change> for ReportChange {
    fn from(change: Change) -> Self {
        match change {
            Change::Same => Self::Same,
            Change::Zeroed => Self::Zeroed,
            Change::Counter => Self::Counter,
            Change::FewWords => Self::FewWords,
            Change::Rewritten => Self::Rewritten,
        }
    }
}

fn snapshot(runs: &[Run]) -> Result<BTreeSet<u64>, CoreError> {
    for run in runs {
        if run.count.saturating_sub(1) > u64::MAX - run.first {
            return Err(CoreError::InvalidRun);
        }
    }
    Ok(pages(runs).collect())
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ReportText(Arc<str>);

impl ReportText {
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl std::fmt::Display for ReportText {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.as_str())
    }
}

impl Borrow<str> for ReportText {
    fn borrow(&self) -> &str {
        self.as_str()
    }
}

impl Deref for ReportText {
    type Target = str;
    fn deref(&self) -> &str {
        self.as_str()
    }
}

#[derive(Default)]
struct Strings {
    items: BTreeSet<ReportText>,
    estimated_bytes: usize,
}

impl Strings {
    fn get(&mut self, value: &str) -> ReportText {
        if let Some(value) = self.items.get(value) {
            return value.clone();
        }
        let text = ReportText(Arc::from(value));
        self.estimated_bytes = self
            .estimated_bytes
            .saturating_add(value.len().saturating_add(64));
        self.items.insert(text.clone());
        text
    }
}

fn page_owner(
    witness: &Witness,
    pfn: u64,
    missing_mappings: bool,
    flags_unreadable: bool,
    strings: &mut Strings,
) -> (Owner, bool) {
    let Some(page) = witness.pages.get(&pfn) else {
        return (Owner::Label(OwnerLabel::Unknown), false);
    };
    if let Some(owner) = page
        .owners
        .iter()
        .min_by_key(|owner| (owner.pid, owner.va, owner.kind, owner.map.as_str()))
    {
        return (
            Owner::Process {
                comm: strings.get(
                    witness
                        .procs
                        .get(&owner.pid)
                        .map_or("unknown", |proc| &proc.comm),
                ),
                kind: owner.kind,
                map: strings.get(&owner.map),
                shared_by: page.owners_total,
            },
            !missing_mappings,
        );
    }
    if missing_mappings || flags_unreadable {
        return (Owner::Label(OwnerLabel::Unknown), false);
    }
    let flags = [
        (10, OwnerLabel::Free),
        (7, OwnerLabel::Slab),
        (26, OwnerLabel::Pgtable),
        (12, OwnerLabel::Anon),
        (5, OwnerLabel::Pagecache),
    ];
    let label = flags
        .into_iter()
        .find(|(bit, _)| page.flags & (1 << bit) != 0)
        .map_or(OwnerLabel::Other, |(_, label)| label);
    (Owner::Label(label), true)
}

fn page_writer(
    rip: Option<u64>,
    resolved: Option<&WitnessRip>,
    strings: &mut Strings,
) -> PageWriter {
    let writer = match resolved {
        Some(symbol) => Writer {
            space: symbol.space,
            map: symbol.map.as_deref().map(|value| strings.get(value)),
            sym: symbol.sym.as_deref().map(|value| strings.get(value)),
            off: symbol.off,
            resolution: symbol.resolution,
        },
        None => unknown_writer(),
    };
    PageWriter {
        writer,
        rip,
        sym_off: resolved.and_then(|symbol| symbol.sym_off),
    }
}

fn unknown_writer() -> Writer {
    Writer {
        space: Space::Unknown,
        map: None,
        sym: None,
        off: None,
        resolution: RipMatch::Unknown,
    }
}

/// Report facts selected from each independent witness invocation. A PID is
/// resolved only within the batch that supplied its page and RIP records.
#[derive(Default)]
pub struct ReportFacts {
    entries: BTreeMap<u64, ((Owner, bool), PageWriter)>,
    strings: Strings,
    pub missing: MissingFacts,
    pub affected_pages: u64,
}

impl ReportFacts {
    pub fn add_batch(&mut self, batch: WitnessBatch, first_rips: &BTreeMap<u64, u64>) {
        let missing = batch.missing;
        self.missing.skipped_procs = self
            .missing
            .skipped_procs
            .saturating_add(missing.skipped_procs);
        self.missing.hidden_pfns = self.missing.hidden_pfns.saturating_add(missing.hidden_pfns);
        self.missing.unreadable_kpageflags = self
            .missing
            .unreadable_kpageflags
            .saturating_add(missing.unreadable_kpageflags);
        let missing_mappings = missing.skipped_procs != 0 || missing.hidden_pfns != 0;
        for &pfn in batch.witness.pages.keys() {
            let owner = page_owner(
                &batch.witness,
                pfn,
                missing_mappings,
                batch.unreadable.contains(&pfn),
                &mut self.strings,
            );
            self.affected_pages += u64::from(!owner.1);
            let rip = first_rips.get(&pfn).copied();
            let resolved = rip.and_then(|rip| batch.witness.rips.get(&(rip, pfn)));
            let writer = page_writer(rip, resolved, &mut self.strings);
            self.entries.insert(pfn, (owner, writer));
        }
    }

    pub fn string_bytes(&self) -> usize {
        self.strings.estimated_bytes
    }
}

pub struct ResolvedInput<'a> {
    pub before: &'a [Run],
    pub after: &'a [Run],
    pub changes: &'a BTreeMap<u64, Change>,
    pub traced: bool,
    pub first_rips: &'a BTreeMap<u64, u64>,
    pub lost: u64,
    pub facts: ReportFacts,
}

/// Builds a live report with faults already bound to the subject before tracing.
pub fn explain_resolved(input: ResolvedInput<'_>) -> Result<Report, CoreError> {
    let before = snapshot(input.before)?;
    let after = snapshot(input.after)?;
    let mut entries = input.facts.entries;
    Ok(assemble(
        before,
        after,
        input.changes,
        input.traced,
        input.lost,
        |pfn| {
            entries.remove(&pfn).unwrap_or_else(|| {
                let writer = PageWriter {
                    writer: unknown_writer(),
                    rip: input.first_rips.get(&pfn).copied(),
                    sym_off: None,
                };
                ((Owner::Label(OwnerLabel::Unknown), false), writer)
            })
        },
    ))
}

/// Builds reports from legacy offline recordings that lack a preselected VMM.
pub fn explain(input: Input<'_>) -> Result<Report, CoreError> {
    let before = snapshot(input.before)?;
    let after = snapshot(input.after)?;
    let traced = !input.faults.is_empty() || input.lost > 0;
    let faults = if traced {
        let grown: BTreeSet<_> = after.difference(&before).copied().collect();
        if grown.is_empty() {
            Vec::new()
        } else {
            let mut faults = sorted_faults(input.faults);
            let chosen = choose_from_sorted_faults(&grown, &after, &faults)?;
            faults.retain(|fault| fault.tgid == chosen.tgid);
            faults
        }
    } else {
        Vec::new()
    };
    let mut faults = faults.into_iter().peekable();
    let mut strings = Strings::default();
    Ok(assemble(
        before,
        after,
        input.changes,
        traced,
        input.lost,
        |pfn| {
            while faults.next_if(|fault| fault.pfn < pfn).is_some() {}
            let fault = faults.next_if(|fault| fault.pfn == pfn);
            let owner = page_owner(
                input.witness,
                pfn,
                input.witness.skipped_procs != 0,
                false,
                &mut strings,
            );
            let rip = fault.map(|fault| fault.rip);
            let resolved = rip.and_then(|rip| input.witness.rips.get(&(rip, pfn)));
            (owner, page_writer(rip, resolved, &mut strings))
        },
    ))
}

fn assemble(
    before: BTreeSet<u64>,
    after: BTreeSet<u64>,
    changes: &BTreeMap<u64, Change>,
    traced: bool,
    lost: u64,
    mut facts: impl FnMut(u64) -> ((Owner, bool), PageWriter),
) -> Report {
    let private_before = before.len() as u64;
    let private_after = after.len() as u64;
    let shrunk = before.difference(&after).count() as u64;
    let mut named = 0;
    let reported: Vec<_> = after
        .difference(&before)
        .map(|&pfn| {
            let (
                (owner, owner_complete),
                PageWriter {
                    writer,
                    rip,
                    sym_off,
                },
            ) = facts(pfn);
            named += u64::from(rip.is_some());
            ReportedPage {
                pfn,
                rip,
                sym_off,
                attribution: Attribution {
                    owner,
                    owner_complete,
                    writer,
                    change: changes
                        .get(&pfn)
                        .map_or(ReportChange::Unknown, |&change| change.into()),
                },
            }
        })
        .collect();
    let grown = reported.len() as u64;

    let mut counts = BTreeMap::new();
    for page in &reported {
        *counts.entry(&page.attribution).or_insert(0) += 1;
    }
    let mut rows: Vec<_> = counts
        .into_iter()
        .map(|(attribution, pages)| Row {
            pages,
            attribution: attribution.clone(),
        })
        .collect();
    rows.sort_unstable_by(|a, b| {
        b.pages
            .cmp(&a.pages)
            .then_with(|| a.attribution.cmp(&b.attribution))
    });
    Report {
        schema: 1,
        traced,
        private_before,
        private_after,
        grown,
        named,
        unnamed: grown - named,
        shrunk,
        lost,
        rows,
        pages: reported,
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Arm {
    pub name: String,
    pub grown: Vec<u64>,
}

/// Serde object with `idle`, `before`, and `after` summaries, plus
/// `caused_before`, `caused_after`, `below_idle`, `saved_pages`,
/// `saved_percent` (nullable), and `verdict`. `below_idle` indicates that
/// at least one workload arm's unfloored difference was negative.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct Comparison {
    pub idle: ArmSummary,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub idle_after: Option<ArmSummary>,
    pub before: ArmSummary,
    pub after: ArmSummary,
    pub caused_before: f64,
    pub caused_after: f64,
    pub below_idle: bool,
    pub saved_pages: f64,
    pub saved_percent: Option<f64>,
    pub verdict: Verdict,
}

/// Each arm summary is a serde object with `name`, `median`, `min`, and `max`.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ArmSummary {
    pub name: String,
    pub median: f64,
    pub min: u64,
    pub max: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Verdict {
    Better,
    Worse,
    NotShown,
}

fn summarize(arm: &Arm) -> Result<(ArmSummary, i128), CoreError> {
    let mut samples = arm.grown.clone();
    samples.sort_unstable();
    let min = *samples.first().ok_or(CoreError::EmptyArm)?;
    let max = *samples.last().ok_or(CoreError::EmptyArm)?;
    let lower = *samples
        .get((samples.len() - 1) / 2)
        .ok_or(CoreError::EmptyArm)?;
    let upper = *samples.get(samples.len() / 2).ok_or(CoreError::EmptyArm)?;
    // Twice the median is integral, preserving differences between large samples.
    let doubled_median = i128::from(lower) + i128::from(upper);
    Ok((
        ArmSummary {
            name: arm.name.clone(),
            median: doubled_median as f64 / 2.0,
            min,
            max,
        },
        doubled_median,
    ))
}

pub fn compare(idle: &Arm, before: &Arm, after: &Arm) -> Result<Comparison, CoreError> {
    compare_with_idle_after(idle, before, after, None)
}

pub fn compare_with_idle_after(
    idle: &Arm,
    before: &Arm,
    after: &Arm,
    idle_after: Option<&Arm>,
) -> Result<Comparison, CoreError> {
    let enough_samples = [idle, before, after]
        .into_iter()
        .all(|arm| arm.grown.len() >= 3)
        && idle_after.is_none_or(|arm| arm.grown.len() >= 3);
    let (idle, idle_median) = summarize(idle)?;
    let idle_after = idle_after.map(summarize).transpose()?;
    let after_idle_median = idle_after
        .as_ref()
        .map_or(idle_median, |(_, median)| *median);
    let (before, before_median) = summarize(before)?;
    let (after, after_median) = summarize(after)?;
    let before_difference = before_median - idle_median;
    let after_difference = after_median - after_idle_median;
    let before_caused = before_difference.max(0);
    let after_caused = after_difference.max(0);
    let caused_before = before_caused as f64 / 2.0;
    let caused_after = after_caused as f64 / 2.0;
    let saved_pages = (before_caused - after_caused) as f64 / 2.0;
    let saved_percent = if before_caused == 0 {
        None
    } else {
        Some(100.0 * saved_pages / caused_before)
    };
    let verdict = if enough_samples && after.max < before.min && after_caused < before_caused {
        Verdict::Better
    } else if enough_samples && after.min > before.max && after_caused > before_caused {
        Verdict::Worse
    } else {
        Verdict::NotShown
    };
    Ok(Comparison {
        idle,
        idle_after: idle_after.map(|(summary, _)| summary),
        before,
        after,
        caused_before,
        caused_after,
        below_idle: before_difference < 0 || after_difference < 0,
        saved_pages,
        saved_percent,
        verdict,
    })
}

/// Rust error variants for run validation, witness parsing, VMM selection, and
/// empty comparison arms. The core API specifies no serialized error shape.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoreError {
    InvalidRun,
    InvalidWitness,
    UnsupportedWitnessVersion,
    NothingGrew,
    NoVmm,
    AmbiguousVmm,
    EmptyArm,
}
