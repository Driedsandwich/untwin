#![cfg(target_os = "linux")]

mod pagemap;
mod procfs;
mod symbols;

use procfs::{
    FileId, Mapping, PAGE_SIZE, ProcDir, Process, USER_END, decimal, hex, invalid, without_newline,
};
use serde::Serialize;
use std::fs::{self, File};
use std::io::{self, BufRead, BufReader, Write};
use std::ops::Range;
use std::path::Path;
use std::time::Duration;

const MAX_ITEMS: usize = 1_000_000;
const MAX_OWNERS: usize = 8;
const MAX_SWEEPS: usize = 5;
const SWEEP_DELAY: Duration = Duration::from_millis(50);
const KERNEL_START: u64 = 0xffff_8000_0000_0000;
const VSYSCALL: Range<u64> = 0xffff_ffff_ff60_0000..0xffff_ffff_ff60_1000;

#[derive(Clone, Copy)]
struct PageRequest {
    pfn: u64,
    emit: bool,
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct RipRequest {
    rip: u64,
    pfn: u64,
}

impl RipRequest {
    fn kernel(self) -> bool {
        self.rip >= KERNEL_START && !VSYSCALL.contains(&self.rip)
    }
}

struct Request {
    pages: Vec<PageRequest>,
    rips: Vec<RipRequest>,
}

impl Request {
    fn read(mut input: impl BufRead) -> io::Result<Self> {
        let mut pages = Vec::new();
        let mut rips = Vec::new();
        let mut line = Vec::new();
        loop {
            if input.read_until(b'\n', &mut line)? == 0 {
                return Err(invalid("request ended before END"));
            }
            let mut fields = line
                .split(|b| b.is_ascii_whitespace())
                .filter(|s| !s.is_empty());
            let command = fields.next();
            if command == Some(b"END") && fields.next().is_none() {
                break;
            }

            let pfn = fields
                .next()
                .and_then(hex)
                .ok_or_else(|| invalid("invalid request PFN"))?;
            match command {
                Some(b"P") if fields.next().is_none() => {
                    pages.push(PageRequest { pfn, emit: true })
                }
                Some(b"R") => {
                    let rip = fields
                        .next()
                        .and_then(hex)
                        .ok_or_else(|| invalid("invalid request RIP"))?;
                    if fields.next().is_some() {
                        return Err(invalid("unexpected request field"));
                    }
                    pages.push(PageRequest { pfn, emit: false });
                    rips.push(RipRequest { rip, pfn });
                }
                _ => return Err(invalid("expected P, R, or END")),
            }
            if pages.len() > MAX_ITEMS {
                return Err(invalid("request exceeds one million items"));
            }
            line.clear();
        }
        pages.sort_unstable_by_key(|page| (page.pfn, !page.emit));
        pages.dedup_by_key(|page| page.pfn);
        rips.sort_unstable();
        rips.dedup();
        Ok(Self { pages, rips })
    }

    fn page_index(&self, pfn: u64) -> Option<usize> {
        self.pages.binary_search_by_key(&pfn, |page| page.pfn).ok()
    }

    fn rips_in(&self, addresses: Range<u64>) -> Range<usize> {
        self.rips.partition_point(|item| item.rip < addresses.start)
            ..self.rips.partition_point(|item| item.rip < addresses.end)
    }
}

struct RecordedMap {
    pid: u32,
    process: FileId,
    mapping: Mapping,
    name: String,
}

impl RecordedMap {
    fn image(&self, root: &Path) -> Option<File> {
        let proc = ProcDir::open(&root.join(self.pid.to_string())).ok()?;
        if proc.id().ok()? != self.process {
            return None;
        }
        proc.image(&self.mapping)
    }

    fn same_file_offset(&self, other: &Self, rip: u64) -> bool {
        self.mapping.file.is_some()
            && self.mapping.file == other.mapping.file
            && self.mapping.file_offset(rip).is_some()
            && self.mapping.file_offset(rip) == other.mapping.file_offset(rip)
    }
}

// At 4 KiB per page and below 2^47, the VPN fits in 35 bits. Packing the
// map index with it keeps eight aliases per million requested PFNs compact.
const VPN_BITS: u32 = USER_END.trailing_zeros() - PAGE_SIZE.trailing_zeros();
const VPN_MASK: u64 = (1 << VPN_BITS) - 1;

#[derive(Clone, Copy, Default)]
struct Owner(u64);

impl Owner {
    fn new(map: u32, va: u64) -> io::Result<Self> {
        if u64::from(map) > (u64::MAX >> VPN_BITS) {
            return Err(invalid("too many relevant mappings"));
        }
        Ok(Self((u64::from(map) << VPN_BITS) | (va / PAGE_SIZE)))
    }

    fn map(self) -> usize {
        (self.0 >> VPN_BITS) as usize
    }

    fn va(self) -> u64 {
        (self.0 & VPN_MASK) * PAGE_SIZE
    }
}

#[derive(Clone, Copy, Default)]
struct Owners {
    total: u64,
    first: [Owner; MAX_OWNERS],
}

// A process is committed only after reading its pagemap and checking that it
// still exists. Uncommitted aliases occupy unused slots in the output array.
struct Pending {
    count: Vec<u64>,
    touched: Vec<u32>,
}

impl Pending {
    fn new(pages: usize) -> Self {
        Self {
            count: vec![0; pages],
            touched: Vec::new(),
        }
    }

    fn record(&mut self, index: usize, page: &mut Owners, map: u32, va: u64) -> io::Result<bool> {
        let count = &mut self.count[index];
        if *count == 0 {
            self.touched.push(index as u32);
        }
        let slot = page.total + *count;
        *count += 1;
        if slot < MAX_OWNERS as u64 {
            page.first[slot as usize] = Owner::new(map, va)?;
            Ok(true)
        } else {
            Ok(false)
        }
    }

    fn finish(&mut self, commit: bool, owners: &mut [Owners]) {
        for index in self.touched.drain(..).map(|i| i as usize) {
            if commit {
                owners[index].total += self.count[index];
            }
            self.count[index] = 0;
        }
    }
}

#[derive(Clone, Copy, Default)]
enum Choice {
    #[default]
    None,
    Other(u32),
    OtherConflict,
    Owner(u32),
    OwnerConflict,
}

impl Choice {
    fn consider(&mut self, map: u32, owner: bool, rip: u64, maps: &[RecordedMap]) {
        let agrees = |old: u32| maps[old as usize].same_file_offset(&maps[map as usize], rip);
        *self = match (*self, owner) {
            (Self::Owner(old), true) if !agrees(old) => Self::OwnerConflict,
            (Self::Owner(_) | Self::OwnerConflict, _) => *self,
            (_, true) => Self::Owner(map),
            (Self::None, false) => Self::Other(map),
            (Self::Other(old), false) if !agrees(old) => Self::OtherConflict,
            _ => *self,
        };
    }

    fn result(self, maps: &[RecordedMap], rip: u64) -> (&'static str, Option<u32>) {
        match self {
            Self::Owner(index) => ("owner", Some(index)),
            Self::Other(index) if maps[index as usize].mapping.file_offset(rip).is_some() => {
                ("other", Some(index))
            }
            Self::OtherConflict | Self::OwnerConflict => ("ambiguous", None),
            _ => ("none", None),
        }
    }
}

struct Observation {
    maps: Vec<RecordedMap>,
    owners: Vec<Owners>,
    choices: Vec<Choice>,
    pending: Pending,
    hidden_pfns: u64,
}

impl Observation {
    fn new(request: &Request) -> Self {
        Self {
            maps: Vec::new(),
            owners: vec![Owners::default(); request.pages.len()],
            choices: vec![Choice::default(); request.rips.len()],
            pending: Pending::new(request.pages.len()),
            hidden_pfns: 0,
        }
    }

    fn process(&mut self, request: &Request, root: &Path, pid: u32) -> io::Result<Process> {
        let checkpoint = self.maps.len();
        let result = self.read_process(request, root, pid);
        if result.is_ok() {
            for (map_index, map) in self.maps.iter().enumerate().skip(checkpoint) {
                if !map.mapping.executable {
                    continue;
                }
                for index in request.rips_in(map.mapping.start..map.mapping.end.min(USER_END)) {
                    let item = request.rips[index];
                    let owner = request
                        .page_index(item.pfn)
                        .is_some_and(|page| self.pending.count[page] != 0);
                    self.choices[index].consider(map_index as u32, owner, item.rip, &self.maps);
                }
            }
        } else {
            self.maps.truncate(checkpoint);
        }
        self.pending.finish(result.is_ok(), &mut self.owners);
        result
    }

    fn read_process(&mut self, request: &Request, root: &Path, pid: u32) -> io::Result<Process> {
        let proc = ProcDir::open(&root.join(pid.to_string()))?;
        let process = proc.id()?;
        let info = proc.info(pid)?;
        let mut maps = BufReader::new(proc.file("maps")?);
        let mut pagemap = None;
        let mut line = Vec::new();
        let mut previous_end = 0;
        while maps.read_until(b'\n', &mut line)? != 0 {
            let mapping = Mapping::parse(without_newline(&line))?;
            line.clear();
            if mapping.start < previous_end {
                return Err(invalid("overlapping or unsorted maps ranges"));
            }
            previous_end = mapping.end;
            if mapping.start >= USER_END {
                continue;
            }
            let range = mapping.start..mapping.end.min(USER_END);
            let map_index = u32::try_from(self.maps.len())
                .map_err(|_| invalid("too many relevant mappings"))?;
            let mut keep = mapping.executable && !request.rips_in(range.clone()).is_empty();

            if !request.pages.is_empty() {
                if pagemap.is_none() {
                    pagemap = Some(pagemap::Reader::new(proc.file("pagemap")?));
                }
                if let Some(reader) = &mut pagemap {
                    let before = reader.hidden_pfns;
                    let result = reader.visit(range, |pfn, va| {
                        if let Some(index) = request.page_index(pfn) {
                            keep |= self.pending.record(
                                index,
                                &mut self.owners[index],
                                map_index,
                                va,
                            )?;
                        }
                        Ok(())
                    });
                    self.hidden_pfns += reader.hidden_pfns - before;
                    result?;
                }
            }
            if keep {
                let name = proc.display_path(&mapping);
                self.maps.push(RecordedMap {
                    pid,
                    process,
                    mapping,
                    name,
                });
            }
        }
        proc.parent()?;
        Ok(info)
    }
}

#[derive(Serialize)]
struct OwnerLine<'a> {
    pid: u32,
    va: u64,
    map: &'a str,
    kind: &'static str,
}

#[derive(Serialize)]
#[serde(tag = "t", rename_all = "lowercase")]
enum Line<'a> {
    Hello {
        v: u8,
        kernel: &'a str,
    },
    Proc(&'a Process),
    Page {
        pfn: u64,
        flags: u64,
        #[serde(skip_serializing_if = "is_true")]
        flags_readable: bool,
        owners: &'a [OwnerLine<'a>],
        owners_total: u64,
    },
    Rip {
        rip: u64,
        pfn: u64,
        space: &'static str,
        #[serde(skip_serializing_if = "Option::is_none")]
        pid: Option<u32>,
        #[serde(skip_serializing_if = "Option::is_none")]
        map: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        off: Option<u64>,
        sym: Option<&'a str>,
        #[serde(skip_serializing_if = "Option::is_none")]
        sym_off: Option<u64>,
        #[serde(rename = "match")]
        matched: &'static str,
    },
    End {
        pages: usize,
        rips: usize,
        skipped_procs: usize,
        hidden_pfns: u64,
        unreadable_kpageflags: u64,
    },
}

fn is_true(value: &bool) -> bool {
    *value
}

fn emit(output: &mut impl Write, line: Line<'_>) -> io::Result<()> {
    serde_json::to_writer(&mut *output, &line)?;
    output.write_all(b"\n")
}

fn process_ids(root: &Path) -> io::Result<(Vec<u32>, usize)> {
    let mut skipped_procs = 0;
    let mut pids = Vec::new();
    for entry in fs::read_dir(root)? {
        match entry {
            Ok(entry) => {
                if let Some(pid) = decimal::<u32>(entry.file_name().as_encoded_bytes())
                    && pid != 0
                    && pid != std::process::id()
                {
                    pids.push(pid);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::NotFound => skipped_procs += 1,
            Err(error) => return Err(error),
        }
    }
    pids.sort_unstable();
    pids.dedup();
    Ok((pids, skipped_procs))
}

/// Read one witness request and emit its JSON Lines answer for a procfs root.
pub fn run(root: &Path, input: impl BufRead, mut output: impl Write) -> io::Result<()> {
    let request = Request::read(input)?;
    let kernel = fs::read(root.join("sys/kernel/osrelease"))
        .map(|bytes| String::from_utf8_lossy(without_newline(&bytes)).into_owned())
        .unwrap_or_else(|_| {
            rustix::system::uname()
                .release()
                .to_string_lossy()
                .into_owned()
        });
    let mut sweep = 1;
    let (observed, processes, skipped_procs) = loop {
        if sweep > 1 {
            std::thread::sleep(SWEEP_DELAY);
        }
        let (pids, mut skipped_procs) = process_ids(root)?;
        if sweep == 1 {
            emit(
                &mut output,
                Line::Hello {
                    v: 1,
                    kernel: &kernel,
                },
            )?;
        }
        let mut observed = Observation::new(&request);
        let mut processes = Vec::new();
        for pid in pids {
            match observed.process(&request, root, pid) {
                Ok(process) => processes.push(process),
                Err(_) => skipped_procs += 1,
            }
        }
        if skipped_procs == 0 || sweep == MAX_SWEEPS {
            break (observed, processes, skipped_procs);
        }
        // The sweep's process records and attribution drop before the next sweep.
        sweep += 1;
    };
    for process in processes {
        emit(&mut output, Line::Proc(&process))?;
    }
    let Observation {
        maps,
        owners,
        choices,
        pending: _,
        hidden_pfns,
    } = observed;

    let mut flags = pagemap::Flags::new(File::open(root.join("kpageflags")).ok());
    let mut pages = 0;
    let mut unreadable_kpageflags = 0;
    let mut entries = Vec::with_capacity(MAX_OWNERS);
    for (page, owner) in request.pages.iter().zip(owners) {
        if !page.emit {
            continue;
        }
        entries.clear();
        for entry in &owner.first[..owner.total.min(MAX_OWNERS as u64) as usize] {
            let map = &maps[entry.map()];
            entries.push(OwnerLine {
                pid: map.pid,
                va: entry.va(),
                map: &map.name,
                kind: map.mapping.kind(),
            });
        }
        let page_flags = flags.read(page.pfn);
        unreadable_kpageflags += u64::from(page_flags.is_none());
        emit(
            &mut output,
            Line::Page {
                pfn: page.pfn,
                flags: page_flags.unwrap_or_default(),
                flags_readable: page_flags.is_some(),
                owners: &entries,
                owners_total: owner.total,
            },
        )?;
        pages += 1;
    }

    let kallsyms = if request.rips.iter().any(|item| item.kernel()) {
        File::open(root.join("kallsyms"))
            .ok()
            .and_then(|file| symbols::Kernel::read(file).ok())
    } else {
        None
    };
    let mut images = symbols::Images::new();
    for (&item, choice) in request.rips.iter().zip(choices) {
        let (matched, map_index) = if item.kernel() {
            ("kernel", None)
        } else {
            choice.result(&maps, item.rip)
        };
        let map = map_index.map(|index| &maps[index as usize]);
        let off = map.and_then(|map| map.mapping.file_offset(item.rip));
        let symbol = if item.kernel() {
            kallsyms
                .as_ref()
                .and_then(|kernel| kernel.resolve(item.rip))
        } else if let (Some(index), Some(map), Some(off)) = (map_index, map, off) {
            images.resolve(map.mapping.file, off, || {
                map.image(root).or_else(|| {
                    maps.iter().enumerate().find_map(|(other_index, other)| {
                        if other_index != index as usize
                            && other.mapping.executable
                            && other.mapping.file == map.mapping.file
                        {
                            other.image(root)
                        } else {
                            None
                        }
                    })
                })
            })
        } else {
            None
        };
        emit(
            &mut output,
            Line::Rip {
                rip: item.rip,
                pfn: item.pfn,
                space: if item.kernel() { "kernel" } else { "user" },
                pid: map.map(|map| map.pid),
                map: map.map(|map| map.name.as_str()),
                off,
                sym: symbol.map(|(name, _)| name),
                sym_off: symbol.map(|(_, offset)| offset),
                matched,
            },
        )?;
    }
    emit(
        &mut output,
        Line::End {
            pages,
            rips: request.rips.len(),
            skipped_procs,
            hidden_pfns,
            unreadable_kpageflags,
        },
    )?;
    output.flush()
}
