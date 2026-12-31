use std::{
    collections::{BTreeMap, BTreeSet},
    fmt::Write,
    time::Duration,
};

use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use untwin_core::{
    Change, Fault, PAGE, ReportFacts, ResolvedInput, Run, classify, explain_resolved, pages,
    parse_witness_batch,
};
use untwin_host::Listed;

use crate::{
    backend::{
        API_CALL, Failure, GuestCommand, HostRead, Result, Virtax, WITNESS_BIN, check_cancel,
        deadline, interruptible, wait,
    },
    workflow::Measurement,
};

#[derive(Default)]
pub struct Observation {
    facts: ReportFacts,
    window: Option<(Duration, Duration)>,
}

#[derive(Default)]
pub struct Changes {
    pub pages: BTreeMap<u64, Change>,
    pub reason: Option<&'static str>,
}

pub enum Attribution {
    Empty,
    Complete(Observation),
    Missing(Failure, Observation),
}

pub struct Sample {
    before: Vec<Run>,
    after: Vec<Run>,
    grown: BTreeSet<u64>,
    first_rips: BTreeMap<u64, u64>,
    lost: u64,
    traced: bool,
    vmm_issue: Option<Failure>,
    budget: usize,
    page_bytes: usize,
}

impl Sample {
    pub fn trace(
        before: Vec<Run>,
        after: Vec<Run>,
        mut faults: Vec<Fault>,
        lost: u64,
        vmm: Result<u32>,
        budget: usize,
    ) -> Result<Self> {
        let mut sample = Self::new(before, after, budget)?;
        sample.lost = lost;
        sample.traced = vmm.is_ok() || lost > 0 || !faults.is_empty();
        match vmm {
            Ok(tgid) => {
                faults.retain(|fault| fault.tgid == tgid && sample.grown.contains(&fault.pfn));
                faults.sort_unstable_by_key(|fault| (fault.pfn, fault.first_ns, fault.rip));
                for fault in faults {
                    sample.first_rips.entry(fault.pfn).or_insert(fault.rip);
                }
            }
            Err(error) => sample.vmm_issue = Some(error),
        }
        Ok(sample)
    }

    pub fn untraced(after: Vec<Run>, budget: usize) -> Result<Self> {
        Self::new(Vec::new(), after, budget)
    }

    fn new(before: Vec<Run>, after: Vec<Run>, budget: usize) -> Result<Self> {
        let snapshots = before
            .iter()
            .chain(&after)
            .map(|run| run.count)
            .sum::<u64>() as usize;
        let mut page_bytes = snapshots.saturating_mul(48);
        if page_bytes > budget {
            return Err(Failure::memory_limit());
        }
        let held: BTreeSet<_> = pages(&after).collect();
        let grown: BTreeSet<_> = held
            .difference(&pages(&before).collect())
            .copied()
            .collect();
        // Includes the page, its row, a selected witness record and index entries.
        page_bytes = page_bytes.saturating_add(grown.len().saturating_mul(320));
        if page_bytes > budget {
            return Err(Failure::memory_limit());
        }
        Ok(Self {
            before,
            after,
            grown,
            first_rips: BTreeMap::new(),
            lost: 0,
            traced: false,
            vmm_issue: None,
            budget,
            page_bytes,
        })
    }

    pub fn is_empty(&self) -> bool {
        self.grown.is_empty()
    }

    pub async fn ask_witness(
        &self,
        api: &impl Virtax,
        machine: &str,
        run: &str,
        resumed: Instant,
        cancel: &CancellationToken,
        observation: &mut Observation,
    ) -> Result<()> {
        let path = format!("/tmp/untwin-witness-{run}");
        interruptible(
            cancel,
            deadline(
                API_CALL,
                "Cannot upload the witness",
                api.upload(machine, &path, WITNESS_BIN),
            ),
        )
        .await?;

        let mut pfns = self.grown.iter().copied().peekable();
        let mut retries = 0;
        while pfns.peek().is_some() {
            // Each PFN can take both a P and an R. Stay within the witness's
            // million-item limit and keep each reply bounded.
            let wanted: BTreeSet<_> = pfns.by_ref().take(250_000).collect();
            let rips: BTreeSet<_> = wanted
                .iter()
                .filter_map(|pfn| self.first_rips.get(pfn).map(|rip| (*rip, *pfn)))
                .collect();
            let mut request = String::new();
            for pfn in &wanted {
                writeln!(request, "P {pfn:x}").unwrap();
            }
            for &(rip, pfn) in &rips {
                writeln!(request, "R {pfn:x} {rip:x}").unwrap();
            }
            request.push_str("END\n");
            let request = request.into_bytes();
            let remaining = self
                .budget
                .saturating_sub(self.page_bytes)
                .saturating_sub(observation.facts.string_bytes());
            let (output, started, answered) = loop {
                let started = resumed.elapsed();
                let result = interruptible(
                    cancel,
                    deadline(
                        Duration::from_secs(300),
                        "Cannot read the witness reply",
                        api.exec(
                            machine,
                            GuestCommand::Witness {
                                path: &path,
                                request: request.clone(),
                                max_output: remaining,
                            },
                        ),
                    ),
                )
                .await;
                match result {
                    Err(error) if error.guest_unreachable && retries < 3 => {
                        retries += 1;
                        wait(cancel, Duration::from_secs(1)).await?;
                    }
                    result => break (result?, started, resumed.elapsed()),
                }
            };
            // Account for the incoming wire buffer, parsed record nodes and their strings.
            let record_bytes = output
                .iter()
                .filter(|&&byte| byte == b'\n')
                .count()
                .saturating_mul(160);
            if output.len().saturating_mul(2).saturating_add(record_bytes) > remaining {
                return Err(Failure::memory_limit());
            }
            let reply = std::str::from_utf8(&output)
                .ok()
                .and_then(|text| parse_witness_batch(text).ok())
                .ok_or_else(|| {
                    Failure::measure(
                        "Cannot read the witness reply",
                        "the JSON Lines stream is malformed, truncated or incompatible",
                    )
                })?;
            if !reply.witness.pages.keys().copied().eq(wanted)
                || !reply.witness.rips.keys().copied().eq(rips)
            {
                return Err(Failure::measure(
                    "Cannot use the witness reply",
                    "the answer does not cover the requested pages and writers",
                ));
            }
            observation.facts.add_batch(reply, &self.first_rips);
            observation.window.get_or_insert((started, answered)).1 = answered;
            if self
                .page_bytes
                .saturating_add(observation.facts.string_bytes())
                > self.budget
            {
                return Err(Failure::memory_limit());
            }
        }
        Ok(())
    }

    pub fn read_verified_changes(
        &self,
        host: &mut impl HostRead,
        base: (&str, &Listed),
        after: (&str, &Listed),
        cancel: &CancellationToken,
    ) -> Result<Changes> {
        let result = self.read_changes(host, base.1, after.1, cancel);
        check_cancel(cancel)?;
        let same_region = |host: &mut _, (id, before): (&str, &Listed)| {
            HostRead::region(host, id).is_ok_and(|now| {
                (now.region, now.own, now.size) == (before.region, before.own, before.size)
            })
        };
        let base_matches = same_region(host, base);
        let subject_matches = same_region(host, after);
        if !base_matches || !subject_matches {
            return Ok(Changes {
                pages: BTreeMap::new(),
                reason: Some(
                    "the region or private layer could not be verified after reading bytes",
                ),
            });
        }
        Ok(Changes {
            pages: result?,
            reason: None,
        })
    }

    fn read_changes(
        &self,
        host: &mut impl HostRead,
        base: &Listed,
        after: &Listed,
        cancel: &CancellationToken,
    ) -> Result<BTreeMap<u64, Change>> {
        if base.size != after.size {
            return Err(Failure::new(
                1,
                "Cannot compare memory bytes",
                "the baseline and measured memory regions differ in size",
                "untwin explain --help",
            ));
        }
        let mut changes = BTreeMap::new();
        let mut grown = self.grown.iter().copied().peekable();
        let batch = self.grown.len().min(256);
        let mut old = vec![[0; PAGE]; batch];
        let mut new = vec![[0; PAGE]; batch];
        while let Some(first) = grown.next() {
            check_cancel(cancel)?;
            let mut count = 1;
            while count < batch && grown.next_if_eq(&(first + count as u64)).is_some() {
                count += 1;
            }
            let old = &mut old[..count];
            let new = &mut new[..count];
            host.read(base, first * PAGE as u64, old.as_flattened_mut())?;
            host.read(after, first * PAGE as u64, new.as_flattened_mut())?;
            for (index, (old, new)) in old.iter().zip(new.iter()).enumerate() {
                changes.insert(first + index as u64, classify(old, new));
            }
        }
        Ok(changes)
    }

    pub fn report(
        self,
        changes: Changes,
        witness: Attribution,
        total_pages: u64,
        fork_source: &str,
    ) -> Result<Measurement> {
        let mut issues = Vec::new();
        let Observation { facts, window } = match witness {
            Attribution::Complete(observed) => observed,
            Attribution::Empty => Observation::default(),
            Attribution::Missing(error, observed) => {
                issues.push(error);
                observed
            }
        };
        if let Some(error) = self.vmm_issue {
            issues.push(error);
        }
        if self.lost > 0 {
            issues.push(Failure::new(
                4,
                "Write-fault measurement is incomplete",
                format!("the collector lost {} write faults", self.lost),
                "untwin trace --help",
            ));
        }
        if facts.affected_pages != 0 {
            issues.push(Failure::new(
                4,
                "Owner attribution is incomplete",
                format!(
                    "missing witness facts affected {} grown pages",
                    facts.affected_pages
                ),
                "untwin doctor",
            ));
        }
        let missing = facts.missing;
        let complete = issues.is_empty() && !missing.any() && changes.reason.is_none();
        let report = explain_resolved(ResolvedInput {
            before: &self.before,
            after: &self.after,
            changes: &changes.pages,
            traced: self.traced,
            first_rips: &self.first_rips,
            lost: self.lost,
            facts,
        })
        .map_err(|_| {
            Failure::measure(
                "Cannot assemble the report",
                "the memory ranges could not be joined",
            )
        })?;
        Ok(Measurement {
            rows_total: report.rows.len(),
            report,
            issues,
            private_before_pages: self.before,
            total_pages,
            versus_fork_reason: changes.reason,
            origin: None,
            owners_seen: window.map(|(start, end)| {
                let first = seconds(start);
                let last = seconds(end);
                let interval = if first == last {
                    first
                } else {
                    format!("{first}–{last}")
                };
                format!("in a fork taken {fork_source}, {interval} s after it resumed")
            }),
            missing,
            complete,
        })
    }
}

fn seconds(duration: Duration) -> String {
    if duration.subsec_nanos() == 0 {
        duration.as_secs().to_string()
    } else {
        format!("{:.3}", duration.as_secs_f64())
    }
}
