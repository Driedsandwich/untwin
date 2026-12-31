use std::time::Duration;

use tokio::time::Instant;
use tokio_util::sync::CancellationToken;
use untwin_core::{Arm, Comparison, MissingFacts, PAGE, Report, Run as PageRun};
use untwin_host::Listed;
use untwin_trace::Vmm;

use crate::{
    attribution::{Attribution, Changes, Observation, Sample},
    backend::{
        API_CALL, Failure, GuestCommand, HostRead, Machine, Phase, Point, Program, Result, Virtax,
        check_cancel, deadline, interruptible, wait,
    },
    journal::StateDir,
    sdk::validate_machine,
    transaction::{Attempt, Cleanup, Transaction},
};

pub struct Measurement {
    pub report: Report,
    pub rows_total: usize,
    pub issues: Vec<Failure>,
    pub private_before_pages: Vec<PageRun>,
    pub total_pages: u64,
    pub versus_fork_reason: Option<&'static str>,
    pub owners_seen: Option<String>,
    pub origin: Option<Origin>,
    pub missing: MissingFacts,
    pub complete: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Origin {
    Confirmed,
    Unconfirmed,
    Mismatch,
}

impl Origin {
    fn from_machine(machine: &Machine, point: &str) -> Self {
        match machine.from.as_deref() {
            Some(origin) if origin == point => Self::Confirmed,
            Some(_) => Self::Mismatch,
            None => Self::Unconfirmed,
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Self::Confirmed => "confirmed",
            Self::Unconfirmed | Self::Mismatch => "unconfirmed",
        }
    }
}

pub struct Compared {
    pub comparison: Comparison,
    pub samples: [Vec<u64>; 4],
    pub idle_times: Vec<Duration>,
    pub idle_after_times: Vec<Duration>,
}

pub struct CompareOptions<'a> {
    pub point: &'a str,
    pub point_after: Option<&'a str>,
    pub before: Program<'a>,
    pub after: Program<'a>,
    pub repeat: usize,
    pub idle_seconds: Option<u64>,
}

pub struct Workflow<'a, V, H> {
    pub api: &'a V,
    pub host: &'a mut H,
    pub cancel: &'a CancellationToken,
    pub worker: Option<&'a str>,
    pub settle: Duration,
    pub state: &'a StateDir,
    pub memory_budget: usize,
}

impl<V: Virtax, H: HostRead> Workflow<'_, V, H> {
    pub async fn trace(&mut self, point: &str, command: Program<'_>) -> Attempt<Measurement> {
        let mut run = Transaction::new(self.api, self.cancel, self.state, self.settle, point);
        let result = self.trace_inner(&mut run, point, command).await;
        run.finish(result).await
    }

    async fn vmm(&mut self, id: &str) -> Result<Vmm> {
        let machine = deadline(API_CALL, "Cannot read eth0", self.api.machine(id))
            .await
            .map_err(|error| Failure::vmm(error.why))?;
        let address = machine
            .eth0
            .ok_or_else(|| Failure::vmm("the fork has no eth0 IPv4 address"))?;
        self.host.resolve_vmm(address)
    }

    async fn workload(&self, machine: &str, command: Program<'_>) -> Result<()> {
        // A paused guest's exec can wait for a resume even after it has started.
        let what = "The workload failed";
        let check_phase = async {
            loop {
                tokio::time::sleep(Duration::from_secs(10)).await;
                let current = deadline(API_CALL, what, self.api.machine(machine)).await?;
                if (current.phase, current.wanted) != (Phase::Running, Phase::Running) {
                    return Err(Failure::measure(
                        what,
                        "the machine cannot do this in the phase it is in",
                    ));
                }
            }
        };
        interruptible(self.cancel, async {
            tokio::select! {
                biased;
                result = self.api.exec(machine, GuestCommand::Workload(command)) => result.map(|_| ()),
                result = check_phase => result,
            }
        })
        .await
    }

    async fn trace_inner(
        &mut self,
        run: &mut Transaction<'_, V>,
        point: &str,
        command: Program<'_>,
    ) -> Result<Measurement> {
        check_cancel(self.cancel)?;
        self.host.preflight()?;
        let point = run.point(point).await?;
        let network = run.network().await?;
        let base = run.fork(&point, &network, self.worker).await?;
        run.pause(&base.id).await?;
        let base_region = self.host.region(&base.id)?;
        let worker = base.machine.worker.as_deref().or(self.worker);
        let subject = run.fork(&point, &network, worker).await?.id;
        let region = self.host.region(&subject)?;
        let vmm = self.vmm(&subject).await;
        let mut trace = match &vmm {
            Ok(vmm) => Some(self.host.attach(vmm.pid)?),
            Err(_) => None,
        };
        let before = holds(self.host, &region)?;
        self.workload(&subject, command).await?;
        run.pause(&subject).await?;
        let (faults, lost) = if let Some(mut trace) = trace.take() {
            trace.stop()?;
            let faults = trace.snapshot()?;
            drop(trace);
            faults
        } else {
            (Vec::new(), 0)
        };
        let vmm = match vmm {
            Ok(start) => match self.vmm(&subject).await {
                Ok(end) if end == start => Ok(start.pid),
                Ok(_) => Err(Failure::vmm(
                    "the VMM PID or its start time changed during the command",
                )),
                Err(error) => Err(Failure::vmm(format!(
                    "the VMM could not be verified after the command: {}",
                    error.why
                ))),
            },
            Err(error) => Err(error),
        };
        let after = unchanged(self.host, &subject, &region)?;
        let after_holds = holds(self.host, &after)?;
        let sample = Sample::trace(before, after_holds, faults, lost, vmm, self.memory_budget)?;
        let witness = self
            .witness(run, &subject, &network, worker, &sample)
            .await?;
        // Capturing can replace the private layer. Read the names for the current
        // region while the guest is still paused, and verify them after reading.
        let now = self.host.region(&subject)?;
        let (changes, witness) = if (now.region, now.size) == (after.region, after.size) {
            let changes = sample.read_verified_changes(
                self.host,
                (&base.id, &base_region),
                (&subject, &now),
                self.cancel,
            )?;
            (changes, witness)
        } else {
            let reason = "the measured memory region changed after sampling";
            let witness = match witness {
                Attribution::Empty => Attribution::Empty,
                Attribution::Missing(error, _) => {
                    Attribution::Missing(error, Observation::default())
                }
                Attribution::Complete(_) => Attribution::Missing(
                    Failure::new(4, "Witness data is missing", reason, "untwin doctor"),
                    Observation::default(),
                ),
            };
            (
                Changes {
                    reason: Some(reason),
                    ..Changes::default()
                },
                witness,
            )
        };
        sample.report(
            changes,
            witness,
            region.size / PAGE as u64,
            "after the command",
        )
    }

    pub async fn explain(&mut self, id: &str, point: &str) -> Attempt<Measurement> {
        let mut run = Transaction::new(self.api, self.cancel, self.state, self.settle, point);
        let result = self.explain_inner(&mut run, id, point).await;
        run.finish(result).await
    }

    async fn explain_inner(
        &mut self,
        run: &mut Transaction<'_, V>,
        id: &str,
        point: &str,
    ) -> Result<Measurement> {
        check_cancel(self.cancel)?;
        self.host.preflight()?;
        let source = run.paused_source(id).await?;
        validate_machine(&source)?;
        let mut origin = Origin::from_machine(&source, point);
        self.host.region(id)?;
        let point = run.point(point).await?;
        let network = run.network().await?;
        let worker = source.worker.as_deref().or(self.worker);
        let base = run.fork(&point, &network, worker).await?;
        run.pause(&base.id).await?;
        let base_region = self.host.region(&base.id)?;

        let region = self.host.region(id)?;
        let sample = Sample::untraced(holds(self.host, &region)?, self.memory_budget)?;
        let changes = if base_region.size == region.size {
            sample.read_verified_changes(
                self.host,
                (&base.id, &base_region),
                (id, &region),
                self.cancel,
            )?
        } else {
            Changes {
                reason: Some("the baseline and measured memory regions differ in size"),
                ..Changes::default()
            }
        };
        let captured = if sample.is_empty() {
            None
        } else {
            let (current, capture) = run.capture_source(id).await?;
            origin = origin.max(Origin::from_machine(&current, &point.id));
            Some(capture)
        };
        let witness = if let Some(captured) = captured {
            self.witness_from_capture(run, captured, &network, worker, &sample)
                .await?
        } else {
            Attribution::Empty
        };
        let mut measurement = sample.report(
            changes,
            witness,
            region.size / PAGE as u64,
            "from the paused machine",
        )?;
        measurement.origin = Some(origin);
        Ok(measurement)
    }

    async fn witness(
        &self,
        run: &mut Transaction<'_, V>,
        subject: &str,
        network: &str,
        worker: Option<&str>,
        sample: &Sample,
    ) -> Result<Attribution> {
        if sample.is_empty() {
            return Ok(Attribution::Empty);
        }
        let point = run.capture(subject).await;
        self.witness_from_capture(run, point, network, worker, sample)
            .await
    }

    async fn witness_from_capture(
        &self,
        run: &mut Transaction<'_, V>,
        point: Result<String>,
        network: &str,
        worker: Option<&str>,
        sample: &Sample,
    ) -> Result<Attribution> {
        let mut observation = Observation::default();
        let result = async {
            let point = run.point(&point?).await?;
            let witness = run.fork(&point, network, worker).await?;
            sample
                .ask_witness(
                    self.api,
                    &witness.id,
                    &run.journal.run_id,
                    witness.resumed,
                    self.cancel,
                    &mut observation,
                )
                .await
        }
        .await;
        check_cancel(self.cancel)?;
        Ok(match result {
            Ok(()) => Attribution::Complete(observation),
            Err(error) if error.memory_exceeded => return Err(error),
            Err(error) => Attribution::Missing(
                Failure::new(
                    4,
                    "Witness data is missing",
                    format!("{} ({})", error.what, error.why),
                    "untwin doctor",
                ),
                observation,
            ),
        })
    }

    pub async fn compare(
        &mut self,
        options: CompareOptions<'_>,
    ) -> (Result<Compared>, Vec<Cleanup>) {
        let mut cleanups = Vec::new();
        let report = self.compare_inner(options, &mut cleanups).await;
        (report, cleanups)
    }

    async fn compare_inner(
        &mut self,
        options: CompareOptions<'_>,
        cleanups: &mut Vec<Cleanup>,
    ) -> Result<Compared> {
        check_cancel(self.cancel)?;
        self.host.preflight()?;
        let plan = Transaction::new(
            self.api,
            self.cancel,
            self.state,
            self.settle,
            options.point,
        );
        let point = plan.point(options.point).await?;
        let point_after = match options.point_after {
            Some(id) => Some(plan.point(id).await?),
            _ => None,
        };
        let after_point = point_after.as_ref().unwrap_or(&point);
        let commands = [None, Some(options.before), Some(options.after), None];
        let points = [&point, &point, after_point, after_point];
        let mut arms = ["idle", "before", "after", "idle_after"].map(|name| Arm {
            name: name.into(),
            grown: Vec::new(),
        });
        let fixed_idle = options.idle_seconds.map(Duration::from_secs);
        // Start with the commands so each idle arm has its own timing history.
        let mut command_times = [Vec::new(), Vec::new()];
        let mut idle_times = Vec::new();
        let mut idle_after_times = Vec::new();
        for round in 0..options.repeat {
            for step in 0..commands.len() {
                let arm = (round + step + 1) % commands.len();
                let times = &mut command_times[arm / 2];
                let idle = if commands[arm].is_none() {
                    fixed_idle.unwrap_or_else(|| median_duration(times))
                } else {
                    Duration::ZERO
                };
                let mut run = Transaction::new(
                    self.api,
                    self.cancel,
                    self.state,
                    self.settle,
                    &points[arm].id,
                );
                let result = self.count(&mut run, points[arm], commands[arm], idle).await;
                let attempt = run.finish(result).await;
                let cleanup_failure = attempt.cleanup.failed().then(|| attempt.cleanup.failure());
                cleanups.push(attempt.cleanup);
                let (grown, elapsed) = attempt.result?;
                arms[arm].grown.push(grown);
                match arm {
                    0 => idle_times.push(idle),
                    3 => idle_after_times.push(idle),
                    _ => times.push(elapsed),
                }
                if let Some(error) = cleanup_failure {
                    return Err(error);
                }
            }
        }
        let [idle, before, after, idle_after] = &arms;
        let comparison =
            untwin_core::compare_with_idle_after(idle, before, after, Some(idle_after)).map_err(
                |_| Failure::measure("Cannot compare samples", "an arm has no completed runs"),
            )?;
        Ok(Compared {
            comparison,
            samples: arms.map(|arm| arm.grown),
            idle_times,
            idle_after_times,
        })
    }

    async fn count(
        &mut self,
        run: &mut Transaction<'_, V>,
        point: &Point,
        command: Option<Program<'_>>,
        idle: Duration,
    ) -> Result<(u64, Duration)> {
        let network = run.network().await?;
        let subject = run.fork(point, &network, self.worker).await?.id;
        let region = self.host.region(&subject)?;
        let before = holds(self.host, &region)?;
        let started = Instant::now();
        match command {
            Some(command) => self.workload(&subject, command).await?,
            None => wait(self.cancel, idle).await?,
        }
        let elapsed = started.elapsed();
        run.pause(&subject).await?;
        let region = unchanged(self.host, &subject, &region)?;
        let after = holds(self.host, &region)?;
        let grown = count_growth(&before, &after);
        Ok((grown, elapsed))
    }
}

// The host supplies sorted, non-overlapping page ranges.
fn count_growth(before: &[PageRun], after: &[PageRun]) -> u64 {
    let mut before = before.iter().peekable();
    let mut grown = 0;
    for run in after {
        let end = run.first + run.count;
        grown += run.count;
        while let Some(old) = before.peek() {
            if old.first >= end {
                break;
            }
            let old_end = old.first + old.count;
            grown -= end.min(old_end).saturating_sub(run.first.max(old.first));
            if old_end > end {
                break;
            }
            before.next();
        }
    }
    grown
}

#[cfg(test)]
#[test]
fn e5_compare_counts_growth_across_range_boundaries() {
    let before = [
        PageRun { first: 0, count: 1 },
        PageRun {
            first: 3,
            count: 12,
        },
        PageRun {
            first: 17,
            count: 1,
        },
        PageRun {
            first: 19,
            count: 2,
        },
    ];
    let after = [
        PageRun { first: 2, count: 5 },
        PageRun {
            first: 10,
            count: 3,
        },
        PageRun {
            first: 14,
            count: 6,
        },
    ];
    assert_eq!(count_growth(&before, &after), 4);
    assert_eq!(count_growth(&[], &after), 14);
    assert_eq!(count_growth(&before, &[]), 0);
}

fn median_duration(times: &[Duration]) -> Duration {
    let mut sorted = times.to_vec();
    sorted.sort_unstable();
    let lower = sorted[(sorted.len() - 1) / 2];
    let upper = sorted[sorted.len() / 2];
    lower + (upper - lower) / 2
}

fn holds(host: &mut impl HostRead, region: &Listed) -> Result<Vec<PageRun>> {
    let runs = host.holds(region)?;
    if !region.size.is_multiple_of(PAGE as u64)
        || runs.iter().any(|run| {
            run.first
                .checked_add(run.count)
                .is_none_or(|end| end > region.size / PAGE as u64)
        })
    {
        return Err(Failure::measure(
            "Cannot count private pages",
            "a holds range lies outside the memory region",
        ));
    }
    Ok(runs)
}

fn unchanged(host: &mut impl HostRead, id: &str, before: &Listed) -> Result<Listed> {
    let after = host.region(id)?;
    if (before.region, before.own, before.size) != (after.region, after.own, after.size) {
        return Err(Failure::measure(
            "The machine's memory changed during measurement",
            "its region, private layer or size changed",
        ));
    }
    Ok(after)
}
