use std::{
    collections::{BTreeMap, BTreeSet},
    io::Read,
    net::Ipv4Addr,
    path::PathBuf,
    sync::{Arc, Mutex},
    time::Duration,
};

use async_trait::async_trait;
use flate2::read::GzDecoder;
use serde::Deserialize;
use serde_json::{Value, json};
use tokio_util::sync::CancellationToken;
use unicode_width::UnicodeWidthStr;
use untwin_core::{Fault, PAGE, ReportChange, Run, runs_from_bytes};
use untwin_host::Listed;

use crate::{
    backend::{
        CreateIdentity, DiskSpec, Failure, FaultTrace, GuestCommand, HostRead, LABEL, Machine,
        NONCE_LABEL, Phase, Point, Program, Resource, ResourceKind as Kind, ResourceState, Result,
        Virtax,
    },
    journal::{Journal, StateDir},
    render::Output,
    transaction::{Attempt, Cleanup, Transaction, clean},
    workflow::{CompareOptions, Measurement, Workflow},
};

const MEMORY: u64 = 512 * 1024 * 1024;
const POINT: &str = "pnt_original";
const SOURCE: &str = "mch_original";
const COMMAND: &[&str] = &["pgbench", "-S"];
const EMPTY_WITNESS: &str = r#"{"t":"hello","v":1,"kernel":"test"}"#;
const EXPLAIN_CAPTURE_LIMIT: &str = "Explain captures machines with private pages, resetting Virtax's private page count to zero so later reports for the same machine count only pages written since its last capture.";

#[derive(Clone)]
struct Data {
    before: Vec<Run>,
    after: Vec<Run>,
    faults: Vec<Fault>,
    lost: u64,
    witness: String,
}

impl Default for Data {
    fn default() -> Self {
        let mut witness = EMPTY_WITNESS.to_owned();
        for row in [
            json!({"t":"proc","pid":1,"ppid":0,"comm":"postgres","exe":"/postgres"}),
            json!({"t":"page","pfn":2,"flags":0,"owners":[{"pid":1,"va":8192,"map":"/data","kind":"file"}],"owners_total":1}),
            json!({"t":"page","pfn":3,"flags":1024,"owners":[],"owners_total":0}),
            json!({"t":"rip","rip":16,"pfn":2,"space":"user","pid":1,"map":"/postgres","off":32,"sym":"PinBuffer","match":"owner"}),
            json!({"t":"end","pages":2,"rips":1,"skipped_procs":0}),
        ] {
            witness.push('\n');
            witness.push_str(&row.to_string());
        }
        witness.push('\n');
        Self {
            before: vec![Run { first: 1, count: 1 }],
            after: vec![Run { first: 1, count: 3 }],
            faults: vec![Fault {
                tgid: 7,
                pfn: 2,
                rip: 16,
                first_ns: 1,
                hits: 1,
            }],
            lost: 0,
            witness,
        }
    }
}

#[derive(Clone, Copy)]
enum MemoryChange {
    Region,
    Own,
    Size,
}

struct State {
    calls: Vec<String>,
    call_times: Vec<tokio::time::Instant>,
    cancel_at_running: Option<CancellationToken>,
    workload_error: Option<Failure>,
    workload_delay: Duration,
    pause_during_workload: bool,
    capture_error: Option<Failure>,
    captured_point_delay: Duration,
    captured_point_error: Option<Failure>,
    restart_during_capture: bool,
    captured_machines: BTreeSet<String>,
    witness_errors: Vec<Failure>,
    witness_delay: Duration,
    before_times: std::collections::VecDeque<Duration>,
    after_times: std::collections::VecDeque<Duration>,
    background_pages_per_second: Option<u64>,
    fail: Option<usize>,
    cleanup_failure: Option<Kind>,
    hidden_from_get: Option<Kind>,
    ack_lost: Option<Kind>,
    lost_create_absent: bool,
    names: BTreeMap<Resource, String>,
    replace_region_on_read: bool,
    workload_memory_change: Option<MemoryChange>,
    region_revisions: BTreeMap<String, u8>,
    resources: BTreeMap<Resource, BTreeMap<String, String>>,
    vmm: untwin_trace::Vmm,
    source_point: Option<String>,
    source_point_after_read: Option<String>,
    vmm_after: Option<untwin_trace::Vmm>,
    vmm_unavailable: bool,
    relabel_on_stop: bool,
    relabel_on_remove: Option<Kind>,
    name_listing_fails: bool,
    source_wanted: Option<Phase>,
    source_wanted_after_read: Option<Phase>,
    phases: BTreeMap<String, Phase>,
    ordinal: usize,
    cancel_at_workload: Option<CancellationToken>,
    data: Data,
    abi_ok: bool,
    memory: u64,
    source_memory: Option<u64>,
    two_disks: bool,
    copied: Vec<Vec<String>>,
    requests: Vec<String>,
}

impl Default for State {
    fn default() -> Self {
        Self {
            calls: Vec::new(),
            call_times: Vec::new(),
            cancel_at_running: None,
            workload_error: None,
            workload_delay: Duration::ZERO,
            pause_during_workload: false,
            capture_error: None,
            captured_point_delay: Duration::ZERO,
            captured_point_error: None,
            restart_during_capture: false,
            captured_machines: BTreeSet::new(),
            witness_errors: Vec::new(),
            witness_delay: Duration::ZERO,
            before_times: std::collections::VecDeque::new(),
            after_times: std::collections::VecDeque::new(),
            background_pages_per_second: None,
            fail: None,
            cleanup_failure: None,
            hidden_from_get: None,
            ack_lost: None,
            lost_create_absent: false,
            names: BTreeMap::new(),
            replace_region_on_read: false,
            workload_memory_change: None,
            region_revisions: BTreeMap::new(),
            resources: BTreeMap::from([(
                Resource {
                    kind: Kind::Machine,
                    id: SOURCE.into(),
                },
                BTreeMap::from([(LABEL.into(), "a-different-run".into())]),
            )]),
            phases: BTreeMap::from([(SOURCE.into(), Phase::Running)]),
            vmm: untwin_trace::Vmm {
                pid: 7,
                started: 100,
            },
            vmm_after: None,
            vmm_unavailable: false,
            source_point: None,
            source_point_after_read: None,
            relabel_on_stop: false,
            relabel_on_remove: None,
            name_listing_fails: false,
            source_wanted: None,
            source_wanted_after_read: None,
            ordinal: 0,
            cancel_at_workload: None,
            data: Data::default(),
            abi_ok: true,
            memory: MEMORY,
            source_memory: None,
            two_disks: false,
            copied: Vec::new(),
            requests: Vec::new(),
        }
    }
}

impl State {
    fn call(&mut self, name: impl Into<String>) -> Result<()> {
        let name = name.into();
        self.calls.push(name.clone());
        self.call_times.push(tokio::time::Instant::now());
        if self.fail == Some(self.calls.len()) {
            return Err(Failure::measure(name, "injected test failure"));
        }
        Ok(())
    }

    fn resource(&mut self, kind: Kind, run: CreateIdentity<'_>) -> Result<String> {
        self.call(format!("create {}", kind.name()))?;
        self.ordinal += 1;
        let resource = Resource {
            kind,
            id: format!("{}-{}", kind.name(), self.ordinal),
        };
        let name = run.name;
        assert!(!self.names.values().any(|existing| existing == name));
        self.insert(
            resource.clone(),
            name,
            BTreeMap::from([
                (LABEL.into(), run.id.into()),
                (NONCE_LABEL.into(), run.nonce.into()),
            ]),
        );
        if self.ack_lost == Some(kind) {
            if self.lost_create_absent {
                self.resources.remove(&resource);
            }
            let mut error = Failure::measure("create acknowledgment lost", "injected test failure");
            error.outcome_unknown = true;
            return Err(error);
        }
        Ok(resource.id)
    }

    fn insert(&mut self, resource: Resource, name: &str, labels: BTreeMap<String, String>) {
        if resource.kind == Kind::Machine {
            self.phases.insert(resource.id.clone(), Phase::Running);
        }
        self.names.insert(resource.clone(), name.into());
        self.resources.insert(resource, labels);
    }
}

struct TestState {
    directory: PathBuf,
    journal: StateDir,
}

impl Drop for TestState {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.directory);
    }
}

#[derive(Clone)]
struct Fake(Arc<Mutex<State>>, Arc<TestState>);

impl Default for Fake {
    fn default() -> Self {
        let directory =
            std::env::temp_dir().join(format!("untwin-run-test-{}", uuid::Uuid::new_v4()));
        let journal = StateDir::configured(Some(directory.clone()));
        Self(Arc::default(), Arc::new(TestState { directory, journal }))
    }
}

impl Fake {
    fn state(&self) -> std::sync::MutexGuard<'_, State> {
        self.0.lock().unwrap()
    }

    async fn explain(&self) -> Attempt<Measurement> {
        Workflow {
            api: self,
            host: &mut self.clone(),
            cancel: &CancellationToken::new(),
            worker: None,
            settle: Duration::ZERO,
            state: &self.1.journal,
            memory_budget: 512 * 1024 * 1024,
        }
        .explain(SOURCE, POINT)
        .await
    }

    async fn trace(&self, cancel: &CancellationToken) -> Attempt<Measurement> {
        self.trace_with_settle(cancel, Duration::ZERO).await
    }

    async fn trace_with_settle(
        &self,
        cancel: &CancellationToken,
        settle: Duration,
    ) -> Attempt<Measurement> {
        let mut host = self.clone();
        Workflow {
            api: self,
            host: &mut host,
            cancel,
            worker: Some("test-worker"),
            settle,
            state: &self.1.journal,
            memory_budget: 512 * 1024 * 1024,
        }
        .trace(
            POINT,
            Program::Args(&COMMAND.iter().map(|s| (*s).into()).collect::<Vec<_>>()),
        )
        .await
    }

    fn assert_recorded_create(&self, kind: Kind, run: CreateIdentity<'_>) {
        let journal = self.1.journal.read(run.id).unwrap().unwrap();
        let pending = journal.pending_create.unwrap();
        assert_eq!((pending.kind, pending.name.as_str()), (kind, run.name));
        assert_eq!(journal.nonce, run.nonce);
    }

    fn assert_clean(&self) {
        let state = self.state();
        assert_eq!(state.resources.len(), 1);
        assert!(state.resources.keys().any(|resource| resource.id == SOURCE));
    }
}

#[async_trait]
impl Virtax for Fake {
    fn api_address(&self) -> &str {
        "https://test.example"
    }

    async fn point(&self, id: &str) -> Result<Point> {
        let captured = id.starts_with("point-");
        if captured {
            let delay = self.state().captured_point_delay;
            if !delay.is_zero() {
                tokio::time::sleep(delay).await;
            }
        }
        let mut state = self.state();
        state.call("point")?;
        if captured && let Some(error) = &state.captured_point_error {
            return Err(error.clone());
        }
        let mut disks = vec![DiskSpec {
            name: "boot".into(),
            id: "boot-original".into(),
            mount_at: None,
        }];
        if state.two_disks {
            disks.push(DiskSpec {
                name: "data".into(),
                id: "data-original".into(),
                mount_at: Some("/data".into()),
            });
        }
        Ok(Point {
            id: id.into(),
            memory: u128::from(state.memory),
            oci: true,
            x86_64: true,
            disks,
            nets: vec!["eth0".into()],
        })
    }

    async fn machine(&self, id: &str) -> Result<Machine> {
        let mut state = self.state();
        state.call("machine information")?;
        if id == SOURCE && state.source_wanted_after_read.is_some() && state.source_wanted.is_some()
        {
            let run = self.1.journal.list()?.pop().unwrap();
            let journal = self.1.journal.read(&run)?.unwrap();
            assert!(
                journal.pending_create.is_none(),
                "the source phase check precedes the create request"
            );
        }
        Ok(Machine {
            phase: state.phases[id],
            wanted: if id == SOURCE {
                state.source_wanted.unwrap_or(state.phases[id])
            } else {
                state.phases[id]
            },
            from: if id == SOURCE {
                state.source_point.clone()
            } else {
                None
            },
            eth0: Some(Ipv4Addr::new(10, 0, 0, 1)),
            worker: Some("test-worker".into()),
            memory: u128::from(state.memory),
            oci: true,
        })
    }

    async fn create_network(&self, run: CreateIdentity<'_>) -> Result<String> {
        self.assert_recorded_create(Kind::Network, run);
        self.state().resource(Kind::Network, run)
    }

    async fn copy_disk(&self, run: CreateIdentity<'_>, _: &str) -> Result<String> {
        self.assert_recorded_create(Kind::Disk, run);
        self.state().resource(Kind::Disk, run)
    }

    async fn disk_ready(&self, _: &str) -> Result<()> {
        self.state().call("disk ready")
    }

    async fn create_machine(
        &self,
        run: CreateIdentity<'_>,
        point: &Point,
        disks: &[DiskSpec],
        network: &str,
        worker: Option<&str>,
    ) -> Result<String> {
        self.assert_recorded_create(Kind::Machine, run);
        let mut state = self.state();
        let network = Resource {
            kind: Kind::Network,
            id: network.into(),
        };
        assert_eq!(state.resources[&network][LABEL], run.id);
        assert_eq!(state.resources[&network][NONCE_LABEL], run.nonce);
        assert_eq!(worker, Some("test-worker"));
        assert_eq!(disks.len(), point.disks.len());
        assert!(disks.iter().zip(&point.disks).all(|(copy, original)| {
            copy.name == original.name
                && copy.mount_at == original.mount_at
                && copy.id != original.id
                && state.resources[&Resource {
                    kind: Kind::Disk,
                    id: copy.id.clone(),
                }][LABEL]
                    == run.id
        }));
        state
            .copied
            .push(disks.iter().map(|disk| disk.id.clone()).collect());
        state.resource(Kind::Machine, run)
    }

    async fn running(&self, id: &str) -> Result<Machine> {
        {
            let mut state = self.state();
            state.call("wait running")?;
            if let Some(cancel) = state.cancel_at_running.take() {
                tokio::spawn(async move {
                    tokio::time::sleep(Duration::from_secs(1)).await;
                    cancel.cancel();
                });
            }
        }
        self.machine(id).await
    }

    async fn pause(&self, id: &str) -> Result<()> {
        assert_ne!(id, SOURCE);
        let mut state = self.state();
        state.call(format!("pause {id}"))?;
        state.phases.insert(id.into(), Phase::Paused);
        Ok(())
    }

    async fn capture(&self, run: CreateIdentity<'_>, id: &str) -> Result<String> {
        self.assert_recorded_create(Kind::Point, run);
        let mut state = self.state();
        assert_eq!(state.phases[id], Phase::Paused);
        if let Some(error) = &state.capture_error {
            return Err(error.clone());
        }
        let result = state.resource(Kind::Point, run);
        if result.is_ok() || result.as_ref().is_err_and(|error| error.outcome_unknown) {
            state.captured_machines.insert(id.to_owned());
        }
        if result.is_ok() && state.restart_during_capture {
            *state.region_revisions.entry(id.to_owned()).or_default() += 1;
        }
        result
    }

    async fn upload(&self, id: &str, path: &str, executable: &'static [u8]) -> Result<()> {
        assert!(path.starts_with("/tmp/untwin-witness-"));
        assert!(executable.starts_with(b"\x7fELF"));
        self.state().call(format!("upload {id}"))
    }

    async fn exec(&self, id: &str, command: GuestCommand<'_>) -> Result<Vec<u8>> {
        match command {
            GuestCommand::Workload(command) => {
                let name = match command {
                    Program::Args(args) => args[0].as_str(),
                    Program::Script(_) => "script",
                };
                let (cancel, elapsed, paused) = {
                    let mut state = self.state();
                    state.call(format!("workload {name} {id}"))?;
                    assert_eq!(state.phases[id], Phase::Running);
                    if let Some(error) = &state.workload_error {
                        return Err(error.clone());
                    }
                    let elapsed = match name {
                        "before" => state.before_times.pop_front(),
                        "after" => state.after_times.pop_front(),
                        _ => None,
                    }
                    .unwrap_or(state.workload_delay);
                    (
                        state.cancel_at_workload.clone(),
                        elapsed,
                        state.pause_during_workload,
                    )
                };
                if let Some(cancel) = cancel {
                    cancel.cancel();
                    std::future::pending::<()>().await;
                }
                if !elapsed.is_zero() {
                    tokio::time::sleep(elapsed).await;
                }
                if paused {
                    self.state().phases.insert(id.into(), Phase::Paused);
                    std::future::pending::<()>().await;
                }
                Ok(Vec::new())
            }
            GuestCommand::Witness {
                path,
                request,
                max_output,
            } => {
                assert!(path.starts_with("/tmp/untwin-witness-"));
                let (delay, reply) = {
                    let mut state = self.state();
                    state.call(format!("witness {id}"))?;
                    state.requests.push(String::from_utf8(request).unwrap());
                    if !state.witness_errors.is_empty() {
                        return Err(state.witness_errors.remove(0));
                    }
                    if state.data.witness.len() > max_output {
                        return Err(Failure::memory_limit());
                    }
                    (
                        state.witness_delay,
                        state.data.witness.as_bytes().to_owned(),
                    )
                };
                if !delay.is_zero() {
                    tokio::time::sleep(delay).await;
                }
                Ok(reply)
            }
        }
    }

    async fn list_by_name(&self, kind: Kind, name: &str) -> Result<Vec<String>> {
        let mut state = self.state();
        state.call(format!("list by name {}", kind.name()))?;
        if state.name_listing_fails {
            return Err(Failure::measure(
                "Cannot list by name",
                "injected test failure",
            ));
        }
        Ok(state
            .resources
            .keys()
            .filter(|item| {
                item.kind == kind && state.names.get(item).is_some_and(|value| value == name)
            })
            .map(|item| item.id.clone())
            .collect())
    }

    async fn inspect(&self, item: &Resource) -> Result<Option<ResourceState>> {
        let mut state = self.state();
        state.call(format!("inspect {} {}", item.kind.name(), item.id))?;
        if state.hidden_from_get == Some(item.kind) {
            return Ok(None);
        }
        Ok(state.resources.get(item).map(|labels| ResourceState {
            labels: labels.clone(),
            needs_stop: item.kind == Kind::Machine && state.phases[&item.id] != Phase::Stopped,
        }))
    }

    async fn stop(&self, id: &str) -> Result<()> {
        let mut state = self.state();
        state.call(format!("stop {id}"))?;
        state.phases.insert(id.into(), Phase::Stopped);
        if state.relabel_on_stop {
            state
                .resources
                .get_mut(&Resource {
                    kind: Kind::Machine,
                    id: id.into(),
                })
                .unwrap()
                .insert(NONCE_LABEL.into(), "an-unrelated-nonce".into());
        }
        Ok(())
    }

    async fn remove(&self, item: &Resource) -> Result<bool> {
        let mut state = self.state();
        state.call(format!("remove {} {}", item.kind.name(), item.id))?;
        if state.cleanup_failure == Some(item.kind) {
            return Err(Failure::measure(
                "cleanup removal failed",
                "injected test failure",
            ));
        }
        if !state.resources.contains_key(item) {
            return Ok(false);
        }
        if item.kind == Kind::Machine {
            assert_eq!(state.phases[&item.id], Phase::Stopped);
        }
        if state.relabel_on_remove == Some(item.kind) {
            state.resources.get_mut(item).unwrap().clear();
        } else {
            state.resources.remove(item);
        }
        Ok(true)
    }
}

impl HostRead for Fake {
    fn preflight(&mut self) -> Result<()> {
        let mut state = self.state();
        state.call("host preflight")?;
        if !state.abi_ok {
            return Err(Failure::host("invalid ABI", "expected ABI 2"));
        }
        Ok(())
    }

    fn region(&mut self, id: &str) -> Result<Listed> {
        let mut state = self.state();
        state.call(format!("region {id}"))?;
        let mut region = Listed {
            size: if id == SOURCE {
                state.source_memory.unwrap_or(state.memory)
            } else {
                state.memory
            },
            ..Listed::default()
        };
        region.region[..id.len()].copy_from_slice(id.as_bytes());
        let revision = state.region_revisions.get(id).copied().unwrap_or_default();
        *region.region.last_mut().unwrap() = revision;
        region.own = region.region;
        region.own[62] = u8::from(state.captured_machines.contains(id));
        if let Some(change) = state.workload_memory_change
            && state.calls.iter().any(|call| {
                call.starts_with("workload ")
                    && call
                        .rsplit_once(' ')
                        .is_some_and(|(_, machine)| machine == id)
            })
        {
            match change {
                MemoryChange::Region => region.region[63] ^= 1,
                MemoryChange::Own => region.own[63] ^= 1,
                MemoryChange::Size => region.size += PAGE as u64,
            }
        }
        Ok(region)
    }

    fn holds(&mut self, region: &Listed) -> Result<Vec<Run>> {
        let mut state = self.state();
        state.call("holds")?;
        let id = name(region);
        if let Some(rate) = state.background_pages_per_second {
            if state.phases[id] == Phase::Running {
                return Ok(Vec::new());
            }
            let before = state.calls[..state.calls.len() - 1]
                .iter()
                .rposition(|call| call == "holds")
                .unwrap();
            let elapsed = state
                .call_times
                .last()
                .unwrap()
                .duration_since(state.call_times[before]);
            let commanded = state.calls[before + 1..]
                .iter()
                .any(|call| call.starts_with("workload "));
            return Ok(vec![Run {
                first: 0,
                count: rate * elapsed.as_secs() + if commanded { 20 } else { 0 },
            }]);
        }
        Ok(if state.phases[id] != Phase::Running {
            state.data.after.clone()
        } else {
            state.data.before.clone()
        })
    }

    fn read(&mut self, region: &Listed, _: u64, bytes: &mut [u8]) -> Result<()> {
        let mut state = self.state();
        let id = name(region);
        state.call(format!("read {id}"))?;
        if id == SOURCE
            && let Some(wanted) = state.source_wanted_after_read
        {
            state.source_wanted = Some(wanted);
        }
        if id == SOURCE
            && let Some(point) = state.source_point_after_read.take()
        {
            state.source_point = Some(point);
        }
        let current = state.region_revisions.get(id).copied().unwrap_or_default();
        if region.region.last() != Some(&current) {
            return Err(Failure::measure(
                "Cannot read stale test region",
                "its name changed",
            ));
        }
        if state.replace_region_on_read {
            *state.region_revisions.entry(id.into()).or_default() += 1;
        }
        bytes.fill(0);
        // The recording does not contain byte reads.
        for page in bytes.as_chunks_mut::<PAGE>().0 {
            page[0] = if id == "machine-3" { 1 } else { 2 };
        }
        Ok(())
    }

    fn resolve_vmm(&mut self, _: Ipv4Addr) -> Result<untwin_trace::Vmm> {
        let mut state = self.state();
        state.call("resolve VMM")?;
        if state.vmm_unavailable {
            return Err(Failure::vmm("VIRTAX_TAPS was not found"));
        }
        if state.calls.iter().any(|call| call.starts_with("workload "))
            && let Some(vmm) = state.vmm_after
        {
            return Ok(vmm);
        }
        Ok(state.vmm)
    }

    fn attach(&mut self, pid: u32) -> Result<Box<dyn FaultTrace>> {
        self.state().call("attach")?;
        Ok(Box::new(FakeTrace(self.clone(), pid)))
    }
}

fn name(region: &Listed) -> &str {
    let end = region.region.iter().position(|&byte| byte == 0).unwrap();
    std::str::from_utf8(&region.region[..end]).unwrap()
}

struct FakeTrace(Fake, u32);

impl FaultTrace for FakeTrace {
    fn stop(&mut self) -> Result<()> {
        self.0.state().call("detach")
    }
    fn snapshot(&mut self) -> Result<(Vec<Fault>, u64)> {
        let mut state = self.0.state();
        state.call("snapshot")?;
        Ok((
            state
                .data
                .faults
                .iter()
                .filter(|fault| fault.tgid == self.1)
                .copied()
                .collect(),
            state.data.lost,
        ))
    }
}

impl Drop for FakeTrace {
    fn drop(&mut self) {
        let _ = self.0.state().call("drop trace");
    }
}

#[tokio::test]
async fn trace_pauses_both_memory_sources_and_only_uploads_to_the_witness() {
    let fake = Fake::default();
    let attempt = fake.trace(&CancellationToken::new()).await;
    let report = attempt.result.unwrap().report;
    assert_eq!(
        (
            report.private_before,
            report.grown,
            report.named,
            report.unnamed
        ),
        (1, 2, 1, 1)
    );
    assert_eq!(report.pages[0].attribution.change, ReportChange::Counter);
    let state = fake.state();
    assert_eq!(
        &state.calls[..32],
        &[
            "host preflight",
            "point",
            "create network",
            "create disk",
            "disk ready",
            "create machine",
            "wait running",
            "machine information",
            "pause machine-3",
            "region machine-3",
            "create disk",
            "disk ready",
            "create machine",
            "wait running",
            "machine information",
            "region machine-5",
            "machine information",
            "resolve VMM",
            "attach",
            "holds",
            "workload pgbench machine-5",
            "pause machine-5",
            "detach",
            "snapshot",
            "drop trace",
            "machine information",
            "resolve VMM",
            "region machine-5",
            "holds",
            "create point",
            "point",
            "create disk",
        ]
    );
    assert!(state.calls.windows(7).any(|calls| calls
        == [
            "upload machine-8",
            "witness machine-8",
            "region machine-5",
            "read machine-3",
            "read machine-5",
            "region machine-3",
            "region machine-5",
        ]));
    assert_eq!(state.requests, ["P 2\nP 3\nR 2 10\nEND\n"]);
    drop(state);
    assert!(!attempt.cleanup.failed());
    assert_eq!(attempt.cleanup.removed.len(), 8);
    fake.assert_clean();
}

#[tokio::test]
async fn all_acquired_resources_are_cleaned_after_each_fallible_stage() {
    let baseline = Fake::default();
    baseline
        .trace(&CancellationToken::new())
        .await
        .result
        .unwrap();
    let steps = baseline.state().calls.clone();
    for (index, name) in steps
        .iter()
        .enumerate()
        .take_while(|(_, name)| !name.starts_with("inspect "))
    {
        if name == "drop trace" {
            continue;
        }
        let fake = Fake::default();
        fake.state().fail = Some(index + 1);
        let attempt = fake.trace(&CancellationToken::new()).await;
        assert!(
            attempt.result.as_ref().is_err()
                || attempt.result.is_ok_and(
                    |result| !result.issues.is_empty() || result.versus_fork_reason.is_some()
                ),
            "{name}"
        );
        assert!(!attempt.cleanup.failed(), "{name}");
        fake.assert_clean();
    }
}

#[tokio::test(start_paused = true)]
async fn g2_measurement_reports_a_lost_create_reply() {
    let fake = Fake::default();
    fake.state().ack_lost = Some(Kind::Machine);
    let attempt = fake.trace(&CancellationToken::new()).await;
    assert_eq!(attempt.result.err().unwrap().code, 1);
    assert_machine_untouched(&fake, "machine-3");
    let (doc, _) = cleanup_document(attempt.cleanup, 1);
    assert_eq!(doc["verified"], false);
    assert_eq!(doc["unanswered_create"]["kind"], "machine");
    assert!(
        fake.1
            .journal
            .read(doc["run_id"].as_str().unwrap())
            .unwrap()
            .is_some()
    );
}

#[tokio::test]
async fn cleanup_reports_ids_and_continues_after_a_removal_failure() {
    let fake = Fake::default();
    fake.state().cleanup_failure = Some(Kind::Disk);
    let attempt = fake.trace(&CancellationToken::new()).await;
    let run = attempt.cleanup.run_id.clone();
    assert_eq!(attempt.cleanup.remaining.len(), 3);
    assert_eq!(attempt.cleanup.removed.len(), 5);
    let mut output = Output::default();
    output.measurement(attempt.result.unwrap());
    output.cleaned(attempt.cleanup);
    assert_eq!(output.code, 1);
    assert!(
        output
            .diagnostics()
            .contains(&format!("untwin clean --run {run}"))
    );
    assert!(output.diagnostics().contains("Remaining disk disk-2"));
    fake.state().cleanup_failure = None;
    assert_eq!(
        clean(&fake, &fake.1.journal, &run, false)
            .await
            .unwrap()
            .removed
            .len(),
        3
    );
    fake.assert_clean();
}

#[tokio::test]
async fn ctrl_c_drops_the_collector_and_cleans_up() {
    let fake = Fake::default();
    let token = CancellationToken::new();
    fake.state().cancel_at_workload = Some(token.clone());
    let attempt = fake.trace(&token).await;
    assert_eq!(attempt.result.err().unwrap().what, "Operation interrupted");
    assert!(fake.state().calls.iter().any(|call| call == "drop trace"));
    assert_eq!(attempt.cleanup.removed.len(), 5);
    fake.assert_clean();
}

#[tokio::test(start_paused = true)]
async fn paused_workload_cannot_hold_up_trace_cleanup() {
    let fake = Fake::default();
    {
        let mut state = fake.state();
        state.pause_during_workload = true;
        state.workload_delay = Duration::from_secs(4);
    }
    let attempt = tokio::time::timeout(
        Duration::from_secs(20),
        fake.trace(&CancellationToken::new()),
    )
    .await
    .unwrap();
    let error = attempt.result.err().unwrap();
    assert_eq!(error.what, "The workload failed");
    assert_eq!(
        error.why,
        "the machine cannot do this in the phase it is in"
    );
    let state = fake.state();
    assert!(state.calls.iter().any(|call| call == "drop trace"));
    assert!(!state.calls.iter().any(|call| call == "create point"));
    drop(state);
    assert!(attempt.cleanup.verified);
    assert_eq!(attempt.cleanup.removed.len(), 5);
    fake.assert_clean();
}

#[tokio::test(start_paused = true)]
async fn running_workload_can_exceed_the_api_call_deadline() {
    let fake = Fake::default();
    let duration = crate::backend::API_CALL + Duration::from_secs(5);
    fake.state().workload_delay = duration;
    let started = tokio::time::Instant::now();
    let attempt = fake.trace(&CancellationToken::new()).await;
    assert!(started.elapsed() >= duration);
    assert!(attempt.result.unwrap().complete);
    assert!(attempt.cleanup.verified);
    fake.assert_clean();
}

#[tokio::test(start_paused = true)]
async fn capture_wait_is_bounded_and_the_recorded_point_is_removed() {
    for ready in [true, false] {
        let fake = Fake::default();
        fake.state().captured_point_delay = if ready {
            Duration::from_secs(2)
        } else {
            crate::backend::READY + Duration::from_secs(1)
        };
        let attempt = fake.trace(&CancellationToken::new()).await;
        let measurement = attempt.result.unwrap();
        assert_eq!(measurement.complete, ready);
        if !ready {
            let [issue] = measurement.issues.as_slice() else {
                panic!("expected a single witness error");
            };
            assert_eq!(issue.code, 4);
            assert!(
                issue
                    .why
                    .contains("Virtax did not finish within 600 seconds")
            );
            assert!(fake.state().requests.is_empty());
        }
        assert!(attempt.cleanup.verified);
        assert!(
            attempt
                .cleanup
                .removed
                .iter()
                .any(|r| r.kind == Kind::Point)
        );
        fake.assert_clean();
    }
}

#[tokio::test]
async fn unanswered_capture_keeps_the_journal_and_only_removes_known_ids() {
    let fake = Fake::default();
    fake.state().ack_lost = Some(Kind::Point);
    let attempt = fake.trace(&CancellationToken::new()).await;
    let measurement = attempt.result.unwrap();
    assert!(!measurement.complete);
    assert_eq!(measurement.issues[0].code, 4);
    assert!(fake.state().requests.is_empty());
    assert!(!attempt.cleanup.verified);
    assert_eq!(attempt.cleanup.removed.len(), 5);
    let pending = attempt.cleanup.unanswered_create.unwrap();
    assert_eq!(pending.kind, Some(Kind::Point));
    assert_eq!(pending.candidates.unwrap(), ["point-6"]);
    let journal = fake
        .1
        .journal
        .read(&attempt.cleanup.run_id)
        .unwrap()
        .unwrap();
    assert_eq!(journal.pending_create.unwrap().kind, Kind::Point);
    assert!(
        !fake
            .state()
            .calls
            .iter()
            .any(|call| call == "remove point point-6")
    );
}

#[tokio::test]
async fn restarted_capture_source_does_not_supply_bytes_or_witness_facts() {
    for point_failed in [true, false] {
        let fake = Fake::default();
        {
            let mut state = fake.state();
            state.restart_during_capture = true;
            if point_failed {
                state.captured_point_error = Some(Failure::measure(
                    "Cannot fork the point",
                    "the point failed or its contents are in doubt",
                ));
            }
        }
        let attempt = fake.trace(&CancellationToken::new()).await;
        let measurement = attempt.result.unwrap();
        assert_eq!(measurement.report.grown, 2);
        assert!(!measurement.complete);
        assert_eq!(measurement.issues[0].code, 4);
        assert!(measurement.owners_seen.is_none());
        assert!(measurement.report.pages.iter().all(|page| {
            page.attribution.change == ReportChange::Unknown
                && page.attribution.writer.sym.is_none()
                && page.attribution.owner
                    == untwin_core::Owner::Label(untwin_core::OwnerLabel::Unknown)
        }));
        assert_eq!(fake.state().requests.is_empty(), point_failed);
        assert!(attempt.cleanup.verified);
        assert!(
            attempt
                .cleanup
                .removed
                .iter()
                .any(|r| r.kind == Kind::Point)
        );
        fake.assert_clean();
    }
}

#[tokio::test]
async fn disk_in_doubt_capture_refusal_cleans_up_without_a_witness() {
    let fake = Fake::default();
    let conflict = virtax::Conflict::DiskInDoubt {
        disk: "dsk_test".into(),
    };
    fake.state().capture_error = Some(Failure::measure(
        "Cannot capture the paused machine",
        conflict.reason(),
    ));
    let attempt = fake.trace(&CancellationToken::new()).await;
    let report = attempt.result.unwrap();
    assert_eq!(report.report.grown, 2);
    assert!(!report.complete);
    assert!(report.issues[0].why.contains(conflict.reason()));
    assert!(fake.state().requests.is_empty());
    assert!(attempt.cleanup.verified);
    assert!(attempt.cleanup.unanswered_create.is_none());
    assert_eq!(attempt.cleanup.removed.len(), 5);
    fake.assert_clean();
}

#[tokio::test]
async fn trace_reports_lost_faults_with_exit_four() {
    for has_faults in [true, false] {
        let fake = Fake::default();
        {
            let mut state = fake.state();
            state.data.lost = 37;
            if !has_faults {
                state.data.faults.clear();
                state.data.witness = state
                    .data
                    .witness
                    .lines()
                    .filter(|line| !line.contains("\"t\":\"rip\""))
                    .collect::<Vec<_>>()
                    .join("\n")
                    .replace("\"rips\":1", "\"rips\":0");
            }
        }
        let mut output = Output::default();
        output.measurement(fake.trace(&CancellationToken::new()).await.result.unwrap());
        assert_eq!(output.code, 4);
        assert_eq!(output.reports[0].report.lost, 37);
        assert_eq!(output.reports[0].report.named, u64::from(has_faults));
        fake.assert_clean();
    }
}

#[tokio::test]
async fn missing_witness_retains_page_counts_and_fails_with_exit_four() {
    let fake = Fake::default();
    fake.state().data.witness = EMPTY_WITNESS.into();
    let mut output = Output::default();
    output.measurement(fake.trace(&CancellationToken::new()).await.result.unwrap());
    assert_eq!(output.code, 4);
    assert_eq!(output.reports[0].report.named, 1);
    assert_eq!(output.reports[0].report.grown, 2);
    assert!(output.diagnostics().contains("truncated"));
    fake.assert_clean();
}

#[tokio::test(start_paused = true)]
async fn stalled_witness_exec_reaches_its_deadline_and_is_cleaned_up() {
    let fake = Fake::default();
    fake.state().witness_delay = Duration::from_secs(301);
    let attempt = fake.trace(&CancellationToken::new()).await;
    let report = attempt.result.unwrap();
    assert!(!report.complete);
    assert_eq!(report.report.grown, 2);
    assert_eq!(report.issues[0].code, 4);
    assert!(
        report.issues[0]
            .why
            .contains("Virtax did not finish within 300 seconds")
    );
    assert!(report.owners_seen.is_none());
    assert_eq!(fake.state().requests.len(), 1);
    assert!(attempt.cleanup.verified);
    assert_eq!(attempt.cleanup.removed.len(), 8);
    fake.assert_clean();
}

#[tokio::test]
async fn abi_mismatch_exits_three_before_virtax_is_used() {
    let fake = Fake::default();
    fake.state().abi_ok = false;
    let attempt = fake.trace(&CancellationToken::new()).await;
    assert_eq!(attempt.result.err().unwrap().code, 3);
    assert_eq!(fake.state().calls, ["host preflight"]);
}

#[tokio::test]
async fn point_over_three_gib_is_refused_before_allocation() {
    let fake = Fake::default();
    fake.state().memory = 3 * 1024 * 1024 * 1024 + 4096;
    let attempt = fake.trace(&CancellationToken::new()).await;
    assert_eq!(attempt.result.err().unwrap().code, 3);
    assert_eq!(fake.state().calls, ["host preflight", "point"]);
}

#[tokio::test]
async fn unrelated_running_vmm_does_not_supply_the_writer() {
    let fake = Fake::default();
    fake.state().data.faults.extend([
        Fault {
            tgid: 99,
            pfn: 2,
            rip: 0x99,
            first_ns: 0,
            hits: 7,
        },
        Fault {
            tgid: 99,
            pfn: 800,
            rip: 0x99,
            first_ns: 0,
            hits: 7,
        },
    ]);
    let attempt = fake.trace(&CancellationToken::new()).await;
    assert_eq!(
        attempt.result.unwrap().report.pages[0]
            .attribution
            .writer
            .sym
            .as_deref(),
        Some("PinBuffer")
    );
    assert_eq!(fake.state().requests, ["P 2\nP 3\nR 2 10\nEND\n"]);
    fake.assert_clean();
}

#[tokio::test]
async fn copies_and_attaches_both_disks_for_each_of_the_three_forks() {
    let fake = Fake::default();
    fake.state().two_disks = true;
    let attempt = fake.trace(&CancellationToken::new()).await;
    attempt.result.unwrap();
    let state = fake.state();
    assert_eq!(state.copied.len(), 3);
    assert!(state.copied.iter().all(|disks| disks.len() == 2));
    assert_eq!(
        state.copied.iter().flatten().collect::<BTreeSet<_>>().len(),
        6
    );
    drop(state);
    fake.assert_clean();
}

#[tokio::test]
async fn guest_control_characters_are_escaped_in_all_human_columns() {
    let fake = Fake::default();
    {
        let mut state = fake.state();
        state.data.witness = state
            .data
            .witness
            .replace("postgres", "pg\\u001b[31m")
            .replace("/data", "/d\\u0007ata")
            .replace("PinBuffer", "Pin\\u009bbuffer");
    }
    let mut output = Output::default();
    output.measurement(fake.trace(&CancellationToken::new()).await.result.unwrap());
    let table = output.text(None, false);
    for code in ["\\u{001b}", "\\u{0007}", "\\u{009b}"] {
        assert!(table.contains(code), "{table}");
    }
    assert!(
        table
            .lines()
            .all(|line| !line.chars().any(char::is_control) && line.width() <= 100)
    );
    assert!(output.mcp_json(0)["truncated"].as_bool().unwrap());
    assert_eq!(output.mcp_json(0)["rows_total"], 2);
}

#[tokio::test]
async fn compare_rotates_each_arm_and_returns_no_verdict_if_a_run_fails() {
    let fake = Fake::default();
    let mut host = fake.clone();
    let cancel = CancellationToken::new();
    let before = ["before".into()];
    let after = ["after".into()];
    let options = || CompareOptions {
        point: POINT,
        point_after: None,
        before: Program::Args(&before),
        after: Program::Args(&after),
        repeat: 4,
        idle_seconds: Some(0),
    };
    let (result, cleanup) = Workflow {
        api: &fake,
        host: &mut host,
        cancel: &cancel,
        worker: Some("test-worker"),
        settle: Duration::ZERO,
        state: &fake.1.journal,
        memory_budget: 512 * 1024 * 1024,
    }
    .compare(options())
    .await;
    assert_eq!(
        result.unwrap().samples,
        [vec![2; 4], vec![2; 4], vec![2; 4], vec![2; 4]]
    );
    assert_eq!(cleanup.len(), 16);
    fake.assert_clean();
    let calls = fake.state().calls.clone();
    let arms: Vec<_> = calls
        .split(|call| call == "create network")
        .skip(1)
        .map(|run| {
            run.iter()
                .find_map(|call| {
                    call.strip_prefix("workload ")
                        .and_then(|rest| rest.split_whitespace().next())
                })
                .unwrap_or("idle")
        })
        .collect();
    assert_eq!(
        arms,
        [
            "before", "after", "idle", "idle", "after", "idle", "idle", "before", "idle", "idle",
            "before", "after", "idle", "before", "after", "idle",
        ]
    );
    let fail = calls
        .iter()
        .position(|call| call.starts_with("workload after"))
        .unwrap()
        + 1;
    let fake = Fake::default();
    fake.state().fail = Some(fail);
    let mut host = fake.clone();
    let (result, cleanup) = Workflow {
        api: &fake,
        host: &mut host,
        cancel: &cancel,
        worker: Some("test-worker"),
        settle: Duration::ZERO,
        state: &fake.1.journal,
        memory_budget: 512 * 1024 * 1024,
    }
    .compare(options())
    .await;
    assert!(result.is_err());
    assert_eq!(cleanup.len(), 2);
    fake.assert_clean();
}

#[tokio::test]
async fn recorded_postgres_fork_flows_through_the_adapters_into_table_and_json() {
    fn unzip(input: &[u8]) -> String {
        let mut text = String::new();
        GzDecoder::new(input).read_to_string(&mut text).unwrap();
        text
    }
    #[derive(Deserialize)]
    struct Recording {
        holds_before: Vec<Range>,
        holds_after: Vec<Range>,
        faults: Vec<RecordedFault>,
        lost: u64,
    }
    #[derive(Deserialize)]
    struct Range {
        from: u64,
        size: u64,
    }
    #[derive(Deserialize)]
    struct RecordedFault {
        tgid: u32,
        pfn: u64,
        rip: u64,
        first_ns: u64,
        hits: u32,
    }

    fn runs(ranges: Vec<Range>) -> Vec<Run> {
        runs_from_bytes(
            &ranges
                .into_iter()
                .map(|range| (range.from, range.size))
                .collect::<Vec<_>>(),
        )
        .unwrap()
    }
    let probe = unzip(include_bytes!(
        "../../../fixtures/postgres_fork/probe.json.gz"
    ));
    let witness = unzip(include_bytes!(
        "../../../fixtures/postgres_fork/witness.jsonl.gz"
    ));
    let probe: Recording = serde_json::from_str(&probe).unwrap();
    let fake = Fake::default();
    fake.state().vmm.pid = 74538;
    fake.state().data = Data {
        before: runs(probe.holds_before),
        after: runs(probe.holds_after),
        faults: probe
            .faults
            .into_iter()
            .map(|fault| Fault {
                tgid: fault.tgid,
                pfn: fault.pfn,
                rip: fault.rip,
                first_ns: fault.first_ns,
                hits: fault.hits,
            })
            .collect(),
        lost: probe.lost,
        witness,
    };
    let attempt = fake.trace(&CancellationToken::new()).await;
    let mut output = Output::default();
    output.measurement(attempt.result.unwrap());
    output.cleaned(attempt.cleanup);
    let human = output.text(None, false);
    assert!(human.contains("13891 grown"));
    assert!(human.contains("13885 named"));
    assert!(human.contains("kernel, clearing a page"));
    assert!(human.lines().all(|line| line.width() <= 100));
    let mut raw = Vec::new();
    output.write_json(&mut raw, false).unwrap();
    let parsed: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(
        (
            parsed["grown"].as_u64(),
            parsed["named"].as_u64(),
            parsed["lost"].as_u64()
        ),
        (Some(13891), Some(13885), Some(0))
    );
    assert_eq!(parsed["pages"].as_array().unwrap().len(), 13891);
    let rows = parsed["rows"].as_array().unwrap();
    assert_eq!(
        rows.iter()
            .map(|row| row["pages"].as_u64().unwrap())
            .sum::<u64>(),
        13891
    );
    assert!(
        rows.windows(2)
            .all(|pair| pair[0]["pages"].as_u64() >= pair[1]["pages"].as_u64())
    );
    assert!(output.mcp_json(20)["truncated"].as_bool().unwrap());
    fake.assert_clean();
}

#[tokio::test(start_paused = true)]
async fn trace_waits_after_each_fork_is_running_before_using_it() {
    let fake = Fake::default();
    let attempt = fake
        .trace_with_settle(&CancellationToken::new(), Duration::from_secs(6))
        .await;
    assert!(attempt.result.is_ok());
    let state = fake.state();
    let started: Vec<_> = state
        .calls
        .iter()
        .enumerate()
        .filter(|(_, call)| *call == "wait running")
        .map(|(i, _)| state.call_times[i])
        .collect();
    assert_eq!(started.len(), 3);
    for (running, use_fork) in
        started
            .into_iter()
            .zip(["pause machine-3", "attach", "upload machine-8"])
    {
        let used = state
            .calls
            .iter()
            .position(|call| call == use_fork)
            .unwrap();
        assert_eq!(
            state.call_times[used] - running,
            Duration::from_secs(6),
            "{use_fork}"
        );
    }
}

#[tokio::test(start_paused = true)]
async fn cancellation_during_settle_cleans_the_fork_before_using_it() {
    let fake = Fake::default();
    let cancel = CancellationToken::new();
    fake.state().cancel_at_running = Some(cancel.clone());
    let attempt = fake
        .trace_with_settle(&cancel, Duration::from_secs(6))
        .await;
    assert_eq!(attempt.result.err().unwrap().what, "Operation interrupted");
    assert!(
        !fake
            .state()
            .calls
            .iter()
            .any(|call| call.starts_with("pause"))
    );
    assert_eq!(attempt.cleanup.removed.len(), 3);
    fake.assert_clean();
}

fn unreachable_exec(what: &'static str) -> Failure {
    crate::sdk::exec_error(
        what,
        virtax::Error::Unavailable(virtax::Unavailable::Unreachable {
            machine: "mch_private".into(),
        }),
    )
}

#[tokio::test(start_paused = true)]
async fn only_unreachable_witness_exec_is_retried_up_to_three_times() {
    let unreachable = || unreachable_exec("The witness failed");
    let other = || Failure::measure("The witness failed", "the control API is unavailable");
    for (errors, tries, succeeded) in [
        (vec![unreachable(); 3], 4, true),
        (vec![unreachable(); 4], 4, false),
        (vec![other(), unreachable()], 1, false),
        (vec![unreachable(), other(), unreachable()], 2, false),
    ] {
        let fake = Fake::default();
        fake.state().witness_errors = errors;
        let attempt = fake.trace(&CancellationToken::new()).await;
        let issues = attempt.result.unwrap().issues;
        assert_eq!(issues.is_empty(), succeeded, "{issues:?}");
        assert_eq!(fake.state().requests.len(), tries);
        assert!(
            fake.state()
                .requests
                .windows(2)
                .all(|requests| requests[0] == requests[1])
        );
        fake.assert_clean();
    }
}

#[tokio::test]
async fn unreachable_workload_is_not_retried() {
    let fake = Fake::default();
    fake.state().workload_error = Some(unreachable_exec("The workload failed"));
    let attempt = fake.trace(&CancellationToken::new()).await;
    let error = attempt.result.err().unwrap();
    assert_eq!(
        fake.state()
            .calls
            .iter()
            .filter(|call| call.starts_with("workload "))
            .count(),
        1
    );
    assert!(error.why.contains("--settle"), "{error:?}");
    fake.assert_clean();
}

#[tokio::test(start_paused = true)]
async fn automatic_idle_uses_each_running_median_and_rotates_the_arms() {
    let fake = Fake::default();
    fake.state().before_times = [2, 7, 4].map(Duration::from_secs).into();
    fake.state().after_times = [1, 5, 3].map(Duration::from_secs).into();
    let mut host = fake.clone();
    let before = ["before".into()];
    let after = ["after".into()];
    let (result, cleanups) = Workflow {
        api: &fake,
        host: &mut host,
        cancel: &CancellationToken::new(),
        worker: Some("test-worker"),
        settle: Duration::from_secs(6),
        state: &fake.1.journal,
        memory_budget: 512 * 1024 * 1024,
    }
    .compare(CompareOptions {
        point: POINT,
        point_after: None,
        before: Program::Args(&before),
        after: Program::Args(&after),
        repeat: 3,
        idle_seconds: None,
    })
    .await;
    let compared = result.unwrap();
    assert_eq!(
        compared.idle_times,
        [2.0, 2.0, 4.5].map(Duration::from_secs_f64)
    );
    assert_eq!(
        compared.idle_after_times,
        [1, 3, 3].map(Duration::from_secs)
    );
    assert_eq!(
        compared.samples,
        [vec![2; 3], vec![2; 3], vec![2; 3], vec![2; 3]]
    );
    let output = Output {
        comparison: Some(compared),
        ..Output::default()
    };
    assert_eq!(
        output.mcp_json(20)["idle_sample_seconds"],
        json!([2.0, 2.0, 4.5])
    );
    assert_eq!(output.mcp_json(20)["idle_seconds"], 4.5);
    assert_eq!(
        output.mcp_json(20)["idle_after_sample_seconds"],
        json!([1.0, 3.0, 3.0])
    );
    assert_eq!(
        output.mcp_json(20)["comparison"]["idle_after"]["median"],
        2.0
    );
    assert!(
        output
            .text(None, false)
            .lines()
            .any(|line| line.starts_with("idle_after "))
    );
    assert!(!output.text(None, false).contains(EXPLAIN_CAPTURE_LIMIT));
    assert!(
        !output.mcp_json(20)["known_limits"]
            .as_array()
            .unwrap()
            .contains(&json!(EXPLAIN_CAPTURE_LIMIT))
    );
    assert_eq!(cleanups.len(), 12);
    let state = fake.state();
    for (i, _) in state
        .calls
        .iter()
        .enumerate()
        .filter(|(_, call)| *call == "wait running")
    {
        assert_eq!(state.calls[i + 2].split_whitespace().next(), Some("region"));
        assert_eq!(
            state.call_times[i + 2] - state.call_times[i],
            Duration::from_secs(6)
        );
    }
    let mut arms = Vec::new();
    for (i, _) in state
        .calls
        .iter()
        .enumerate()
        .filter(|(_, call)| call.starts_with("pause "))
    {
        let span = state.call_times[i] - state.call_times[i - 1];
        let arm = match state.calls[i - 1].split_whitespace().collect::<Vec<_>>()[..] {
            ["workload", "before", _] => ("before", span.as_secs_f64()),
            ["workload", "after", _] => ("after", span.as_secs_f64()),
            ["holds"] => ("idle", span.as_secs_f64()),
            _ => panic!("unexpected event before pause"),
        };
        arms.push(arm);
    }
    assert_eq!(
        arms,
        [
            ("before", 2.0),
            ("after", 1.0),
            ("idle", 1.0),
            ("idle", 2.0),
            ("after", 5.0),
            ("idle", 3.0),
            ("idle", 2.0),
            ("before", 7.0),
            ("idle", 3.0),
            ("idle", 4.5),
            ("before", 4.0),
            ("after", 3.0),
        ]
    );
}

#[tokio::test(start_paused = true)]
async fn g4_a_shorter_command_with_equal_workload_growth_is_not_better() {
    let fake = Fake::default();
    {
        let mut state = fake.state();
        state.before_times = [Duration::from_secs(10); 3].into();
        state.workload_delay = Duration::from_secs(1);
        state.background_pages_per_second = Some(10);
    }
    let before = ["before".into()];
    let after = ["after".into()];
    let (result, cleanups) = Workflow {
        api: &fake,
        host: &mut fake.clone(),
        cancel: &CancellationToken::new(),
        worker: Some("test-worker"),
        settle: Duration::ZERO,
        state: &fake.1.journal,
        memory_budget: 512 * 1024 * 1024,
    }
    .compare(CompareOptions {
        point: POINT,
        point_after: None,
        before: Program::Args(&before),
        after: Program::Args(&after),
        repeat: 3,
        idle_seconds: None,
    })
    .await;
    let result = result.unwrap();
    assert_eq!(
        result.samples,
        [vec![100; 3], vec![120; 3], vec![30; 3], vec![10; 3]]
    );
    assert_eq!(result.comparison.caused_before, 20.0);
    assert_eq!(result.comparison.caused_after, 20.0);
    assert_eq!(result.comparison.saved_percent, Some(0.0));
    assert_eq!(result.comparison.verdict, untwin_core::Verdict::NotShown);
    assert!(cleanups.iter().all(|cleanup| cleanup.verified));
    fake.assert_clean();
}

#[tokio::test]
async fn explain_capture_limit_in_text_and_json_even_at_zero() {
    let fake = Fake::default();
    let trace = fake.trace(&CancellationToken::new()).await.result.unwrap();
    fake.state().phases.insert(SOURCE.into(), Phase::Paused);
    let nonzero = fake.explain().await.result.unwrap();
    assert!(nonzero.report.private_after > 0);
    fake.state().data.after.clear();
    let zero = fake.explain().await.result.unwrap();
    assert_eq!(zero.report.private_after, 0);

    for (measurement, expected) in [(trace, false), (zero, true), (nonzero, true)] {
        let mut output = Output::default();
        output.measurement(measurement);
        let text = output.text(None, false);
        assert_eq!(
            text.lines()
                .any(|line| line.strip_prefix("Limit: ") == Some(EXPLAIN_CAPTURE_LIMIT)),
            expected,
            "{text}"
        );
        let mut raw = Vec::new();
        output.write_json(&mut raw, false).unwrap();
        let report: Value = serde_json::from_slice(&raw).unwrap();
        let limit = json!(EXPLAIN_CAPTURE_LIMIT);
        for document in [report, output.mcp_json(20)] {
            assert_eq!(
                document["known_limits"]
                    .as_array()
                    .unwrap()
                    .contains(&limit),
                expected,
                "{document}"
            );
        }
    }
}

#[tokio::test]
async fn trace_and_explain_json_include_the_page_count_and_private_before_runs() {
    let fake = Fake::default();
    {
        let mut state = fake.state();
        state.data.before.push(Run {
            first: 10,
            count: 3,
        });
        state.data.after.push(Run {
            first: 10,
            count: 3,
        });
    }
    let cancel = CancellationToken::new();
    let trace = fake.trace(&cancel).await.result.unwrap();
    fake.state().phases.insert(SOURCE.into(), Phase::Paused);
    let mut host = fake.clone();
    let explain = Workflow {
        api: &fake,
        host: &mut host,
        cancel: &cancel,
        worker: Some("test-worker"),
        settle: Duration::ZERO,
        state: &fake.1.journal,
        memory_budget: 512 * 1024 * 1024,
    }
    .explain(SOURCE, POINT)
    .await
    .result
    .unwrap();
    for (measurement, expected) in [
        (
            trace,
            json!([{"first": 1, "count": 1}, {"first": 10, "count": 3}]),
        ),
        (explain, json!([])),
    ] {
        let mut output = Output::default();
        output.measurement(measurement);
        let mut raw = Vec::new();
        output.write_json(&mut raw, false).unwrap();
        let result: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(result["private_before_pages"], expected);
        assert_eq!(result["total_pages"], MEMORY / PAGE as u64);
    }
    fake.assert_clean();
}

#[tokio::test]
async fn d1_overlapping_faults_from_another_vmm_are_ignored() {
    let fake = Fake::default();
    fake.state().data.faults.push(Fault {
        tgid: 99,
        pfn: 2,
        rip: 99,
        first_ns: 0,
        hits: 1,
    });
    let measurement = fake.trace(&CancellationToken::new()).await.result.unwrap();
    assert_eq!(
        measurement.report.pages[0]
            .attribution
            .writer
            .sym
            .as_deref(),
        Some("PinBuffer")
    );
}

#[tokio::test]
async fn g7_g8_other_process_names_and_instruction_addresses_in_reports() {
    let fake = Fake::default();
    let symbol = "a_writer_symbol_long_enough_to_truncate";
    {
        let mut state = fake.state();
        state.data.after[0].count = 4;
        let first_fault = state.data.faults[0];
        for (pfn, rip) in [(3, 20), (4, 24)] {
            state.data.faults.push(Fault {
                pfn,
                rip,
                ..first_fault
            });
        }
        let mut lines = vec![EMPTY_WITNESS.to_owned()];
        for pfn in 2..=4 {
            lines.push(
                json!({"t":"page","pfn":pfn,"flags":1024,"owners":[],"owners_total":0}).to_string(),
            );
        }
        for (pfn, rip, sym_off) in [(2, 16, 0), (3, 20, 4)] {
            lines.push(
                json!({"t":"rip","pfn":pfn,"rip":rip,"sym_off":sym_off,"space":"user",
                "map":"/postgres","sym":symbol,"match":"other"})
                .to_string(),
            );
        }
        lines.push(
            json!({"t":"rip","pfn":4,"rip":24,"space":"unknown","sym":null,"match":"unknown"})
                .to_string(),
        );
        lines.push(json!({"t":"end","pages":3,"rips":3,"skipped_procs":0}).to_string());
        state.data.witness = lines.join("\n");
    }
    let mut output = Output::default();
    output.measurement(fake.trace(&CancellationToken::new()).await.result.unwrap());
    let text = output.text(None, false);
    assert!(text.contains("… (other process)"), "{text}");
    assert!(text.lines().all(|line| line.width() <= 100));
    let mut bytes = Vec::new();
    output.write_json(&mut bytes, false).unwrap();
    let doc: Value = serde_json::from_slice(&bytes).unwrap();
    let gathered = &output.reports[0].report;
    assert_eq!(
        serde_json::from_value::<untwin_core::Report>(doc.clone()).unwrap(),
        *gathered
    );
    assert_eq!(doc["rows"][0]["pages"], 2);
    assert!(doc["rows"][0]["writer"].get("rip").is_none());
    assert!(doc["rows"][0]["writer"].get("sym_off").is_none());
    for (index, address, offset) in [(0, "0x10", 0), (1, "0x14", 4)] {
        let writer = &doc["pages"][index]["writer"];
        assert_eq!(writer["sym"], symbol);
        assert_eq!(writer["match"], "other");
        assert_eq!(writer["rip"], address);
        assert_eq!(writer["sym_off"], offset);
    }
    let unknown = &doc["pages"][2]["writer"];
    assert_eq!(unknown["rip"], "0x18");
    assert!(unknown.get("sym_off").is_none());
}

#[tokio::test]
async fn g5_trace_rejects_changes_to_any_subject_region_field() {
    for change in [MemoryChange::Region, MemoryChange::Own, MemoryChange::Size] {
        let fake = Fake::default();
        fake.state().workload_memory_change = Some(change);
        let attempt = fake.trace(&CancellationToken::new()).await;
        let error = attempt.result.err().unwrap();
        assert_eq!(
            error.what,
            "The machine's memory changed during measurement"
        );
        assert!(!fake.state().calls.iter().any(|call| call == "create point"));
        assert!(attempt.cleanup.verified);
        fake.assert_clean();
    }
}

#[tokio::test]
async fn d6_region_replaced_during_read_makes_versus_fork_unknown() {
    let fake = Fake::default();
    fake.state().replace_region_on_read = true;
    let measurement = fake.trace(&CancellationToken::new()).await.result.unwrap();
    assert!(
        measurement
            .report
            .pages
            .iter()
            .all(|page| page.attribution.change == ReportChange::Unknown)
    );
}

#[tokio::test(start_paused = true)]
async fn e7_trace_times_the_successful_witness_request_and_answer() {
    let fake = Fake::default();
    fake.state()
        .witness_errors
        .push(unreachable_exec("Cannot start witness"));
    fake.state().witness_delay = Duration::from_secs(2);
    let attempt = fake
        .trace_with_settle(&CancellationToken::new(), Duration::from_secs(6))
        .await;
    let mut output = Output::default();
    output.measurement(attempt.result.unwrap());
    let result = output.mcp_json(20);
    assert_eq!(
        result["owners_seen"],
        "in a fork taken after the command, 7–9 s after it resumed"
    );
}

#[tokio::test(start_paused = true)]
async fn e7_explain_describes_the_paused_source_and_witness_interval() {
    let fake = Fake::default();
    {
        let mut state = fake.state();
        state.phases.insert(SOURCE.into(), Phase::Paused);
        state.data.after = vec![Run { first: 2, count: 2 }];
        state.data.witness = pages_only(&state.data.witness);
        state.witness_delay = Duration::from_secs(2);
    }
    let attempt = fake.explain().await;
    let mut output = Output::default();
    output.measurement(attempt.result.unwrap());
    assert_eq!(
        output.mcp_json(20)["owners_seen"],
        "in a fork taken from the paused machine, 0–2 s after it resumed"
    );
}

#[tokio::test]
async fn d9_skipped_processes_make_unowned_pages_unknown_and_incomplete() {
    let fake = Fake::default();
    {
        let mut state = fake.state();
        state.data.witness = state
            .data
            .witness
            .replace("\"skipped_procs\":0", "\"skipped_procs\":1");
    }
    let attempt = fake.trace(&CancellationToken::new()).await;
    let mut output = Output::default();
    output.measurement(attempt.result.unwrap());
    let mut raw = Vec::new();
    output.write_json(&mut raw, false).unwrap();
    let report: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(report["pages"][1]["owner"], "unknown");
    assert_eq!(report["skipped_procs"], 1);
    assert_eq!(report["complete"], false);
    assert_eq!(report["exit_code"], 4);
}

#[tokio::test]
async fn d10_json_escapes_bidi_and_mcp_omits_guest_paths() {
    let fake = Fake::default();
    {
        let mut state = fake.state();
        state.data.witness = state
            .data
            .witness
            .replace("/data", "/var/lib/d\u{202e}ata")
            .replace("/postgres", "/usr/bin/postgres");
    }
    let attempt = fake.trace(&CancellationToken::new()).await;
    let mut output = Output::default();
    output.measurement(attempt.result.unwrap());
    let mut raw = Vec::new();
    output.write_json(&mut raw, false).unwrap();
    assert!(!std::str::from_utf8(&raw).unwrap().contains('\u{202e}'));
    let mcp = output.mcp_json(20).to_string();
    assert!(!mcp.contains("/var/lib/"));
    assert!(!mcp.contains("/usr/bin/"));
    assert!(mcp.contains("postgres"));
}

#[tokio::test]
async fn d1_unknown_or_reused_vmm_cannot_supply_writers() {
    for missing in [false, true] {
        let fake = Fake::default();
        {
            let mut state = fake.state();
            state.vmm_unavailable = missing;
            state.vmm_after = Some(untwin_trace::Vmm {
                pid: 7,
                started: 101,
            });
            state.data.witness = state
                .data
                .witness
                .lines()
                .filter(|line| !line.contains("\"t\":\"rip\""))
                .collect::<Vec<_>>()
                .join("\n")
                .replace("\"rips\":1", "\"rips\":0");
        }
        let attempt = fake.trace(&CancellationToken::new()).await;
        let measured = attempt.result.unwrap();
        assert_eq!(measured.report.named, 0);
        assert!(
            measured
                .report
                .pages
                .iter()
                .all(|page| page.attribution.writer.space == untwin_core::Space::Unknown)
        );
        assert!(measured.issues.iter().any(|issue| issue.code == 4
            && issue.why.contains(if missing {
                "VIRTAX_TAPS"
            } else {
                "start time changed"
            })));
        assert_eq!(
            fake.state().calls.iter().any(|call| call == "attach"),
            !missing
        );
        assert!(attempt.cleanup.verified);
    }
}

#[tokio::test(start_paused = true)]
async fn d4_cleanup_checks_nonce_again_after_stopping_a_machine() {
    let fake = Fake::default();
    fake.state().relabel_on_stop = true;
    let attempt = fake.trace(&CancellationToken::new()).await;
    assert!(!attempt.cleanup.verified);
    assert_eq!(attempt.cleanup.remaining.len(), 3);
    let calls = fake.state().calls.clone();
    for id in ["machine-3", "machine-5", "machine-8"] {
        let stop = calls
            .iter()
            .position(|call| call == &format!("stop {id}"))
            .unwrap();
        assert_eq!(calls[stop - 1], format!("inspect machine {id}"));
        assert_eq!(calls[stop + 1], format!("inspect machine {id}"));
        assert!(!calls.contains(&format!("remove machine {id}")));
    }
    let run = &attempt.cleanup.run_id;
    let journal = fake.1.journal.read(run).unwrap().unwrap();
    for (resource, labels) in &mut fake.state().resources {
        if journal.resources.contains(resource) {
            labels.insert(NONCE_LABEL.into(), journal.nonce.clone());
        }
    }
    let recovered = clean(&fake, &fake.1.journal, run, false).await.unwrap();
    assert!(recovered.verified);
    assert_eq!(recovered.removed.len(), 3);
    fake.assert_clean();
}

#[tokio::test]
async fn d5_memory_budget_exhaustion_runs_verified_cleanup() {
    let fake = Fake::default();
    let command = ["true".into()];
    let attempt = Workflow {
        api: &fake,
        host: &mut fake.clone(),
        cancel: &CancellationToken::new(),
        worker: Some("test-worker"),
        settle: Duration::ZERO,
        state: &fake.1.journal,
        memory_budget: 1200,
    }
    .trace(POINT, Program::Args(&command))
    .await;
    assert!(attempt.result.err().unwrap().memory_exceeded);
    assert!(attempt.cleanup.verified);
    assert!(fake.1.journal.list().unwrap().is_empty());
    fake.assert_clean();
}

#[tokio::test]
async fn e6_explain_warns_but_uses_the_requested_baseline() {
    for moved_during_read in [false, true] {
        let fake = Fake::default();
        {
            let mut state = fake.state();
            state.phases.insert(SOURCE.into(), Phase::Paused);
            state.source_point = Some(
                if moved_during_read {
                    POINT
                } else {
                    "pnt_other"
                }
                .into(),
            );
            if moved_during_read {
                state.source_point_after_read = Some("pnt_other".into());
            }
            state.data.after = vec![Run { first: 2, count: 2 }];
            state.data.witness = pages_only(&state.data.witness);
        }
        let attempt = fake.explain().await;
        assert!(attempt.cleanup.verified);
        let mut output = Output::default();
        output.measurement(attempt.result.unwrap());
        let result = output.mcp_json(20);
        assert_eq!(result["origin"], "unconfirmed");
        assert_eq!(result["grown"], 2);
        assert_eq!(output.code, 0);
        assert!(output.diagnostics().contains("Warning"));
        fake.assert_clean();
    }
}

fn pages_only(witness: &str) -> String {
    witness
        .lines()
        .filter(|line| !line.contains("\"t\":\"rip\""))
        .map(|line| line.replace("\"rips\":1", "\"rips\":0"))
        .collect::<Vec<_>>()
        .join("\n")
}

#[tokio::test(start_paused = true)]
async fn d8_comparison_measures_idle_on_each_point() {
    let fake = Fake::default();
    let before = ["before".into()];
    let after = ["after".into()];
    let (result, cleanups) = Workflow {
        api: &fake,
        host: &mut fake.clone(),
        cancel: &CancellationToken::new(),
        worker: Some("test-worker"),
        settle: Duration::ZERO,
        state: &fake.1.journal,
        memory_budget: 512 * 1024 * 1024,
    }
    .compare(CompareOptions {
        point: POINT,
        point_after: Some("pnt_after"),
        before: Program::Args(&before),
        after: Program::Args(&after),
        repeat: 3,
        idle_seconds: Some(1),
    })
    .await;
    let result = result.unwrap();
    assert_eq!(cleanups.len(), 12);
    assert_eq!(result.samples[3], [2; 3]);
    assert_eq!(result.idle_times, [Duration::from_secs(1); 3]);
    assert_eq!(result.idle_after_times, [Duration::from_secs(1); 3]);
    assert!(result.comparison.idle_after.is_some());
    assert!(
        Output {
            comparison: Some(result),
            ..Output::default()
        }
        .text(None, false)
        .contains("in this run")
    );
}

#[tokio::test]
async fn d9_unreadable_flags_on_an_owned_page_do_not_raise_exit_four() {
    let fake = Fake::default();
    {
        let mut state = fake.state();
        state.data.witness = state
            .data
            .witness
            .replace("\"flags\":0", "\"flags\":0,\"flags_readable\":false")
            .replace(
                "\"skipped_procs\":0",
                "\"skipped_procs\":0,\"unreadable_kpageflags\":1",
            );
    }
    let attempt = fake.trace(&CancellationToken::new()).await;
    let mut output = Output::default();
    output.measurement(attempt.result.unwrap());
    let report = output.mcp_json(20);
    assert_eq!(report["complete"], false);
    assert_eq!(report["unreadable_kpageflags"], 1);
    assert_eq!(report["exit_code"], 0);
    let owned = report["rows"]
        .as_array()
        .unwrap()
        .iter()
        .find(|row| row["owner"].is_object())
        .unwrap();
    assert_eq!(owned["owner_complete"], true);
}

#[tokio::test]
async fn d10_mcp_include_paths_restores_the_owner_and_writer_paths() {
    let fake = Fake::default();
    let mut output = Output {
        include_paths: true,
        ..Output::default()
    };
    output.measurement(fake.trace(&CancellationToken::new()).await.result.unwrap());
    let rows = output.mcp_json(20)["rows"].to_string();
    assert!(rows.contains("/data"));
    assert!(rows.contains("/postgres"));
}

#[tokio::test]
async fn e1_explain_requires_both_source_phases_to_be_paused() {
    for (phase, wanted) in [
        (Phase::Stopped, Phase::Stopped),
        (Phase::Paused, Phase::Running),
        (Phase::Running, Phase::Running),
    ] {
        let fake = Fake::default();
        fake.state().phases.insert(SOURCE.into(), phase);
        fake.state().source_wanted = Some(wanted);
        let attempt = fake.explain().await;
        let error = attempt.result.err().expect("source must be fully paused");
        assert_eq!(error.code, 2);
        let diagnostic = format!("{} {}", error.why, error.next);
        assert!(diagnostic.contains("vx machine pause"));
        assert!(diagnostic.contains("vx machine resume"));
        assert!(
            fake.state()
                .calls
                .iter()
                .all(|call| !call.starts_with("create "))
        );
    }
}

#[tokio::test]
async fn e1_explain_rechecks_source_after_reading_bytes() {
    let fake = Fake::default();
    fake.state().phases.insert(SOURCE.into(), Phase::Paused);
    fake.state().source_wanted_after_read = Some(Phase::Running);
    let attempt = fake.explain().await;
    let error = attempt
        .result
        .err()
        .expect("source is no longer fully paused");
    assert_eq!(error.code, 2);
    assert!(attempt.cleanup.verified);
    assert!(!fake.state().calls.iter().any(|call| call == "create point"));
    fake.assert_clean();
}

#[tokio::test]
async fn e3_new_journal_records_the_api_address() {
    use std::os::unix::fs::PermissionsExt;

    let fake = Fake::default();
    fake.state().cleanup_failure = Some(Kind::Disk);
    let attempt = fake.trace(&CancellationToken::new()).await;
    let path = fake
        .1
        .directory
        .join(format!("{}.json", attempt.cleanup.run_id));
    let journal: Value = serde_json::from_reader(std::fs::File::open(&path).unwrap()).unwrap();
    assert_eq!(journal["api_address"], "https://test.example");
    assert_eq!(
        std::fs::metadata(&fake.1.directory)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
        0o600
    );
}

#[tokio::test]
async fn e4_clean_keeps_a_recorded_resource_with_changed_labels() {
    let fake = Fake::default();
    fake.state().cleanup_failure = Some(Kind::Disk);
    let attempt = fake.trace(&CancellationToken::new()).await;
    let run = attempt.cleanup.run_id;
    let disk = Resource {
        kind: Kind::Disk,
        id: "disk-2".into(),
    };
    {
        let mut state = fake.state();
        state.cleanup_failure = None;
        state.resources.get_mut(&disk).unwrap().clear();
        state.calls.clear();
    }
    let cleanup = clean(&fake, &fake.1.journal, &run, false).await.unwrap();
    assert!(!cleanup.verified);
    let value = serde_json::to_value(cleanup).unwrap();
    assert_eq!(value["remaining"][0]["id"], disk.id);
    assert!(
        value["remaining"][0]["reason"]
            .as_str()
            .unwrap()
            .contains("labels")
    );
    assert!(
        !fake
            .state()
            .calls
            .iter()
            .any(|call| call == "remove disk disk-2")
    );
    assert!(fake.1.journal.read(&run).unwrap().is_some());
}

#[tokio::test]
async fn e4_cleanup_checks_existence_after_remove_even_if_labels_change() {
    let fake = Fake::default();
    fake.state().relabel_on_remove = Some(Kind::Disk);
    let attempt = fake.trace(&CancellationToken::new()).await;
    assert!(!attempt.cleanup.verified);
    assert_eq!(attempt.cleanup.remaining.len(), 3);
    assert!(
        !attempt
            .cleanup
            .removed
            .iter()
            .any(|resource| resource.kind == Kind::Disk)
    );
}

#[tokio::test]
async fn g6_cleanup_removes_a_recorded_id_even_when_get_reports_no_such() {
    let fake = Fake::default();
    fake.state().hidden_from_get = Some(Kind::Disk);
    let attempt = fake.trace(&CancellationToken::new()).await;
    assert!(attempt.result.is_ok());
    assert!(attempt.cleanup.verified);
    assert!(
        attempt
            .cleanup
            .removed
            .iter()
            .any(|item| item.id == "disk-2")
    );
    assert!(
        fake.state()
            .calls
            .windows(2)
            .any(|calls| calls == ["inspect disk disk-2", "remove disk disk-2",])
    );
    fake.assert_clean();
}

#[tokio::test]
async fn g6_clean_keeps_a_failed_removal_when_get_reports_no_such() {
    let fake = Fake::default();
    {
        let mut state = fake.state();
        state.hidden_from_get = Some(Kind::Disk);
        state.cleanup_failure = Some(Kind::Disk);
    }
    let attempt = fake.trace(&CancellationToken::new()).await;
    assert!(!attempt.cleanup.verified);
    let run = attempt.cleanup.run_id;
    fake.state().calls.clear();
    let cleanup = clean(&fake, &fake.1.journal, &run, false).await.unwrap();
    let (doc, text) = cleanup_document(cleanup, 1);
    assert_eq!(doc["verified"], false);
    assert!(text.contains("Remaining disk disk-2"));
    assert!(fake.state().calls.windows(3).any(|calls| calls
        == [
            "inspect disk disk-2",
            "remove disk disk-2",
            "inspect disk disk-2",
        ]));
    assert!(fake.1.journal.read(&run).unwrap().is_some());
}

#[tokio::test]
async fn e5_mcp_retains_only_limited_rows_and_preserves_totals() {
    let fake = Fake::default();
    let mut output = Output {
        row_limit: Some(1),
        ..Output::default()
    };
    for _ in 0..2 {
        output.measurement(fake.trace(&CancellationToken::new()).await.result.unwrap());
        let report = &output.reports.last().unwrap().report;
        assert_eq!(report.rows.len(), 1);
        assert!(report.pages.is_empty());
    }
    let document = output.mcp_json(1);
    for report in document["reports"].as_array().unwrap() {
        assert_eq!(report["rows_total"], 2);
        assert_eq!(report["pages_total"], 2);
        assert_eq!(report["truncated"], true);
    }
    assert_eq!(
        output
            .text(Some(1), false)
            .matches("showing 1 of 2 rows")
            .count(),
        2
    );
}

#[tokio::test]
async fn g1_finished_measurement_verifies_without_listing() {
    let fake = Fake::default();
    let attempt = fake.trace(&CancellationToken::new()).await;
    attempt.result.unwrap();
    assert!(attempt.cleanup.verified);
    assert!(fake.1.journal.list().unwrap().is_empty());
    assert!(
        !fake
            .state()
            .calls
            .iter()
            .any(|call| call.starts_with("list "))
    );
    fake.assert_clean();
}

#[tokio::test]
async fn g1_clean_verifies_after_sigkill_between_creates() {
    use std::{
        io::{BufRead, BufReader},
        os::unix::process::ExitStatusExt,
        process::{Command, Stdio},
    };

    let fake = Fake::default();
    const CHILD_STATE: &str = "UNTWIN_TEST_SIGKILL_STATE";
    if let Some(directory) = std::env::var_os(CHILD_STATE) {
        let directory = PathBuf::from(directory);
        let journal = StateDir::configured(Some(directory.clone()));
        let fake = Fake(fake.0.clone(), Arc::new(TestState { directory, journal }));
        let cancel = CancellationToken::new();
        let mut tx = Transaction::new(&fake, &cancel, &fake.1.journal, Duration::ZERO, POINT);
        let point = tx.point(POINT).await.unwrap();
        let network = tx.network().await.unwrap();
        tx.fork(&point, &network, Some("test-worker"))
            .await
            .unwrap();
        println!("Journaled {}", tx.journal.run_id);
        std::future::pending::<()>().await;
        tx.finish(Ok(())).await;
        return;
    }
    let mut child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "tests::g1_clean_verifies_after_sigkill_between_creates",
            "--nocapture",
        ])
        .env(CHILD_STATE, &fake.1.directory)
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let run = BufReader::new(child.stdout.take().unwrap())
        .lines()
        .find_map(|line| {
            line.unwrap()
                .split_once("Journaled ")
                .map(|(_, run)| run.to_owned())
        })
        .unwrap();
    child.kill().unwrap();
    assert_eq!(child.wait().unwrap().signal(), Some(9));
    let journal = fake.1.journal.read(&run).unwrap().unwrap();
    assert!(journal.pending_create.is_none());
    for resource in journal.resources {
        fake.state().insert(
            resource,
            "",
            BTreeMap::from([
                (LABEL.into(), run.clone()),
                (NONCE_LABEL.into(), journal.nonce.clone()),
            ]),
        );
    }
    let cleanup = clean(&fake, &fake.1.journal, &run, false).await.unwrap();
    assert!(cleanup.verified);
    assert_eq!(cleanup.removed.len(), 3);
    assert!(fake.1.journal.list().unwrap().is_empty());
    assert!(
        !fake
            .state()
            .calls
            .iter()
            .any(|call| call.starts_with("list "))
    );
    fake.assert_clean();
}

#[tokio::test]
async fn g1_clean_skips_a_returned_machine_with_either_label_changed() {
    let fake = Fake::default();
    let cancel = CancellationToken::new();
    let mut tx = Transaction::new(&fake, &cancel, &fake.1.journal, Duration::ZERO, POINT);
    let point = tx.point(POINT).await.unwrap();
    let network = tx.network().await.unwrap();
    let id = tx
        .fork(&point, &network, Some("test-worker"))
        .await
        .unwrap()
        .id;
    let run = tx.journal.run_id.clone();
    let labels = BTreeMap::from([
        (LABEL.into(), run.clone()),
        (NONCE_LABEL.into(), tx.journal.nonce.clone()),
    ]);
    drop(tx);
    for label in [LABEL, NONCE_LABEL] {
        let mut changed = labels.clone();
        changed.insert(label.into(), "changed".into());
        fake.state().resources.insert(
            Resource {
                kind: Kind::Machine,
                id: id.clone(),
            },
            changed,
        );
        let cleanup = clean(&fake, &fake.1.journal, &run, false).await.unwrap();
        assert!(!cleanup.verified);
        assert_eq!(cleanup.remaining.len(), 1);
        assert_eq!(cleanup.remaining[0].resource.id, id);
        assert!(cleanup.remaining[0].reason.contains("labels"));
        assert!(fake.1.journal.read(&run).unwrap().is_some());
    }
    assert_machine_untouched(&fake, &id);
}

fn assert_machine_untouched(fake: &Fake, id: &str) {
    let state = fake.state();
    assert_eq!(state.phases[id], Phase::Running);
    assert!(
        !state
            .calls
            .iter()
            .any(|call| call == &format!("stop {id}") || call == &format!("remove machine {id}"))
    );
}

async fn lost_machine_create(fake: &Fake) -> Journal {
    fake.state().ack_lost = Some(Kind::Machine);
    let cancel = CancellationToken::new();
    let mut tx = Transaction::new(fake, &cancel, &fake.1.journal, Duration::ZERO, POINT);
    let point = tx.point(POINT).await.unwrap();
    let network = tx.network().await.unwrap();
    let error = tx
        .fork(&point, &network, Some("test-worker"))
        .await
        .err()
        .unwrap();
    assert!(error.outcome_unknown);
    fake.1.journal.read(&tx.journal.run_id).unwrap().unwrap()
}

fn cleanup_document(cleanup: Cleanup, code: u8) -> (Value, String) {
    let mut output = Output::default();
    output.cleaned(cleanup);
    assert_eq!(output.code, code);
    let mut bytes = Vec::new();
    output.write_json(&mut bytes, false).unwrap();
    let document: Value = serde_json::from_slice(&bytes).unwrap();
    (document["cleanup"].clone(), output.diagnostics())
}

#[tokio::test(start_paused = true)]
async fn g2_same_name_and_both_labels_only_make_a_candidate() {
    let fake = Fake::default();
    fake.state().lost_create_absent = true;
    let journal = lost_machine_create(&fake).await;
    let run = &journal.run_id;
    let name = &journal.pending_create.unwrap().name;
    let path = fake.1.directory.join(format!("{run}.json"));
    let mut old: Value = serde_json::from_slice(&std::fs::read(&path).unwrap()).unwrap();
    old["pending_create"]["observed_ids"] = json!(["lookalike"]);
    std::fs::write(path, old.to_string()).unwrap();
    for (id, name) in [("lookalike", name.as_str()), ("different-name", "other")] {
        fake.state().insert(
            Resource {
                kind: Kind::Machine,
                id: id.into(),
            },
            name,
            BTreeMap::from([
                (LABEL.into(), run.clone()),
                (NONCE_LABEL.into(), journal.nonce.clone()),
            ]),
        );
    }
    let cleanup = clean(&fake, &fake.1.journal, run, false).await.unwrap();
    assert_machine_untouched(&fake, "lookalike");
    assert_machine_untouched(&fake, "different-name");
    let (doc, _) = cleanup_document(cleanup, 1);
    assert_eq!(doc["verified"], false);
    assert_eq!(
        doc["unanswered_create"],
        json!({"kind": "machine", "name": name, "candidates": ["lookalike"]})
    );
    assert!(fake.1.journal.read(run).unwrap().is_some());
}

#[tokio::test(start_paused = true)]
async fn g2_clean_handles_known_ids_and_g3_forget_names_unanswered_create() {
    let fake = Fake::default();
    let journal = lost_machine_create(&fake).await;
    let run = &journal.run_id;
    let name = &journal.pending_create.unwrap().name;
    let cleanup = clean(&fake, &fake.1.journal, run, false).await.unwrap();
    assert_eq!(
        cleanup
            .removed
            .iter()
            .map(|item| item.id.as_str())
            .collect::<Vec<_>>(),
        ["disk-2", "network-1"]
    );
    assert_machine_untouched(&fake, "machine-3");
    let (doc, text) = cleanup_document(cleanup, 1);
    assert_eq!(doc["unanswered_create"]["candidates"], json!(["machine-3"]));
    for detail in [
        name.as_str(),
        "may still appear",
        "vx machine list",
        "--forget",
    ] {
        assert!(text.contains(detail), "{text}");
    }
    assert!(fake.1.journal.read(run).unwrap().is_some());
    fake.state().calls.clear();
    let cleanup = clean(&fake, &fake.1.journal, run, true).await.unwrap();
    let (doc, text) = cleanup_document(cleanup, 0);
    assert_eq!(doc["verified"], false);
    assert_eq!(doc["forgotten"], json!([{"kind":"machine","name":name}]));
    assert!(text.contains("machine") && text.contains(name), "{text}");
    assert!(fake.1.journal.read(run).unwrap().is_none());
    assert_machine_untouched(&fake, "machine-3");
    assert!(
        !fake
            .state()
            .calls
            .iter()
            .any(|call| call.starts_with("list "))
    );
}

#[tokio::test(start_paused = true)]
async fn g2_listing_failure_leaves_null_candidates() {
    let fake = Fake::default();
    let journal = lost_machine_create(&fake).await;
    fake.state().name_listing_fails = true;
    let cleanup = clean(&fake, &fake.1.journal, &journal.run_id, false)
        .await
        .unwrap();
    let (doc, text) = cleanup_document(cleanup, 1);
    assert_eq!(doc["verified"], false);
    assert_eq!(doc["unanswered_create"]["kind"], "machine");
    assert!(doc["unanswered_create"]["candidates"].is_null());
    assert!(text.contains("Could not list"), "{text}");
    assert!(fake.1.journal.read(&journal.run_id).unwrap().is_some());
}

#[tokio::test(start_paused = true)]
async fn g3_forget_keeps_journal_when_a_known_id_remains() {
    let fake = Fake::default();
    let journal = lost_machine_create(&fake).await;
    fake.state().cleanup_failure = Some(Kind::Disk);
    fake.state().calls.clear();
    let cleanup = clean(&fake, &fake.1.journal, &journal.run_id, true)
        .await
        .unwrap();
    assert!(!cleanup.verified);
    assert_eq!(cleanup.remaining[0].resource.id, "disk-2");
    let kept = fake.1.journal.read(&journal.run_id).unwrap().unwrap();
    assert_eq!(
        kept.pending_create.unwrap().name,
        journal.pending_create.unwrap().name
    );
    assert_machine_untouched(&fake, "machine-3");
}

#[tokio::test(start_paused = true)]
async fn g3_legacy_unknown_uses_the_run_label_until_forgotten() {
    let fake = Fake::default();
    let mut journal = Journal::new(POINT, fake.api_address());
    journal.legacy_create_unknown = true;
    let run = &journal.run_id;
    for id in ["known", "unknown"] {
        let resource = Resource {
            kind: Kind::Machine,
            id: id.into(),
        };
        fake.state().insert(
            resource.clone(),
            "",
            BTreeMap::from([
                (LABEL.into(), run.clone()),
                (NONCE_LABEL.into(), journal.nonce.clone()),
            ]),
        );
        if id == "known" {
            journal.resources.insert(resource);
        }
    }
    fake.1.journal.save(&journal).unwrap();
    let cleanup = clean(&fake, &fake.1.journal, run, false).await.unwrap();
    assert_eq!(cleanup.removed[0].id, "known");
    let (doc, text) = cleanup_document(cleanup, 1);
    assert_eq!(doc["verified"], false);
    assert!(
        text.contains(&format!("untwin={run}")) && text.contains("--forget"),
        "{text}"
    );
    assert!(fake.1.journal.read(run).unwrap().is_some());
    let cleanup = clean(&fake, &fake.1.journal, run, true).await.unwrap();
    let (doc, text) = cleanup_document(cleanup, 0);
    assert_eq!(doc["verified"], false);
    assert_eq!(doc["forgotten"], json!([{"kind":null,"name":null}]));
    assert!(text.contains(&format!("untwin={run}")), "{text}");
    assert!(fake.1.journal.read(run).unwrap().is_none());
    assert_machine_untouched(&fake, "unknown");
}

#[tokio::test]
async fn f3_explain_keeps_owners_and_origin_when_point_size_differs() {
    let fake = Fake::default();
    {
        let mut state = fake.state();
        state.phases.insert(SOURCE.into(), Phase::Paused);
        state.source_point = Some("pnt_other".into());
        state.source_memory = Some(MEMORY + PAGE as u64);
        state.data.after = vec![Run { first: 2, count: 2 }];
        state.data.witness = pages_only(&state.data.witness);
    }
    let attempt = fake.explain().await;
    assert!(attempt.cleanup.verified);
    let mut output = Output::default();
    output.measurement(attempt.result.unwrap());
    assert_eq!(output.code, 0);
    let mut bytes = Vec::new();
    output.write_json(&mut bytes, false).unwrap();
    let document: Value = serde_json::from_slice(&bytes).unwrap();
    let report = &document;
    assert_eq!(report["origin"], "unconfirmed");
    assert_eq!(report["pages"][0]["owner"]["comm"], "postgres");
    assert!(
        report["pages"]
            .as_array()
            .unwrap()
            .iter()
            .all(|page| page["versus_fork"] == "unknown")
    );
    assert!(
        report["versus_fork_reason"]
            .as_str()
            .unwrap()
            .contains("differ in size")
    );
    assert!(output.diagnostics().contains("recorded point differs"));
}

#[tokio::test]
async fn f4_mcp_drops_private_before_ranges_and_cli_keeps_them() {
    let fake = Fake::default();
    let mut mcp = Output {
        row_limit: Some(1),
        ..Output::default()
    };
    for _ in 0..2 {
        mcp.measurement(fake.trace(&CancellationToken::new()).await.result.unwrap());
        assert_eq!(
            mcp.reports.last().unwrap().private_before_pages.capacity(),
            0
        );
    }
    for report in mcp.mcp_json(1)["reports"].as_array().unwrap() {
        assert_eq!(report["private_before"], 1);
        assert!(report.get("private_before_pages").is_none());
    }
    let mut cli = Output::default();
    cli.measurement(fake.trace(&CancellationToken::new()).await.result.unwrap());
    let mut bytes = Vec::new();
    cli.write_json(&mut bytes, false).unwrap();
    let document: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(document["private_before"], 1);
    assert_eq!(
        document["private_before_pages"],
        json!([{"first": 1, "count": 1}])
    );
}

#[tokio::test]
async fn e8_found_owners_are_lower_bounds_when_mappings_may_be_missing() {
    for reason in ["skipped_procs", "hidden_pfns"] {
        let fake = Fake::default();
        {
            let mut state = fake.state();
            state.data.after = vec![Run { first: 1, count: 2 }];
            let end = if reason == "hidden_pfns" {
                json!({"t":"end","pages":1,"rips":1,"skipped_procs":0,"hidden_pfns":1})
            } else {
                json!({"t":"end","pages":1,"rips":1,"skipped_procs":1})
            };
            state.data.witness = state
                .data
                .witness
                .lines()
                .filter(|line| !line.contains("\"pfn\":3") && !line.contains("\"t\":\"end\""))
                .map(str::to_owned)
                .chain([end.to_string()])
                .collect::<Vec<_>>()
                .join("\n");
        }
        let attempt = fake.trace(&CancellationToken::new()).await;
        let mut output = Output::default();
        output.measurement(attempt.result.unwrap());
        assert_eq!(output.code, 4, "{reason}");
        let mut bytes = Vec::new();
        output.write_json(&mut bytes, false).unwrap();
        let report: Value = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(report["complete"], false);
        assert_eq!(report[reason], 1);
        for item in ["rows", "pages"] {
            assert_eq!(report[item][0]["owner"]["comm"], "postgres");
            assert_eq!(report[item][0]["owner"]["shared_by"], 1);
            assert_eq!(report[item][0]["owner_complete"], false);
        }
        assert!(output.text(None, false).contains("[partial] postgres"));
    }
}

#[test]
fn e9_fixture_readme_only_names_files_in_the_repository() {
    let fixtures = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../fixtures");
    let readme = std::fs::read_to_string(fixtures.join("README.md")).unwrap();
    for path in readme
        .split('`')
        .skip(1)
        .step_by(2)
        .filter(|text| [".c", ".rs", ".sh"].iter().any(|ext| text.ends_with(ext)))
    {
        assert!(fixtures.join(path).is_file(), "{path}");
    }
    for link in readme.split("](").skip(1) {
        let (path, _) = link.split_once(')').unwrap();
        assert!(fixtures.join(path).is_file(), "{path}");
    }
}
