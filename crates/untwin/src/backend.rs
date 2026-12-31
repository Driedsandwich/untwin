use std::{collections::BTreeSet, future::Future, net::Ipv4Addr, time::Duration};

use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use tokio_util::sync::CancellationToken;
use untwin_core::{Fault, Run, runs_from_bytes};
use untwin_host::{Host, Listed};
use untwin_trace::{Tracer, Vmm};

pub const DEFAULT_SETTLE_SECONDS: u64 = 6;
pub const LABEL: &str = "untwin";
pub const NONCE_LABEL: &str = "untwin-nonce";
pub const DEFAULT_MEMORY_MIB: usize = 512;
pub const MAX_MEMORY: u64 = 3 * 1024 * 1024 * 1024;
pub const API_CALL: Duration = Duration::from_secs(60);
pub const READY: Duration = Duration::from_secs(600);
pub const WITNESS_BIN: &[u8] = include_bytes!(env!("UNTWIN_EMBEDDED_WITNESS"));

#[derive(Clone, Debug, Serialize)]
pub struct Failure {
    pub code: u8,
    pub what: String,
    pub why: String,
    pub next: String,
    #[serde(skip)]
    pub guest_unreachable: bool,
    #[serde(skip)]
    pub outcome_unknown: bool,
    #[serde(skip)]
    pub memory_exceeded: bool,
}

pub type Result<T> = std::result::Result<T, Failure>;

impl Failure {
    pub fn new(
        code: u8,
        what: impl Into<String>,
        why: impl Into<String>,
        next: impl Into<String>,
    ) -> Self {
        Self {
            code,
            what: what.into(),
            why: why.into(),
            next: next.into(),
            guest_unreachable: false,
            outcome_unknown: false,
            memory_exceeded: false,
        }
    }

    pub fn args(why: impl Into<String>) -> Self {
        Self::new(2, "Invalid arguments", why, "untwin --help")
    }

    pub fn host(what: impl Into<String>, why: impl Into<String>) -> Self {
        Self::new(3, what, why, "untwin doctor")
    }

    pub fn measure(what: impl Into<String>, why: impl Into<String>) -> Self {
        Self::new(1, what, why, "untwin doctor")
    }

    pub fn memory_limit() -> Self {
        let mut error = Self::new(
            1,
            "Measurement memory budget exceeded",
            "the estimated size of page and witness records exceeds --max-memory",
            "untwin trace --help",
        );
        error.memory_exceeded = true;
        error
    }

    pub fn vmm(why: impl Into<String>) -> Self {
        Self::new(4, "Writer attribution is unavailable", why, "untwin doctor")
    }

    pub fn interrupted() -> Self {
        Self::new(
            1,
            "Operation interrupted",
            "cancellation was requested",
            "untwin --help",
        )
    }
}

pub fn check_cancel(cancel: &CancellationToken) -> Result<()> {
    if cancel.is_cancelled() {
        Err(Failure::interrupted())
    } else {
        Ok(())
    }
}

pub async fn deadline<T>(
    limit: Duration,
    what: &'static str,
    job: impl Future<Output = Result<T>>,
) -> Result<T> {
    tokio::time::timeout(limit, job).await.unwrap_or_else(|_| {
        let mut failure = Failure::measure(
            what,
            format!("Virtax did not finish within {} seconds", limit.as_secs()),
        );
        failure.outcome_unknown = true;
        Err(failure)
    })
}

pub async fn interruptible<T>(
    cancel: &CancellationToken,
    job: impl Future<Output = Result<T>>,
) -> Result<T> {
    tokio::select! {
        biased;
        () = cancel.cancelled() => Err(Failure::interrupted()),
        result = job => result,
    }
}

pub async fn wait(cancel: &CancellationToken, duration: Duration) -> Result<()> {
    if duration.is_zero() {
        return check_cancel(cancel);
    }
    interruptible(cancel, async {
        tokio::time::sleep(duration).await;
        Ok(())
    })
    .await
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResourceKind {
    Machine,
    Point,
    Disk,
    Network,
}

impl ResourceKind {
    pub fn name(self) -> &'static str {
        match self {
            Self::Machine => "machine",
            Self::Point => "point",
            Self::Disk => "disk",
            Self::Network => "network",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Resource {
    pub kind: ResourceKind,
    pub id: String,
}

#[derive(Clone)]
pub struct DiskSpec {
    pub name: String,
    pub id: String,
    pub mount_at: Option<String>,
}

pub struct Point {
    pub id: String,
    pub memory: u128,
    pub oci: bool,
    pub x86_64: bool,
    pub disks: Vec<DiskSpec>,
    pub nets: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Phase {
    Running,
    Paused,
    Stopped,
    Other,
}

pub struct Machine {
    pub worker: Option<String>,
    pub phase: Phase,
    pub wanted: Phase,
    pub from: Option<String>,
    pub eth0: Option<Ipv4Addr>,
    pub memory: u128,
    pub oci: bool,
}

#[derive(Clone, Copy)]
pub enum Program<'a> {
    Args(&'a [String]),
    Script(&'a str),
}

pub enum GuestCommand<'a> {
    Workload(Program<'a>),
    Witness {
        path: &'a str,
        request: Vec<u8>,
        max_output: usize,
    },
}

#[derive(Clone, Copy)]
pub struct CreateIdentity<'a> {
    pub id: &'a str,
    pub nonce: &'a str,
    pub name: &'a str,
}

pub struct ResourceState {
    pub labels: std::collections::BTreeMap<String, String>,
    pub needs_stop: bool,
}

#[async_trait]
pub trait Virtax: Sync {
    fn api_address(&self) -> &str;
    async fn point(&self, id: &str) -> Result<Point>;
    async fn machine(&self, id: &str) -> Result<Machine>;
    async fn create_network(&self, run: CreateIdentity<'_>) -> Result<String>;
    async fn copy_disk(&self, run: CreateIdentity<'_>, disk: &str) -> Result<String>;
    async fn disk_ready(&self, disk: &str) -> Result<()>;
    async fn create_machine(
        &self,
        run: CreateIdentity<'_>,
        point: &Point,
        disks: &[DiskSpec],
        network: &str,
        worker: Option<&str>,
    ) -> Result<String>;
    async fn running(&self, id: &str) -> Result<Machine>;
    async fn pause(&self, id: &str) -> Result<()>;
    async fn capture(&self, run: CreateIdentity<'_>, id: &str) -> Result<String>;
    async fn upload(&self, id: &str, path: &str, executable: &'static [u8]) -> Result<()>;
    async fn exec(&self, id: &str, command: GuestCommand<'_>) -> Result<Vec<u8>>;
    async fn list_by_name(&self, kind: ResourceKind, name: &str) -> Result<Vec<String>>;
    async fn inspect(&self, resource: &Resource) -> Result<Option<ResourceState>>;
    async fn stop(&self, id: &str) -> Result<()>;
    /// Returns false when the remove request itself reports NoSuch.
    async fn remove(&self, resource: &Resource) -> Result<bool>;
}

pub trait FaultTrace: Send {
    fn stop(&mut self) -> Result<()>;
    fn snapshot(&mut self) -> Result<(Vec<Fault>, u64)>;
}

pub trait HostRead: Send {
    fn preflight(&mut self) -> Result<()>;
    fn region(&mut self, machine: &str) -> Result<Listed>;
    fn holds(&mut self, region: &Listed) -> Result<Vec<Run>>;
    fn read(&mut self, region: &Listed, first: u64, bytes: &mut [u8]) -> Result<()>;
    fn resolve_vmm(&mut self, address: Ipv4Addr) -> Result<Vmm>;
    fn attach(&mut self, pid: u32) -> Result<Box<dyn FaultTrace>>;
}

#[derive(Default)]
pub struct LocalHost {
    host: Option<Host>,
}

impl LocalHost {
    fn device(&mut self) -> &mut Host {
        self.host.as_mut().expect("host preflight completed")
    }

    pub fn open(&mut self) -> Result<()> {
        let mut host = Host::open().map_err(|error| {
            let why = match error {
                untwin_host::Error::Architecture => "the architecture is not x86-64 Linux",
                untwin_host::Error::PageSize(_) => "the host page size is not 4096 bytes",
                untwin_host::Error::AbiRead(_) => "the virtax_host ABI file is unreadable",
                untwin_host::Error::AbiVersion { .. } => "virtax_host requires ABI version 2",
                _ => "/dev/virtax-control could not be opened read-only",
            };
            Failure::host("Cannot open the Virtax measurement device", why)
        })?;
        host.held().map_err(|_| {
            Failure::host(
                "Virtax host check failed",
                "the read-only held ioctl failed",
            )
        })?;
        self.host = Some(host);
        Ok(())
    }

    pub fn nested_paging() -> Result<()> {
        let enabled = [
            "/sys/module/kvm_intel/parameters/ept",
            "/sys/module/kvm_amd/parameters/npt",
        ]
        .iter()
        .any(|path| {
            std::fs::read_to_string(path).is_ok_and(|value| matches!(value.trim(), "Y" | "1"))
        });
        if enabled {
            Ok(())
        } else {
            Err(Failure::host(
                "Cannot interpret guest fault addresses",
                "neither KVM EPT nor NPT is enabled or readable",
            ))
        }
    }
}

impl HostRead for LocalHost {
    fn preflight(&mut self) -> Result<()> {
        self.open()?;
        Self::nested_paging()
    }

    fn region(&mut self, machine: &str) -> Result<Listed> {
        self.device()
            .find_region(machine)
            .map_err(|error| match error {
                untwin_host::Error::MachineTooLarge(_) => too_large(),
                untwin_host::Error::RegionNotFound(_) => Failure::host(
                    "Cannot locate the machine's memory on this worker",
                    "the fork is on another worker or has no readable region",
                ),
                _ => Failure::measure(
                    "Cannot find the memory region",
                    "the Virtax region lookup failed",
                ),
            })
    }

    fn holds(&mut self, region: &Listed) -> Result<Vec<Run>> {
        let raw: Vec<_> = self
            .device()
            .holds(&region.own)
            .map_err(|_| Failure::measure("Cannot read private pages", "the holds ioctl failed"))?
            .into_iter()
            .map(|run| (run.from, run.size))
            .collect();
        runs_from_bytes(&raw).map_err(|_| {
            Failure::measure(
                "Cannot read private pages",
                "Virtax returned invalid holds ranges",
            )
        })
    }

    fn read(&mut self, region: &Listed, first: u64, bytes: &mut [u8]) -> Result<()> {
        self.device()
            .read(&region.region, first, bytes)
            .map_err(|_| {
                Failure::measure("Cannot read memory bytes", "the region read ioctl failed")
            })
    }

    fn resolve_vmm(&mut self, address: Ipv4Addr) -> Result<Vmm> {
        untwin_trace::resolve_vmm(address).map_err(|error| Failure::vmm(error.to_string()))
    }

    fn attach(&mut self, pid: u32) -> Result<Box<dyn FaultTrace>> {
        let trace = Tracer::attach(pid, None).map_err(|_| {
            Failure::host(
                "Cannot attach the write-fault collector",
                "the KVM tracepoint or eBPF permissions are unavailable or incompatible",
            )
        })?;
        Ok(Box::new(trace))
    }
}

impl FaultTrace for Tracer {
    fn stop(&mut self) -> Result<()> {
        Tracer::stop(self).map_err(|_| {
            Failure::measure(
                "Cannot detach the write-fault collector",
                "the tracepoint detach failed",
            )
        })
    }

    fn snapshot(&mut self) -> Result<(Vec<Fault>, u64)> {
        let (faults, lost) = Tracer::snapshot(self).map_err(|_| {
            Failure::measure("Cannot read the fault snapshot", "the eBPF map scan failed")
        })?;
        let faults = faults
            .into_iter()
            .map(|fault| Fault {
                tgid: fault.tgid,
                pfn: fault.pfn,
                rip: fault.rip,
                first_ns: fault.first_ns,
                hits: fault.hits,
            })
            .collect();
        Ok((faults, lost))
    }
}

pub fn too_large() -> Failure {
    Failure::new(
        3,
        "Cannot measure this machine",
        "guest memory exceeds the 3 GiB limit",
        "untwin trace --help",
    )
}

pub fn validate_point(point: &Point) -> Result<()> {
    if point.memory > u128::from(MAX_MEMORY) {
        return Err(too_large());
    }
    if !point.x86_64 || !point.oci {
        return Err(Failure::new(
            3,
            "Cannot fork this point for measurement",
            "guest commands and the witness require an x86-64 OCI machine",
            "untwin trace --help",
        ));
    }
    let names: BTreeSet<_> = point.disks.iter().map(|disk| disk.name.as_str()).collect();
    if !names.contains("boot") || names.len() != point.disks.len() {
        return Err(Failure::measure(
            "Cannot copy the point's disks",
            "the point must have one boot disk and unique disk names",
        ));
    }
    Ok(())
}
