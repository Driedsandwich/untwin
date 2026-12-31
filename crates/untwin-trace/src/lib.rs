//! Collects KVM write faults using a tracepoint eBPF program.

mod layout;
mod vmm;

pub use vmm::{Vmm, check_taps, resolve_vmm};

use std::{
    fs, io,
    mem::{offset_of, size_of},
    path::Path,
};

use aya::{
    EbpfLoader, Pod, include_bytes_aligned,
    maps::{HashMap, MapData, PerCpuArray},
    programs::{Link, TracePoint, trace_point::TracePointLink},
};
use thiserror::Error;

pub const DEFAULT_MAX_ENTRIES: u32 = 1_048_576;
pub const FORMAT_PATH: &str = "/sys/kernel/tracing/events/kvm/kvm_page_fault/format";
const KVM_PAGING_PARAMETERS: [&str; 2] = [
    "module/kvm_intel/parameters/ept",
    "module/kvm_amd/parameters/npt",
];
const OBJECT: &[u8] = include_bytes_aligned!("../bpf/faults.o");
const CATEGORY: &str = "kvm";
const EVENT: &str = "kvm_page_fault";
const PROGRAM: &str = "collect_fault";
const FAULTS: &str = "faults";
const LOST: &str = "lost";

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
pub struct Fault {
    pub tgid: u32,
    pub pfn: u64,
    pub rip: u64,
    pub first_ns: u64,
    pub hits: u32,
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("KVM write-fault measurement requires x86-64 Linux")]
    Architecture,
    #[error("fault map capacity must be greater than zero")]
    ZeroCapacity,
    #[error("cannot trace guest physical addresses without KVM EPT or NPT enabled")]
    NestedPagingDisabled,
    #[error("cannot read {FORMAT_PATH}")]
    FormatRead(#[source] io::Error),
    #[error("{CATEGORY}:{EVENT} format mismatch for {field}: {detail}")]
    Format { field: &'static str, detail: String },
    #[error("invalid embedded eBPF object")]
    Object(#[from] object::Error),
    #[error("invalid embedded eBPF object: {0}")]
    ObjectLayout(&'static str),
    #[error("failed to load the eBPF object")]
    Ebpf(#[from] aya::EbpfError),
    #[error("{operation} on {CATEGORY}:{EVENT} failed")]
    Program {
        operation: &'static str,
        #[source]
        source: aya::programs::ProgramError,
    },
    #[error("eBPF map access failed")]
    Map(#[from] aya::maps::MapError),
    #[error("the sum of per-CPU lost counters exceeds u64")]
    LostOverflow,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FaultKey {
    pfn: u64,
    tgid: u32,
    reserved: u32,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct FaultValue {
    rip: u64,
    first_ns: u64,
    hits: u32,
    reserved: u32,
}

const _: () = {
    assert!(size_of::<FaultKey>() == 16);
    assert!(offset_of!(FaultKey, pfn) == 0);
    assert!(offset_of!(FaultKey, tgid) == 8);
    assert!(offset_of!(FaultKey, reserved) == 12);
    assert!(size_of::<FaultValue>() == 24);
    assert!(offset_of!(FaultValue, rip) == 0);
    assert!(offset_of!(FaultValue, first_ns) == 8);
    assert!(offset_of!(FaultValue, hits) == 16);
    assert!(offset_of!(FaultValue, reserved) == 20);
};

// SAFETY: The repr(C) key consists of integer fields with no implicit padding.
unsafe impl Pod for FaultKey {}
// SAFETY: The repr(C) value consists of integer fields with no implicit padding.
unsafe impl Pod for FaultValue {}

/// Owns an unpinned tracepoint link. Dropping this value detaches the program.
pub struct Tracer {
    link: Option<TracePointLink>,
    faults: HashMap<MapData, FaultKey, FaultValue>,
    lost: PerCpuArray<MapData, u64>,
}

impl Tracer {
    /// Attaches with the supplied map capacity, or the default when passed `None`.
    pub fn attach(tgid: u32, max: impl Into<Option<u32>>) -> Result<Self, Error> {
        Self::attach_with_sysfs(tgid, max.into(), Path::new("/sys"))
    }

    fn attach_with_sysfs(tgid: u32, max: Option<u32>, sysfs: &Path) -> Result<Self, Error> {
        if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            return Err(Error::Architecture);
        }
        let max = match max {
            Some(0) => return Err(Error::ZeroCapacity),
            Some(entries) => entries,
            None => DEFAULT_MAX_ENTRIES,
        };
        check_nested_paging(sysfs)?;
        let format = fs::read_to_string(FORMAT_PATH).map_err(Error::FormatRead)?;
        let layout = layout::validate(&format)?;
        let object = layout::relocate(OBJECT, &layout)?;
        let mut bpf = EbpfLoader::new()
            .map_max_entries(FAULTS, max)
            .override_global("target_tgid", &tgid, true)
            .load(&object)?;
        let faults = bpf
            .take_map(FAULTS)
            .ok_or(Error::ObjectLayout("faults map is missing"))?
            .try_into()?;
        let lost = bpf
            .take_map(LOST)
            .ok_or(Error::ObjectLayout("lost map is missing"))?
            .try_into()?;
        let program: &mut TracePoint = bpf
            .program_mut(PROGRAM)
            .ok_or(Error::ObjectLayout("collector program is missing"))?
            .try_into()
            .map_err(program_error("finding the tracepoint program"))?;
        program
            .load()
            .map_err(program_error("loading the tracepoint program"))?;
        let link = program
            .attach(CATEGORY, EVENT)
            .map_err(program_error("attaching"))?;
        let link = program
            .take_link(link)
            .map_err(program_error("taking ownership of the tracepoint link"))?;
        Ok(Self {
            link: Some(link),
            faults,
            lost,
        })
    }

    /// Detaches the link and keeps the maps available for a final snapshot.
    pub fn stop(&mut self) -> Result<(), Error> {
        if let Some(link) = self.link.take() {
            link.detach().map_err(program_error("detaching"))?;
        }
        Ok(())
    }

    /// Returns the faults sorted by (tgid, pfn) and the number of writes that could not be recorded.
    /// While attached, the maps can change during the scan.
    pub fn snapshot(&self) -> Result<(Vec<Fault>, u64), Error> {
        let mut faults = self
            .faults
            .iter()
            .map(|row| row.map(|(key, value)| decode(key, value)))
            .collect::<Result<Vec<_>, _>>()?;
        faults.sort_unstable_by_key(|fault| (fault.tgid, fault.pfn));
        let lost = total_lost(&self.lost.get(&0, 0)?)?;
        Ok((faults, lost))
    }
}

fn check_nested_paging(sysfs: &Path) -> Result<(), Error> {
    if KVM_PAGING_PARAMETERS.iter().any(|parameter| {
        fs::read_to_string(sysfs.join(parameter))
            .is_ok_and(|value| matches!(value.trim(), "Y" | "1"))
    }) {
        Ok(())
    } else {
        Err(Error::NestedPagingDisabled)
    }
}

fn program_error(operation: &'static str) -> impl FnOnce(aya::programs::ProgramError) -> Error {
    move |source| Error::Program { operation, source }
}

fn decode(key: FaultKey, value: FaultValue) -> Fault {
    Fault {
        tgid: key.tgid,
        pfn: key.pfn,
        rip: value.rip,
        first_ns: value.first_ns,
        hits: value.hits,
    }
}

fn total_lost(counts: &[u64]) -> Result<u64, Error> {
    counts.iter().try_fold(0u64, |total, &count| {
        total.checked_add(count).ok_or(Error::LostOverflow)
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    struct TestSysfs(PathBuf);

    impl TestSysfs {
        fn new(name: &str) -> io::Result<Self> {
            let root =
                std::env::temp_dir().join(format!("untwin-sysfs-{}-{name}", std::process::id()));
            fs::create_dir(&root)?;
            Ok(Self(root))
        }

        fn write(&self, parameter: &str, value: &str) -> io::Result<()> {
            let path = self.0.join(parameter);
            fs::create_dir_all(path.parent().expect("parameter has a parent directory"))?;
            fs::write(path, value)
        }
    }

    impl Drop for TestSysfs {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn accepts_intel_ept() -> Result<(), Box<dyn std::error::Error>> {
        let sysfs = TestSysfs::new("intel")?;
        sysfs.write("module/kvm_intel/parameters/ept", "Y\n")?;
        check_nested_paging(&sysfs.0)?;
        Ok(())
    }

    #[test]
    fn accepts_amd_npt() -> Result<(), Box<dyn std::error::Error>> {
        let sysfs = TestSysfs::new("amd")?;
        sysfs.write("module/kvm_intel/parameters/ept", "N\n")?;
        sysfs.write("module/kvm_amd/parameters/npt", "1\n")?;
        check_nested_paging(&sysfs.0)?;
        Ok(())
    }

    #[test]
    fn refuses_attach_when_nested_paging_is_disabled() -> io::Result<()> {
        let sysfs = TestSysfs::new("disabled")?;
        sysfs.write("module/kvm_intel/parameters/ept", "N\n")?;
        sysfs.write("module/kvm_amd/parameters/npt", "0\n")?;
        assert!(matches!(
            Tracer::attach_with_sysfs(1, None, &sysfs.0),
            Err(Error::NestedPagingDisabled)
        ));
        Ok(())
    }

    #[test]
    fn refuses_attach_when_paging_parameters_are_missing() -> io::Result<()> {
        let sysfs = TestSysfs::new("missing")?;
        assert!(matches!(
            Tracer::attach_with_sysfs(1, None, &sysfs.0),
            Err(Error::NestedPagingDisabled)
        ));
        Ok(())
    }

    #[test]
    fn decodes_a_fault_map_row() {
        let key = FaultKey {
            pfn: 0x8_7654_3210,
            tgid: 67173,
            reserved: 0,
        };
        let value = FaultValue {
            rip: 0xffff_ffff_8e12_d601,
            first_ns: 10_345_011,
            hits: 3,
            reserved: 0,
        };
        assert_eq!(
            decode(key, value),
            Fault {
                tgid: 67173,
                pfn: 0x8_7654_3210,
                rip: 0xffff_ffff_8e12_d601,
                first_ns: 10_345_011,
                hits: 3
            }
        );
    }

    #[test]
    fn sums_lost_faults_across_cpus() -> Result<(), Error> {
        assert_eq!(total_lost(&[0, 0, 0])?, 0);
        assert_eq!(total_lost(&[8, 0, 3, 17])?, 28);
        assert!(matches!(
            total_lost(&[u64::MAX, 1]),
            Err(Error::LostOverflow)
        ));
        Ok(())
    }

    #[test]
    fn refuses_a_zero_capacity_before_accessing_tracefs() {
        assert!(matches!(Tracer::attach(1, 0u32), Err(Error::ZeroCapacity)));
    }

    #[test]
    #[ignore = "requires privileges and the KVM page-fault tracepoint"]
    fn attaches_to_kvm_and_detaches_on_drop() -> Result<(), Error> {
        // The tiny map is suitable for a smoke test on a host running a KVM write workload.
        let tracer = Tracer::attach(std::process::id(), 2u32)?;
        let (faults, _) = tracer.snapshot()?;
        assert!(faults.len() <= 2);
        drop(tracer);
        Ok(())
    }
}
