//! Read-only client for the Virtax host control ABI.

mod abi;
mod linux;

use std::{collections::TryReserveError, io};

pub use abi::{Held, Listed, Name, Pages};
pub use linux::{ABI_PATH, CONTROL_PATH, LinuxDevice};
use thiserror::Error;

const ABI_VERSION: u32 = 2;
const PAGE: usize = 4096;
const MAX_MACHINE_SIZE: u64 = 3 * 1024 * 1024 * 1024;
const REGION_BATCH: usize = 512;
const READ_BATCH: usize = 1024 * 1024;
const HOLD_ATTEMPTS: usize = 8;

#[derive(Debug, Error)]
pub enum Error {
    #[error("Virtax measurement requires x86-64 Linux")]
    Architecture,
    #[error("Virtax measurement requires 4096-byte pages; sysconf returned {0}")]
    PageSize(libc::c_long),
    #[error("cannot read the Virtax host ABI at {ABI_PATH}")]
    AbiRead(#[source] io::Error),
    #[error("Virtax host ABI must be {ABI_VERSION}; found {found:?}")]
    AbiVersion { found: String },
    #[error("cannot open {CONTROL_PATH}")]
    Open(#[source] io::Error),
    #[error("machine ID does not fit in an ABI memory name")]
    InvalidMachineId,
    #[error("no region with memory name virtax-{0}")]
    RegionNotFound(String),
    #[error("machine memory is {0} bytes; at most 3 GiB can be measured")]
    MachineTooLarge(u64),
    #[error("{call} ioctl failed")]
    Ioctl {
        call: &'static str,
        #[source]
        source: io::Error,
    },
    #[error("{call} ioctl reported Virtax failure {code}")]
    KernelFailure { call: &'static str, code: u32 },
    #[error("invalid {call} reply: {detail}")]
    InvalidReply {
        call: &'static str,
        detail: &'static str,
    },
    #[error("holds kept growing after {HOLD_ATTEMPTS} attempts")]
    HoldsRetries,
    #[error("cannot allocate a Virtax result buffer")]
    Allocation(#[from] TryReserveError),
    #[error("read requires a page-aligned byte range with a representable end")]
    InvalidRange,
}

#[derive(Clone, Copy, Debug)]
pub struct RegionPage {
    pub count: u64,
    pub total: u64,
}

#[derive(Clone, Copy, Debug)]
pub struct HoldsReply {
    pub count: u64,
    pub failure: u32,
    /// Whether the ioctl returned ENOSPC and supplied the required count.
    pub needs_capacity: bool,
}

#[derive(Clone, Copy, Debug)]
pub struct ReadReply {
    pub count: u64,
    pub failure: u32,
}

/// The four read-only operations of an open device.
pub trait Device {
    fn regions(&mut self, from: u64, entries: &mut [Listed]) -> io::Result<RegionPage>;
    fn holds(&mut self, layer: &Name, runs: &mut [Pages]) -> io::Result<HoldsReply>;
    fn read(
        &mut self,
        region: &Name,
        from: u64,
        buffer: &mut [u8],
        zeros: &mut [Pages],
    ) -> io::Result<ReadReply>;
    fn held(&mut self) -> io::Result<Held>;
}

/// Supplies the ABI version and opens a device after the version check.
pub trait Backend {
    type Device: Device;

    fn abi_version(&self) -> io::Result<String>;
    fn open(&self) -> io::Result<Self::Device>;
}

pub struct Host<D = LinuxDevice> {
    device: D,
}

impl Host<LinuxDevice> {
    pub fn open() -> Result<Self, Error> {
        if !cfg!(all(target_os = "linux", target_arch = "x86_64")) {
            return Err(Error::Architecture);
        }
        // SAFETY: _SC_PAGESIZE is a valid sysconf selector and takes no pointer arguments.
        let size = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if size != PAGE as libc::c_long {
            return Err(Error::PageSize(size));
        }
        Self::with_backend(&linux::Linux)
    }
}

impl<D: Device> Host<D> {
    pub fn with_backend(backend: &impl Backend<Device = D>) -> Result<Self, Error> {
        let version = backend.abi_version().map_err(Error::AbiRead)?;
        let version = version.trim();
        if version.parse::<u32>() != Ok(ABI_VERSION) {
            return Err(Error::AbiVersion {
                found: version.to_owned(),
            });
        }
        let device = backend.open().map_err(Error::Open)?;
        Ok(Self { device })
    }

    /// Lists regions by index. Concurrent changes can affect the positions in later batches.
    pub fn regions(&mut self) -> Result<Vec<Listed>, Error> {
        let mut entries = Vec::new();
        let mut batch = vec![Listed::default(); REGION_BATCH];
        let mut from = 0;
        loop {
            let reply = ioctl_result("regions", self.device.regions(from, &mut batch))?;
            let count = reply_count("regions", reply.count, batch.len())?;
            if reply.count > reply.total.saturating_sub(from) {
                return Err(invalid_reply(
                    "regions",
                    "count exceeds the remaining regions",
                ));
            }
            entries.try_reserve(count)?;
            entries.extend_from_slice(&batch[..count]);
            from += reply.count;
            if from >= reply.total {
                return Ok(entries);
            }
            if count == 0 {
                return Err(invalid_reply("regions", "pagination made no progress"));
            }
        }
    }

    /// Looks up the exact ABI memory name of a machine and checks the measurement size limit.
    pub fn find_region(&mut self, machine_id: &str) -> Result<Listed, Error> {
        const PREFIX: &[u8] = b"virtax-";
        let mut name: Name = [0; 64];
        if machine_id.is_empty()
            || machine_id.len() >= name.len() - PREFIX.len()
            || machine_id.as_bytes().contains(&0)
        {
            return Err(Error::InvalidMachineId);
        }
        name[..PREFIX.len()].copy_from_slice(PREFIX);
        name[PREFIX.len()..PREFIX.len() + machine_id.len()].copy_from_slice(machine_id.as_bytes());

        let entry = self
            .regions()?
            .into_iter()
            .find(|entry| entry.memory == name)
            .ok_or_else(|| Error::RegionNotFound(machine_id.to_owned()))?;
        if entry.size > MAX_MACHINE_SIZE {
            return Err(Error::MachineTooLarge(entry.size));
        }
        Ok(entry)
    }

    /// Gets the byte runs held by a layer.
    pub fn holds(&mut self, layer: &Name) -> Result<Vec<Pages>, Error> {
        let mut runs = vec![Pages::default(); 512];
        for attempt in 1..=HOLD_ATTEMPTS {
            let reply = ioctl_result("holds", self.device.holds(layer, &mut runs))?;
            check_failure("holds", reply.failure)?;
            if !reply.needs_capacity {
                let count = reply_count("holds", reply.count, runs.len())?;
                runs.truncate(count);
                return Ok(runs);
            }
            let count = usize::try_from(reply.count)
                .ok()
                .filter(|&count| count > runs.len())
                .ok_or_else(|| invalid_reply("holds", "ENOSPC without a larger count"))?;
            if attempt == HOLD_ATTEMPTS {
                break;
            }
            runs.try_reserve_exact(count - runs.len())?;
            runs.resize(count, Pages::default());
        }
        Err(Error::HoldsRetries)
    }

    /// Reads a page-aligned range, up to 1 MiB per ioctl. An error can leave partial data in `buffer`.
    pub fn read(&mut self, region: &Name, mut from: u64, buffer: &mut [u8]) -> Result<(), Error> {
        if !from.is_multiple_of(PAGE as u64)
            || !buffer.len().is_multiple_of(PAGE)
            || from.checked_add(buffer.len() as u64).is_none()
        {
            return Err(Error::InvalidRange);
        }
        let mut zeros = [Pages::default(); READ_BATCH / PAGE];
        for chunk in buffer.chunks_mut(READ_BATCH) {
            let zeros = &mut zeros[..chunk.len() / PAGE];
            let reply = ioctl_result("read", self.device.read(region, from, chunk, zeros))?;
            check_failure("read", reply.failure)?;
            let count = reply_count("read", reply.count, zeros.len())?;
            zero_runs(chunk, from, &zeros[..count])?;
            from += chunk.len() as u64;
        }
        Ok(())
    }

    pub fn held(&mut self) -> Result<Held, Error> {
        ioctl_result("held", self.device.held())
    }
}

fn ioctl_result<T>(call: &'static str, result: io::Result<T>) -> Result<T, Error> {
    result.map_err(|source| Error::Ioctl { call, source })
}

fn check_failure(call: &'static str, code: u32) -> Result<(), Error> {
    if code == 0 {
        Ok(())
    } else {
        Err(Error::KernelFailure { call, code })
    }
}

fn invalid_reply(call: &'static str, detail: &'static str) -> Error {
    Error::InvalidReply { call, detail }
}

fn reply_count(call: &'static str, count: u64, capacity: usize) -> Result<usize, Error> {
    usize::try_from(count)
        .ok()
        .filter(|&count| count <= capacity)
        .ok_or_else(|| invalid_reply(call, "count exceeds buffer capacity"))
}

fn zero_runs(buffer: &mut [u8], from: u64, runs: &[Pages]) -> Result<(), Error> {
    for run in runs {
        let bad_range = || invalid_reply("read", "zero run is outside the requested page range");
        let start = run.from.checked_sub(from).ok_or_else(bad_range)?;
        let end = start
            .checked_add(run.size)
            .filter(|&end| end <= buffer.len() as u64)
            .ok_or_else(bad_range)?;
        if !start.is_multiple_of(PAGE as u64)
            || !run.size.is_multiple_of(PAGE as u64)
            || run.size == 0
        {
            return Err(bad_range());
        }
        buffer[start as usize..end as usize].fill(0);
    }
    Ok(())
}

#[cfg(test)]
mod tests;
