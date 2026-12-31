use std::{fs, fs::File, io, os::fd::AsRawFd, ptr};

use crate::abi::{Holds, Read, Regions};
use crate::{Backend, Device, Held, HoldsReply, Listed, Name, Pages, ReadReply, RegionPage};

pub const ABI_PATH: &str = "/sys/module/virtax_host/parameters/abi";
pub const CONTROL_PATH: &str = "/dev/virtax-control";

pub(crate) struct Linux;

/// An open Virtax control device.
pub struct LinuxDevice(File);

impl Backend for Linux {
    type Device = LinuxDevice;

    fn abi_version(&self) -> io::Result<String> {
        fs::read_to_string(ABI_PATH)
    }

    fn open(&self) -> io::Result<Self::Device> {
        File::open(CONTROL_PATH).map(LinuxDevice)
    }
}

const fn read_write_request(number: u8, size: usize) -> libc::c_ulong {
    assert!(size < (1 << 14));
    (3 << 30)
        | ((size as libc::c_ulong) << 16)
        | ((b'x' as libc::c_ulong) << 8)
        | number as libc::c_ulong
}

macro_rules! control_requests {
    ($($variant:ident($arg:ty) = $number:literal),+ $(,)?) => {
        enum Request<'a> {
            $($variant(&'a mut $arg)),+
        }

        impl Request<'_> {
            fn invoke(self, file: &File) -> io::Result<()> {
                let (number, argument) = match self {
                    $(Self::$variant(argument) => (
                        read_write_request($number, size_of::<$arg>()) as libc::Ioctl,
                        ptr::from_mut(argument).cast::<libc::c_void>(),
                    )),+
                };
                // SAFETY: Each request selects its exact C layout and keeps the argument and its output buffers live during ioctl.
                let result = unsafe { libc::ioctl(file.as_raw_fd(), number, argument) };
                if result == -1 { Err(io::Error::last_os_error()) } else { Ok(()) }
            }
        }

        #[cfg(test)]
        const REQUESTS: &[libc::c_ulong] = &[$(read_write_request($number, size_of::<$arg>())),+];
    };
}

control_requests! {
    Holds(Holds) = 8,
    Held(Held) = 12,
    Read(Read) = 14,
    Regions(Regions) = 16,
}

impl Device for LinuxDevice {
    fn regions(&mut self, from: u64, entries: &mut [Listed]) -> io::Result<RegionPage> {
        let mut request = Regions {
            entries: entries.as_mut_ptr() as u64,
            capacity: entries.len() as u64,
            from,
            count: 0,
            total: 0,
        };
        Request::Regions(&mut request).invoke(&self.0)?;
        Ok(RegionPage {
            count: request.count,
            total: request.total,
        })
    }

    fn holds(&mut self, layer: &Name, runs: &mut [Pages]) -> io::Result<HoldsReply> {
        let mut request = Holds {
            layer: *layer,
            runs: runs.as_mut_ptr() as u64,
            capacity: runs.len() as u64,
            count: 0,
            failure: 0,
            reserved: 0,
        };
        let needs_capacity = match Request::Holds(&mut request).invoke(&self.0) {
            Ok(()) => false,
            Err(err) if err.raw_os_error() == Some(libc::ENOSPC) => true,
            Err(err) => return Err(err),
        };
        Ok(HoldsReply {
            count: request.count,
            failure: request.failure,
            needs_capacity,
        })
    }

    fn read(
        &mut self,
        region: &Name,
        from: u64,
        buffer: &mut [u8],
        zeros: &mut [Pages],
    ) -> io::Result<ReadReply> {
        let mut request = Read {
            region: *region,
            from,
            size: buffer.len() as u64,
            buffer: buffer.as_mut_ptr() as u64,
            zeros: zeros.as_mut_ptr() as u64,
            capacity: zeros.len() as u64,
            count: 0,
            failure: 0,
            reserved: 0,
        };
        let result = Request::Read(&mut request).invoke(&self.0);
        if request.failure == 0 {
            result?;
        }
        Ok(ReadReply {
            count: request.count,
            failure: request.failure,
        })
    }

    fn held(&mut self) -> io::Result<Held> {
        let mut held = Held::default();
        Request::Held(&mut held).invoke(&self.0)?;
        Ok(held)
    }
}

#[cfg(test)]
mod tests {
    use super::REQUESTS;

    #[test]
    fn ioctl_allowlist_contains_only_the_four_read_only_requests() {
        assert_eq!(
            REQUESTS,
            [0xc060_7808, 0xc028_780c, 0xc078_780e, 0xc028_7810]
        );
    }
}
