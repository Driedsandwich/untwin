use crate::procfs::{PAGE_SIZE, invalid};
use std::fs::File;
use std::io::{self, ErrorKind};
use std::mem::size_of;
use std::ops::Range;
use std::os::{fd::AsRawFd, unix::fs::FileExt};

const PRESENT: u64 = 1 << 63;
const PFN_MASK: u64 = (1 << 55) - 1;
const BATCH: usize = 4096;
const SCAN_MIN_PAGES: u64 = BATCH as u64;

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct Region {
    start: u64,
    end: u64,
    categories: u64,
}

#[repr(C)]
#[derive(Default)]
struct ScanArgs {
    size: u64,
    flags: u64,
    start: u64,
    end: u64,
    walk_end: u64,
    vec: u64,
    vec_len: u64,
    max_pages: u64,
    category_inverted: u64,
    category_mask: u64,
    category_anyof_mask: u64,
    return_mask: u64,
}

// Linux UAPI _IOWR('f', 16, struct pm_scan_arg) on x86-64.
const PAGEMAP_SCAN: u32 =
    (3 << 30) | ((size_of::<ScanArgs>() as u32) << 16) | (b'f' as u32) << 8 | 16;
const PAGE_IS_PRESENT: u64 = 1 << 3;

pub(crate) struct Reader {
    file: File,
    buffer: Box<[u8]>,
    scan_available: bool,
    pub(crate) hidden_pfns: u64,
}

impl Reader {
    pub(crate) fn new(file: File) -> Self {
        Self {
            file,
            buffer: vec![0; BATCH * 8].into_boxed_slice(),
            scan_available: true,
            hidden_pfns: 0,
        }
    }

    pub(crate) fn visit(
        &mut self,
        bytes: Range<u64>,
        mut found: impl FnMut(u64, u64) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut start = bytes.start;
        let end = bytes.end;
        if self.scan_available && (end - start) / PAGE_SIZE >= SCAN_MIN_PAGES {
            let mut regions = [Region::default(); 128];
            while start < end {
                match scan(&self.file, start, end, &mut regions) {
                    Ok((count, next)) => {
                        let mut previous_end = start;
                        for region in &regions[..count] {
                            if region.start < previous_end
                                || region.start >= region.end
                                || region.end > next
                                || !region.start.is_multiple_of(PAGE_SIZE)
                                || !region.end.is_multiple_of(PAGE_SIZE)
                                || region.categories & PAGE_IS_PRESENT == 0
                            {
                                return Err(invalid("invalid PAGEMAP_SCAN region"));
                            }
                            self.read_range(region.start..region.end, &mut found)?;
                            previous_end = region.end;
                        }
                        start = next;
                    }
                    Err(e) if scan_unavailable(&e) => {
                        self.scan_available = false;
                        break;
                    }
                    Err(e) => return Err(e),
                }
            }
        }
        self.read_range(start..end, &mut found)
    }

    fn read_range(
        &mut self,
        bytes: Range<u64>,
        found: &mut impl FnMut(u64, u64) -> io::Result<()>,
    ) -> io::Result<()> {
        let mut page = bytes.start / PAGE_SIZE;
        let end = bytes.end / PAGE_SIZE;
        while page < end {
            let count = (end - page).min(BATCH as u64) as usize;
            let buffer = &mut self.buffer[..count * 8];
            self.file.read_exact_at(buffer, page * 8)?;
            for (index, entry) in buffer.as_chunks::<8>().0.iter().enumerate() {
                let entry = u64::from_le_bytes(*entry);
                let pfn = entry & PFN_MASK;
                // Linux also returns zero when the caller is not allowed to see PFNs.
                if entry & PRESENT != 0 {
                    if pfn == 0 {
                        self.hidden_pfns += 1;
                    } else {
                        found(pfn, (page + index as u64) * PAGE_SIZE)?;
                    }
                }
            }
            page += count as u64;
        }
        Ok(())
    }
}

fn scan(file: &File, start: u64, end: u64, regions: &mut [Region]) -> io::Result<(usize, u64)> {
    let mut args = ScanArgs {
        size: size_of::<ScanArgs>() as u64,
        start,
        end,
        vec: regions.as_mut_ptr() as u64,
        vec_len: regions.len() as u64,
        category_mask: PAGE_IS_PRESENT,
        return_mask: PAGE_IS_PRESENT,
        ..ScanArgs::default()
    };
    loop {
        // SAFETY: The argument and output array have the Linux UAPI layouts and live through this read-only ioctl.
        let count = unsafe { libc::ioctl(file.as_raw_fd(), PAGEMAP_SCAN as _, &mut args) };
        if count >= 0 {
            let count = count as usize;
            if count <= regions.len()
                && args.walk_end > start
                && args.walk_end <= end
                && args.walk_end.is_multiple_of(PAGE_SIZE)
            {
                return Ok((count, args.walk_end));
            }
            return Err(invalid("invalid PAGEMAP_SCAN result"));
        }
        let error = io::Error::last_os_error();
        if error.kind() != ErrorKind::Interrupted {
            return Err(error);
        }
    }
}

fn scan_unavailable(error: &io::Error) -> bool {
    matches!(
        error.raw_os_error(),
        Some(
            libc::ENOTTY
                | libc::EINVAL
                | libc::ENOSYS
                | libc::EOPNOTSUPP
                | libc::EPERM
                | libc::EACCES
        )
    )
}

pub(crate) struct Flags {
    file: Option<File>,
    start: u64,
    entries: usize,
    buffer: [u8; 4096],
}

impl Flags {
    pub(crate) fn new(file: Option<File>) -> Self {
        Self {
            file,
            start: 0,
            entries: 0,
            buffer: [0; 4096],
        }
    }

    pub(crate) fn read(&mut self, pfn: u64) -> Option<u64> {
        let file = self.file.as_ref()?;
        if !(self.start..self.start + self.entries as u64).contains(&pfn) {
            let per_block = (self.buffer.len() / 8) as u64;
            self.start = pfn / per_block * per_block;
            self.entries = self
                .start
                .checked_mul(8)
                .and_then(|offset| {
                    loop {
                        match file.read_at(&mut self.buffer, offset) {
                            Err(error) if error.kind() == ErrorKind::Interrupted => continue,
                            result => break result.ok().map(|bytes| bytes / 8),
                        }
                    }
                })
                .unwrap_or(0);
        }
        let slot = (pfn - self.start) as usize;
        self.buffer
            .as_chunks::<8>()
            .0
            .get(slot)
            .filter(|_| slot < self.entries)
            .copied()
            .map(u64::from_le_bytes)
    }
}
