//! Resolves a Virtax eth0 address using read-only host observations.

use std::{
    collections::BTreeSet,
    fs, io,
    mem::size_of,
    net::Ipv4Addr,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    path::Path,
};

use aya::{
    maps::{HashMap, Map, MapData, MapError},
    programs::{SchedClassifier, TcAttachType},
};
use aya_obj::generated::{BPF_F_RDONLY, bpf_cmd, bpf_map_info, bpf_map_type};
use thiserror::Error;

const MAP_NAME: &[u8] = b"VIRTAX_TAPS\0";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Vmm {
    pub pid: u32,
    pub started: u64,
}

#[derive(Debug, Error)]
pub enum Error {
    #[error("cannot enumerate or open eBPF maps read-only")]
    Open(#[from] io::Error),
    #[error("VIRTAX_TAPS was not found")]
    MissingMap,
    #[error("VIRTAX_TAPS is not a hash map with four-byte keys and values")]
    MapLayout,
    #[error("cannot look up an interface in VIRTAX_TAPS")]
    Lookup(#[from] MapError),
    #[error("no virtax-vmm process matches the fork's eth0 address")]
    NoMatch,
    #[error("several virtax-vmm processes match the fork's eth0 address")]
    ManyMatches,
    #[error("a matching VMM changed while its process identity was being read")]
    Changed,
}

fn bpf<T>(command: bpf_cmd, attr: &mut T) -> io::Result<libc::c_long> {
    // SAFETY: Callers supply the Linux UAPI attribute layout and live buffers for
    // the command. Linux reads or writes at most the lengths in these attributes.
    let result = unsafe { libc::syscall(libc::SYS_bpf, command as u32, attr, size_of::<T>()) };
    if result < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(result)
    }
}

fn open_read_only(id: u32) -> io::Result<(OwnedFd, bpf_map_info)> {
    let fd = bpf(bpf_cmd::BPF_MAP_GET_FD_BY_ID, &mut [id, 0, BPF_F_RDONLY])?;
    // SAFETY: A successful MAP_GET_FD_BY_ID returned a new owned descriptor.
    let fd = unsafe { OwnedFd::from_raw_fd(fd as libc::c_int) };
    // SAFETY: All fields of the UAPI info structure are integers.
    let mut info: bpf_map_info = unsafe { std::mem::zeroed() };
    #[repr(C)]
    struct InfoAttr {
        fd: u32,
        len: u32,
        address: u64,
    }
    bpf(
        bpf_cmd::BPF_OBJ_GET_INFO_BY_FD,
        &mut InfoAttr {
            fd: fd.as_raw_fd() as u32,
            len: size_of::<bpf_map_info>() as u32,
            address: std::ptr::from_mut(&mut info) as u64,
        },
    )?;
    Ok((fd, info))
}

fn named_taps(info: &bpf_map_info) -> bool {
    info.name
        .iter()
        .map(|&c| c as u8)
        .take(MAP_NAME.len())
        .eq(MAP_NAME.iter().copied())
}

pub fn check_taps() -> Result<(), Error> {
    let mut id = 0;
    loop {
        // UAPI: start_id/map_id, next_id, open_flags.
        let mut attr = [id, 0, 0];
        match bpf(bpf_cmd::BPF_MAP_GET_NEXT_ID, &mut attr) {
            Ok(_) => id = attr[1],
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Err(Error::MissingMap),
            Err(error) => return Err(error.into()),
        }
        match open_read_only(id) {
            Ok((_, info)) if named_taps(&info) => return Ok(()),
            Ok(_) => {}
            // A map can disappear between enumeration and open.
            Err(error) if error.kind() == io::ErrorKind::NotFound => {}
            Err(error) => return Err(error.into()),
        }
    }
}

type TapLookup = Result<Option<Ipv4Addr>, Error>;

trait TapKernel {
    fn ingress_maps(&self, index: u32) -> Option<BTreeSet<u32>>;
    fn tap_map(&self, id: u32) -> Result<Option<impl FnOnce(u32) -> TapLookup>, Error>;
}

struct Linux;

impl TapKernel for Linux {
    fn ingress_maps(&self, index: u32) -> Option<BTreeSet<u32>> {
        let (_, programs) = SchedClassifier::query_tcx(index, TcAttachType::Ingress).ok()?;
        let mut ids = BTreeSet::new();
        for program in programs {
            ids.extend(program.map_ids().ok()??);
        }
        Some(ids)
    }

    fn tap_map(&self, id: u32) -> Result<Option<impl FnOnce(u32) -> TapLookup>, Error> {
        let (fd, info) = open_read_only(id)?;
        Ok(named_taps(&info).then_some(move |index| {
            if info.type_ != bpf_map_type::BPF_MAP_TYPE_HASH as u32
                || info.key_size != 4
                || info.value_size != 4
            {
                return Err(Error::MapLayout);
            }
            let map: HashMap<MapData, u32, [u8; 4]> =
                Map::HashMap(MapData::from_fd(fd)?).try_into()?;
            match map.get(&index, 0) {
                Ok(bytes) => Ok(Some(Ipv4Addr::from(bytes))),
                Err(MapError::KeyNotFound) => Ok(None),
                Err(error) => Err(error.into()),
            }
        }))
    }
}

fn tied_to_tap(kernel: &impl TapKernel, index: u32, address: Ipv4Addr) -> Result<bool, Error> {
    let Some(ids) = kernel.ingress_maps(index) else {
        return Ok(false);
    };
    let mut taps = None;
    for id in ids {
        if let Some(map) = kernel.tap_map(id)?
            && taps.replace(map).is_some()
        {
            return Ok(false);
        }
    }
    match taps {
        Some(map) => Ok(map(index)? == Some(address)),
        None => Ok(false),
    }
}

pub fn resolve_vmm(address: Ipv4Addr) -> Result<Vmm, Error> {
    resolve_at(Path::new("/proc"), Path::new("/sys/class/net"), |index| {
        tied_to_tap(&Linux, index, address)
    })
}

fn start_time(stat: &[u8]) -> Option<u64> {
    // comm can contain arbitrary bytes and parentheses. Fields after it start at 3.
    let end = stat.iter().rposition(|&byte| byte == b')')?;
    std::str::from_utf8(&stat[end + 1..])
        .ok()?
        .split_ascii_whitespace()
        .nth(19)?
        .parse()
        .ok()
}

fn read_start(path: &Path) -> Option<u64> {
    start_time(&fs::read(path.join("stat")).ok()?)
}

fn resolve_at(
    proc: &Path,
    net: &Path,
    owns: impl Fn(u32) -> Result<bool, Error>,
) -> Result<Vmm, Error> {
    let mut found = None;
    for entry in fs::read_dir(proc)? {
        let entry = entry?;
        let Some(pid) = entry
            .file_name()
            .to_str()
            .and_then(|value| value.parse::<u32>().ok())
        else {
            continue;
        };
        let process = entry.path();
        if !fs::read_link(process.join("exe")).is_ok_and(|exe| {
            matches!(
                exe.file_name().and_then(|name| name.to_str()),
                Some("virtax-vmm" | "virtax-vmm (deleted)")
            )
        }) {
            continue;
        }
        let started = read_start(&process);
        let Ok(fds) = fs::read_dir(process.join("fd")) else {
            continue;
        };
        for fd in fds.flatten() {
            if fs::read_link(fd.path()).as_deref().ok() != Some(Path::new("/dev/net/tun")) {
                continue;
            }
            let Ok(info) = fs::read_to_string(process.join("fdinfo").join(fd.file_name())) else {
                continue;
            };
            let Some(tap) = info.lines().find_map(|line| line.strip_prefix("iff:\t")) else {
                continue;
            };
            if tap.is_empty() || tap.contains('/') || matches!(tap, "." | "..") {
                continue;
            }
            let Ok(index) = fs::read_to_string(net.join(tap).join("ifindex")) else {
                continue;
            };
            let Ok(index) = index.trim().parse() else {
                continue;
            };
            if !owns(index)? {
                continue;
            }
            let Some(started) = started.filter(|time| Some(*time) == read_start(&process)) else {
                return Err(Error::Changed);
            };
            if found.replace(Vmm { pid, started }).is_some() {
                return Err(Error::ManyMatches);
            }
            break;
        }
    }
    found.ok_or(Error::NoMatch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;

    const GUEST: Ipv4Addr = Ipv4Addr::new(10, 4, 3, 2);
    const OTHER: Ipv4Addr = Ipv4Addr::new(10, 2, 3, 4);

    struct FakeKernel {
        loaded: Vec<(u32, Option<Ipv4Addr>)>,
        attached: Option<Vec<u32>>,
    }

    const IFINDEX: u32 = 700;

    impl TapKernel for FakeKernel {
        fn ingress_maps(&self, index: u32) -> Option<BTreeSet<u32>> {
            assert_eq!(index, IFINDEX);
            Some(self.attached.as_ref()?.iter().copied().collect())
        }

        fn tap_map(&self, id: u32) -> Result<Option<impl FnOnce(u32) -> TapLookup>, Error> {
            assert!(self.attached.as_ref().unwrap().contains(&id));
            Ok(self
                .loaded
                .iter()
                .find(|(map_id, _)| *map_id == id)
                .map(|(_, address)| {
                    |index| {
                        assert_eq!(index, IFINDEX);
                        Ok(*address)
                    }
                }))
        }
    }

    impl FakeKernel {
        fn matches(&self) -> Result<bool, Error> {
            tied_to_tap(self, IFINDEX, GUEST)
        }
    }

    #[test]
    fn e2_ignores_the_only_match_in_a_stale_map() {
        let kernel = FakeKernel {
            loaded: vec![(1, Some(GUEST)), (2, None)],
            attached: Some(vec![2]),
        };
        assert!(!kernel.matches().unwrap());
    }

    #[test]
    fn e2_uses_the_attached_value_for_the_same_ifindex() {
        let mut kernel = FakeKernel {
            loaded: vec![(1, Some(GUEST)), (2, Some(OTHER))],
            attached: Some(vec![2]),
        };
        assert!(!kernel.matches().unwrap());
        kernel.loaded.swap(0, 1);
        assert!(!kernel.matches().unwrap());
        kernel.attached = Some(vec![1, 1]);
        assert!(kernel.matches().unwrap());
    }

    #[test]
    fn e2_refuses_two_matching_maps_on_one_tap() {
        let kernel = FakeKernel {
            loaded: vec![(1, Some(GUEST)), (2, Some(GUEST))],
            attached: Some(vec![1, 2]),
        };
        assert!(!kernel.matches().unwrap());
    }

    #[test]
    fn e2_refuses_a_tap_when_an_ingress_program_cannot_be_read() {
        let kernel = FakeKernel {
            loaded: vec![(1, Some(GUEST))],
            attached: None,
        };
        assert!(!kernel.matches().unwrap());
    }

    #[test]
    fn d1_resolves_from_tun_ifindex_and_rejects_nonunique_matches() -> io::Result<()> {
        let root = std::env::temp_dir().join(format!("untwin-vmm-{}", std::process::id()));
        fs::create_dir(&root)?;
        let result = (|| {
            let proc = root.join("proc");
            let sys = root.join("net");
            let add = |pid: u32, tap: &str, index: u32, start: u64| -> io::Result<()> {
                let process = proc.join(pid.to_string());
                fs::create_dir_all(process.join("fd"))?;
                fs::create_dir_all(process.join("fdinfo"))?;
                fs::create_dir_all(sys.join(tap))?;
                symlink("/usr/bin/virtax-vmm", process.join("exe"))?;
                symlink("/dev/net/tun", process.join("fd/3"))?;
                fs::write(process.join("fdinfo/3"), format!("pos:\t0\niff:\t{tap}\n"))?;
                fs::write(sys.join(tap).join("ifindex"), format!("{index}\n"))?;
                let mut stat = format!("{pid} (").into_bytes();
                stat.push(0xff);
                stat.extend(format!(") noisy) S{} {start} 17\n", " 0".repeat(18)).bytes());
                fs::write(process.join("stat"), stat)
            };
            add(52, "tap-a", 700, 888)?;
            add(99, "tap-b", 800, 999)?;
            assert_eq!(
                resolve_at(&proc, &sys, |index| Ok(index == 700)).unwrap(),
                Vmm {
                    pid: 52,
                    started: 888
                }
            );
            assert!(matches!(
                resolve_at(&proc, &sys, |_| Ok(false)),
                Err(Error::NoMatch)
            ));
            assert!(matches!(
                resolve_at(&proc, &sys, |_| Ok(true)),
                Err(Error::ManyMatches)
            ));
            Ok(())
        })();
        fs::remove_dir_all(&root)?;
        result
    }
}
