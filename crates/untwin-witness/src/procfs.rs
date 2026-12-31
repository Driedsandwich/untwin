use rustix::fs::{Mode, OFlags, openat, readlinkat};
use serde::Serialize;
use std::ffi::OsStr;
use std::fs::File;
use std::io::{self, Read};
use std::os::unix::{ffi::OsStrExt, fs::MetadataExt};
use std::path::Path;

pub(crate) const PAGE_SIZE: u64 = 4096;
pub(crate) const USER_END: u64 = 1 << 47;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub(crate) struct FileId {
    major: u32,
    minor: u32,
    inode: u64,
}

impl FileId {
    fn of(file: &File) -> io::Result<Self> {
        let metadata = file.metadata()?;
        Ok(Self {
            major: rustix::fs::major(metadata.dev()),
            minor: rustix::fs::minor(metadata.dev()),
            inode: metadata.ino(),
        })
    }
}

pub(crate) struct ProcDir {
    dir: File,
}

impl ProcDir {
    pub(crate) fn open(path: &Path) -> io::Result<Self> {
        Ok(Self {
            dir: File::open(path)?,
        })
    }

    pub(crate) fn id(&self) -> io::Result<FileId> {
        FileId::of(&self.dir)
    }

    pub(crate) fn file(&self, path: impl rustix::path::Arg) -> io::Result<File> {
        Ok(openat(
            &self.dir,
            path,
            OFlags::RDONLY | OFlags::CLOEXEC | OFlags::NONBLOCK,
            Mode::empty(),
        )?
        .into())
    }

    fn read(&self, path: &str) -> io::Result<Vec<u8>> {
        let mut data = Vec::new();
        self.file(path)?.read_to_end(&mut data)?;
        Ok(data)
    }

    fn link(&self, path: &str) -> io::Result<Vec<u8>> {
        Ok(readlinkat(&self.dir, path, Vec::new())?.into_bytes())
    }

    pub(crate) fn info(&self, pid: u32) -> io::Result<Process> {
        let ppid = self.parent()?;
        let comm = self.read("comm")?;
        if comm.is_empty() {
            return Err(invalid("empty proc comm"));
        }
        Ok(Process {
            pid,
            ppid,
            comm: String::from_utf8_lossy(without_newline(&comm)).into_owned(),
            exe: self
                .link("exe")
                .ok()
                .map(|s| String::from_utf8_lossy(&s).into_owned()),
        })
    }

    pub(crate) fn parent(&self) -> io::Result<u32> {
        let stat = self.read("stat")?;
        let end = stat
            .iter()
            .rposition(|&b| b == b')')
            .ok_or_else(|| invalid("invalid proc stat"))?;
        let mut fields = stat[end + 1..]
            .split(|b| b.is_ascii_whitespace())
            .filter(|s| !s.is_empty());
        let state = fields
            .next()
            .ok_or_else(|| invalid("missing process state"))?;
        if matches!(state, b"X" | b"x" | b"Z") {
            return Err(io::Error::new(
                io::ErrorKind::NotFound,
                "process has exited",
            ));
        }
        fields
            .next()
            .and_then(decimal)
            .ok_or_else(|| invalid("missing parent PID"))
    }

    fn mapped_path(&self, mapping: &Mapping) -> String {
        format!("map_files/{:x}-{:x}", mapping.start, mapping.end)
    }

    pub(crate) fn image(&self, mapping: &Mapping) -> Option<File> {
        let identity = mapping.file?;
        let open_verified = |path: &OsStr| {
            let file = self.file(path).ok()?;
            (file.metadata().ok()?.is_file() && FileId::of(&file).ok()? == identity).then_some(file)
        };

        if let Some(file) = open_verified(OsStr::new(&self.mapped_path(mapping))) {
            return Some(file);
        }

        if !mapping.path.starts_with(b"/") {
            return None;
        }

        let names = [
            mapping.path.as_ref(),
            mapping
                .path
                .strip_suffix(b" (deleted)")
                .unwrap_or(&mapping.path),
        ];
        for name in names {
            let mut path = b"root".to_vec();
            path.extend_from_slice(name);
            if let Some(file) = open_verified(OsStr::from_bytes(&path)) {
                return Some(file);
            }
            if let Some(decoded) = decode_newlines(&path)
                && let Some(file) = open_verified(OsStr::from_bytes(&decoded))
            {
                return Some(file);
            }
        }
        None
    }

    pub(crate) fn display_path(&self, mapping: &Mapping) -> String {
        // maps escapes newlines and cannot distinguish them from a literal backslash sequence.
        if mapping.file.is_some()
            && mapping.path.windows(4).any(|window| window == b"\\012")
            && let Ok(path) = self.link(&self.mapped_path(mapping))
            && escape_newlines(&path) == mapping.path.as_ref()
        {
            return String::from_utf8_lossy(&path).into_owned();
        }
        String::from_utf8_lossy(&mapping.path).into_owned()
    }
}

pub(crate) fn without_newline(line: &[u8]) -> &[u8] {
    line.strip_suffix(b"\n").unwrap_or(line)
}

pub(crate) fn invalid(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

pub(crate) fn decimal<T: std::str::FromStr>(bytes: &[u8]) -> Option<T> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(bytes).ok()?.parse().ok()
}

pub(crate) fn hex(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || !bytes.iter().all(u8::is_ascii_hexdigit) {
        return None;
    }
    u64::from_str_radix(std::str::from_utf8(bytes).ok()?, 16).ok()
}

fn decode_newlines(bytes: &[u8]) -> Option<Vec<u8>> {
    let first = bytes.windows(4).position(|s| s == b"\\012")?;
    let mut decoded = bytes[..first].to_vec();
    let mut rest = &bytes[first..];
    while let Some((&byte, tail)) = rest.split_first() {
        if let Some(tail) = rest.strip_prefix(b"\\012") {
            decoded.push(b'\n');
            rest = tail;
        } else {
            decoded.push(byte);
            rest = tail;
        }
    }
    Some(decoded)
}

fn escape_newlines(bytes: &[u8]) -> Vec<u8> {
    let mut escaped = Vec::new();
    for &byte in bytes {
        match byte {
            b'\n' => escaped.extend_from_slice(b"\\012"),
            _ => escaped.push(byte),
        }
    }
    escaped
}

#[derive(Serialize)]
pub(crate) struct Process {
    pub pid: u32,
    pub ppid: u32,
    pub comm: String,
    pub exe: Option<String>,
}

pub(crate) struct Mapping {
    pub start: u64,
    pub end: u64,
    pub executable: bool,
    pub offset: u64,
    pub file: Option<FileId>,
    path: Box<[u8]>,
}

impl Mapping {
    pub(crate) fn parse(mut line: &[u8]) -> io::Result<Self> {
        let mut field = || {
            line = line.trim_ascii_start();
            let end = line
                .iter()
                .position(u8::is_ascii_whitespace)
                .unwrap_or(line.len());
            let (value, rest) = line.split_at(end);
            line = rest;
            value
        };
        let (start, end) =
            parse_pair(field(), b'-').ok_or_else(|| invalid("invalid maps range"))?;
        let perms = field();
        if start >= end
            || !start.is_multiple_of(PAGE_SIZE)
            || !end.is_multiple_of(PAGE_SIZE)
            || perms.len() != 4
        {
            return Err(invalid("invalid maps range or permissions"));
        }
        let offset = hex(field()).ok_or_else(|| invalid("invalid maps offset"))?;
        let (major, minor) =
            parse_pair(field(), b':').ok_or_else(|| invalid("invalid maps device"))?;
        let major = u32::try_from(major).map_err(|_| invalid("invalid maps device major"))?;
        let minor = u32::try_from(minor).map_err(|_| invalid("invalid maps device minor"))?;
        let inode = decimal(field()).ok_or_else(|| invalid("invalid maps inode"))?;
        Ok(Self {
            start,
            end,
            executable: perms[2] == b'x',
            offset,
            file: (inode != 0).then_some(FileId {
                major,
                minor,
                inode,
            }),
            path: line.trim_ascii_start().into(),
        })
    }

    pub(crate) fn file_offset(&self, rip: u64) -> Option<u64> {
        self.file?;
        self.offset.checked_add(rip.checked_sub(self.start)?)
    }

    pub(crate) fn kind(&self) -> &'static str {
        match self.path.as_ref() {
            b"" if self.file.is_none() => "anon",
            b"[heap]" => "heap",
            b"[stack]" => "stack",
            name if name.starts_with(b"[stack:") => "stack",
            name if name.starts_with(b"[anon:") || name.starts_with(b"[anon_shmem:") => "anon",
            _ if self.file.is_some() => "file",
            _ => "other",
        }
    }
}

fn parse_pair(bytes: &[u8], separator: u8) -> Option<(u64, u64)> {
    let index = bytes.iter().position(|&b| b == separator)?;
    Some((hex(&bytes[..index])?, hex(&bytes[index + 1..])?))
}
