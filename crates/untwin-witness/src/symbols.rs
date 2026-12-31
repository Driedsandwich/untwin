use crate::procfs::{FileId, hex};
use object::read::elf::{ElfFile, ElfFile32, ElfFile64, FileHeader, ProgramHeader};
use object::{
    FileKind, Object, ObjectSection, ObjectSymbol, ReadCache, ReadRef, SectionFlags, SymbolKind,
    elf,
};
use std::collections::VecDeque;
use std::fs::File;
use std::io::{self, BufRead, BufReader};
use std::ops::Range;

struct Symbol {
    address: u64,
    end: u64,
    name: Box<str>,
}

enum Lookup<'a> {
    Missing,
    Ambiguous,
    Found(&'a str, u64),
}

impl<'a> Lookup<'a> {
    fn resolve(self) -> Option<(&'a str, u64)> {
        match self {
            Lookup::Found(name, offset) => Some((name, offset)),
            _ => None,
        }
    }
}

fn lookup(table: &[Symbol], address: u64) -> Lookup<'_> {
    let end = table.partition_point(|entry| entry.address <= address);
    let Some(nearest) = table[..end].last() else {
        return Lookup::Missing;
    };
    let mut found = None;
    for symbol in table[..end]
        .iter()
        .rev()
        .take_while(|s| s.address == nearest.address)
    {
        if address >= symbol.end {
            continue;
        }
        if let Some(previous) = found
            && previous != symbol.name.as_ref()
        {
            return Lookup::Ambiguous;
        }
        found = Some(symbol.name.as_ref());
    }
    match found {
        Some(name) => Lookup::Found(name, address - nearest.address),
        None => Lookup::Missing,
    }
}

fn elf_table<'data>(
    image: &impl Object<'data>,
    symbols: impl Iterator<Item = impl ObjectSymbol<'data>>,
) -> Vec<Symbol> {
    struct Entry {
        section: usize,
        section_end: u64,
        address: u64,
        size: u64,
        name: Box<str>,
    }
    let mut entries: Vec<_> = symbols.filter_map(|symbol| {
        if !symbol.is_definition() || !matches!(symbol.kind(), SymbolKind::Text | SymbolKind::Unknown) {
            return None;
        }
        let section_index = symbol.section_index()?;
        let section = image.section_by_index(section_index).ok()?;
        if !matches!(section.flags(), SectionFlags::Elf { sh_flags, .. } if sh_flags.contains(elf::SHF_EXECINSTR)) {
            return None;
        }
        let address = symbol.address();
        let section_end = section.address().checked_add(section.size())?;
        if !(section.address()..section_end).contains(&address) {
            return None;
        }
        let name = symbol.name().ok()?;
        if name.is_empty() {
            return None;
        }
        Some(Entry {
            section: section_index.0,
            section_end,
            address,
            size: symbol.size(),
            name: name.into(),
        })
    }).collect();
    entries.sort_unstable_by_key(|entry| (entry.section, entry.address));

    let mut table = Vec::with_capacity(entries.len());
    let mut next = None;
    for entry in entries.into_iter().rev() {
        let (next_section, next_address, same_address_end) =
            next.unwrap_or((entry.section, entry.address, entry.address + 1));
        let zero_end = if next_section != entry.section {
            entry.address + 1
        } else if next_address == entry.address {
            same_address_end
        } else {
            next_address
        };
        next = Some((entry.section, entry.address, zero_end));
        let end = if entry.size == 0 {
            zero_end
        } else {
            entry.address.saturating_add(entry.size)
        };
        table.push(Symbol {
            address: entry.address,
            end: end.min(entry.section_end),
            name: entry.name,
        });
    }
    table.sort_unstable_by_key(|symbol| symbol.address);
    table
}

struct Load {
    file: Range<u64>,
    address: u64,
}

struct Image {
    loads: Vec<Load>,
    symbols: Vec<Symbol>,
    dynamic: Vec<Symbol>,
}

impl Image {
    fn read(file: File) -> Option<Self> {
        let data = ReadCache::new(file);
        match FileKind::parse(&data).ok()? {
            FileKind::Elf32 => {
                Self::parse(ElfFile32::<object::LittleEndian, _>::parse(&data).ok()?)
            }
            FileKind::Elf64 => {
                Self::parse(ElfFile64::<object::LittleEndian, _>::parse(&data).ok()?)
            }
            _ => None,
        }
    }

    fn parse<'data, E: FileHeader, R: ReadRef<'data>>(image: ElfFile<'data, E, R>) -> Option<Self> {
        if !matches!(
            image.architecture(),
            object::Architecture::X86_64
                | object::Architecture::X86_64_X32
                | object::Architecture::I386
        ) {
            return None;
        }
        let endian = image.endian();
        let loads = image
            .elf_program_headers()
            .iter()
            .filter_map(|program| {
                if program.p_type(endian) != elf::PT_LOAD
                    || !program.p_flags(endian).contains(elf::PF_X)
                {
                    return None;
                }
                let (offset, size) = program.file_range(endian);
                let end = offset.checked_add(size.min(program.p_memsz(endian).into()))?;
                Some(Load {
                    file: offset..end,
                    address: program.p_vaddr(endian).into(),
                })
            })
            .collect();

        Some(Self {
            loads,
            symbols: elf_table(&image, image.symbols()),
            dynamic: elf_table(&image, image.dynamic_symbols()),
        })
    }

    fn resolve(&self, offset: u64) -> Option<(&str, u64)> {
        let mut addresses = self
            .loads
            .iter()
            .filter(|load| load.file.contains(&offset))
            .map(|load| load.address.checked_add(offset - load.file.start));
        let address = addresses.next()??;
        if addresses.any(|other| other != Some(address)) {
            return None;
        }
        match lookup(&self.symbols, address) {
            Lookup::Missing => lookup(&self.dynamic, address).resolve(),
            result => result.resolve(),
        }
    }
}

pub(crate) struct Images {
    entries: VecDeque<(FileId, Option<Image>)>,
}

impl Images {
    pub(crate) fn new() -> Self {
        Self {
            entries: VecDeque::new(),
        }
    }

    pub(crate) fn resolve(
        &mut self,
        identity: Option<FileId>,
        offset: u64,
        open_image: impl FnOnce() -> Option<File>,
    ) -> Option<(&str, u64)> {
        let identity = identity?;
        if let Some(index) = self.entries.iter().position(|(key, _)| *key == identity) {
            let entry = self.entries.remove(index)?;
            self.entries.push_front(entry);
        } else {
            const CACHE_SIZE: usize = 4;
            if self.entries.len() == CACHE_SIZE {
                self.entries.pop_back();
            }
            self.entries
                .push_front((identity, open_image().and_then(Image::read)));
        }
        self.entries.front()?.1.as_ref()?.resolve(offset)
    }
}

pub(crate) struct Kernel {
    symbols: Vec<Symbol>,
}

impl Kernel {
    pub(crate) fn read(file: File) -> io::Result<Self> {
        let mut reader = BufReader::new(file);
        let mut line = Vec::new();
        let mut entries = Vec::new();
        while reader.read_until(b'\n', &mut line)? != 0 {
            let mut fields = line
                .split(|b| b.is_ascii_whitespace())
                .filter(|s| !s.is_empty());
            if let (Some(address), Some(kind), Some(name)) =
                (fields.next().and_then(hex), fields.next(), fields.next())
                && address != 0
            {
                let name = matches!(kind, b"t" | b"T" | b"w" | b"W")
                    .then(|| std::str::from_utf8(name).ok().map(Box::<str>::from))
                    .flatten();
                entries.push((address, name));
            }
            line.clear();
        }
        entries.sort_unstable_by_key(|entry| entry.0);
        let mut symbols = Vec::new();
        let mut next_address = 0;
        let mut end = 0;
        for (address, name) in entries.into_iter().rev() {
            if address != next_address {
                end = if next_address == 0 {
                    address.saturating_add(1)
                } else {
                    next_address
                };
                next_address = address;
            }
            // Even a data symbol bounds the preceding text symbol.
            if let Some(name) = name {
                symbols.push(Symbol { address, end, name });
            }
        }
        symbols.reverse();
        Ok(Self { symbols })
    }

    pub(crate) fn resolve(&self, address: u64) -> Option<(&str, u64)> {
        lookup(&self.symbols, address).resolve()
    }
}
