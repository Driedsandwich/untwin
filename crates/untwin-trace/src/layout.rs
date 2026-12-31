use object::{Architecture, Object, ObjectSection};

use crate::Error;

pub(crate) const SECTION: &str = "tracepoint/kvm/kvm_page_fault";

struct Field {
    name: &'static str,
    offset: i16,
    size: u8,
    marker: Option<i16>,
}

const FIELDS: [Field; 4] = [
    Field {
        name: "vcpu_id",
        offset: 8,
        size: 4,
        marker: None,
    },
    Field {
        name: "guest_rip",
        offset: 16,
        size: 8,
        marker: Some(0x6a11),
    },
    Field {
        name: "fault_address",
        offset: 24,
        size: 8,
        marker: Some(0x6a22),
    },
    Field {
        name: "error_code",
        offset: 32,
        size: 8,
        marker: Some(0x6a33),
    },
];

pub(crate) struct Layout([i16; FIELDS.len()]);

fn field_error(field: &Field, detail: impl Into<String>) -> Error {
    Error::Format {
        field: field.name,
        detail: detail.into(),
    }
}

pub(crate) fn validate(format: &str) -> Result<Layout, Error> {
    let mut offsets = [0; FIELDS.len()];
    for (index, field) in FIELDS.iter().enumerate() {
        let mut matches = format.lines().filter_map(|line| {
            let (decl, attributes) = line.trim().strip_prefix("field:")?.split_once(';')?;
            let (kind, name) = decl.trim().rsplit_once(char::is_whitespace)?;
            (name == field.name).then_some((kind, attributes))
        });
        let (kind, attributes) = matches
            .next()
            .ok_or_else(|| field_error(field, "field is missing"))?;
        if matches.next().is_some() {
            return Err(field_error(field, "field is listed twice"));
        }
        let offset = attribute(attributes, "offset").and_then(|value| value.parse::<i16>().ok());
        let size = attribute(attributes, "size").and_then(|value| value.parse::<u8>().ok());
        let signed = attribute(attributes, "signed");
        let type_tokens: Vec<_> = kind.split_ascii_whitespace().collect();
        let unsigned_integer = matches!(
            (field.size, type_tokens.as_slice()),
            (4, ["u32" | "__u32"] | ["unsigned"] | ["unsigned", "int"])
                | (
                    8,
                    ["u64" | "__u64"]
                        | ["unsigned", "long"]
                        | ["unsigned", "long", "long" | "int"]
                        | ["unsigned", "long", "long", "int"]
                )
        );
        if offset != Some(field.offset)
            || size != Some(field.size)
            || signed != Some("0")
            || !unsigned_integer
        {
            return Err(field_error(
                field,
                format!(
                    "expected an unsigned {}-byte field at offset {}; found {kind} {}",
                    field.size,
                    field.offset,
                    attributes.trim(),
                ),
            ));
        }
        offsets[index] = offset.ok_or_else(|| field_error(field, "offset is missing"))?;
    }
    Ok(Layout(offsets))
}

fn attribute<'a>(attributes: &'a str, name: &str) -> Option<&'a str> {
    let mut matches = attributes.split(';').filter_map(|part| {
        let (key, value) = part.trim().split_once(':')?;
        (key.trim() == name).then_some(value.trim())
    });
    let value = matches.next()?;
    matches.next().is_none().then_some(value)
}

pub(crate) fn relocate(image: &[u8], layout: &Layout) -> Result<Vec<u8>, Error> {
    const WIDE_CONTEXT_LOAD: u8 = 0x79;
    const INSTRUCTION_SIZE: usize = 8;

    let elf = object::File::parse(image)?;
    if elf.architecture() != Architecture::Bpf || !elf.is_little_endian() {
        return Err(Error::ObjectLayout("object is not little-endian eBPF"));
    }
    let section = elf
        .section_by_name(SECTION)
        .ok_or(Error::ObjectLayout("tracepoint section is missing"))?;
    let (start, size) = section
        .file_range()
        .ok_or(Error::ObjectLayout("tracepoint section has no data"))?;
    let mut patched = image.to_vec();
    let code = patched
        .get_mut(start as usize..)
        .and_then(|data| data.get_mut(..size as usize))
        .ok_or(Error::ObjectLayout("invalid tracepoint instruction range"))?;
    let (instructions, remainder) = code.as_chunks_mut::<INSTRUCTION_SIZE>();
    if !remainder.is_empty() {
        return Err(Error::ObjectLayout("incomplete tracepoint instruction"));
    }

    // The verifier sees fixed, direct context loads once these offsets have been patched.
    for (field, offset) in FIELDS.iter().zip(layout.0) {
        let Some(marker) = field.marker else { continue };
        let marker = marker.to_le_bytes();
        let mut loads = instructions
            .iter_mut()
            .filter(|insn| insn[0] == WIDE_CONTEXT_LOAD && insn[2..4] == marker);
        let load = loads
            .next()
            .ok_or(Error::ObjectLayout("context offset marker is missing"))?;
        if loads.next().is_some() {
            return Err(Error::ObjectLayout("duplicate context offset marker"));
        }
        load[2..4].copy_from_slice(&offset.to_le_bytes());
    }
    Ok(patched)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::OBJECT;

    const FORMAT: &str = "name: kvm_page_fault\nID: 648\nformat:\n\
        \tfield:unsigned short common_type;\toffset:0;\tsize:2;\tsigned:0;\n\
        \tfield:unsigned int vcpu_id;\toffset:8;\tsize:4;\tsigned:0;\n\
        \tfield:unsigned long guest_rip;\toffset:16;\tsize:8;\tsigned:0;\n\
        \tfield:u64 fault_address;\toffset:24;\tsize:8;\tsigned:0;\n\
        \tfield:u64 error_code;\toffset:32;\tsize:8;\tsigned:0;\n";

    #[test]
    fn accepts_the_expected_tracefs_layout() -> Result<(), Error> {
        assert_eq!(validate(FORMAT)?.0, [8, 16, 24, 32]);
        Ok(())
    }

    #[test]
    fn rejects_missing_duplicate_shifted_and_mistyped_fields() {
        for (format, field) in [
            (FORMAT.replace("vcpu_id", "old_vcpu_id"), "vcpu_id"),
            (FORMAT.replace("offset:24", "offset:20"), "fault_address"),
            (
                FORMAT.replace("offset:8;\tsize:4", "offset:8;\tsize:8"),
                "vcpu_id",
            ),
            (
                FORMAT.replace(
                    "offset:32;\tsize:8;\tsigned:0",
                    "offset:32;\tsize:8;\tsigned:1",
                ),
                "error_code",
            ),
            (
                FORMAT.replace("offset:16;", "offset:16;offset:16;"),
                "guest_rip",
            ),
            (
                FORMAT.replace("u64 error_code", "u64 * error_code"),
                "error_code",
            ),
            (FORMAT.repeat(2), "vcpu_id"),
        ] {
            assert!(
                matches!(validate(&format), Err(Error::Format { field: actual, .. }) if actual == field),
                "{field}"
            );
        }
    }

    #[test]
    fn replaces_all_three_offsets_in_the_elf_instructions() -> Result<(), Error> {
        let relocated = relocate(OBJECT, &validate(FORMAT)?)?;
        let file = object::File::parse(relocated.as_slice())?;
        let section = file
            .section_by_name(SECTION)
            .ok_or(Error::ObjectLayout("tracepoint section is missing"))?;
        let offsets: Vec<_> = section
            .data()?
            .as_chunks::<8>()
            .0
            .iter()
            .filter(|insn| insn[0] == 0x79)
            .map(|insn| i16::from_le_bytes([insn[2], insn[3]]))
            .collect();
        for target in [16, 24, 32] {
            assert!(offsets.contains(&target));
        }
        assert!(
            !offsets
                .iter()
                .any(|offset| [0x6a11, 0x6a22, 0x6a33].contains(offset))
        );
        assert!(matches!(
            relocate(&relocated, &validate(FORMAT)?),
            Err(Error::ObjectLayout(_))
        ));
        Ok(())
    }

    #[test]
    fn e9_trace_ships_the_dual_license_and_identifies_its_object() {
        assert!(
            include_str!("../Cargo.toml")
                .contains("license = \"Apache-2.0 AND (GPL-2.0-only OR MIT)\"")
        );
        let licenses = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("bpf/LICENSES");
        let gpl = std::fs::read_to_string(licenses.join("GPL-2.0-only.txt")).unwrap();
        assert!(gpl.contains("Version 2, June 1991"));
        assert!(gpl.contains("END OF TERMS AND CONDITIONS"));
        let mit = std::fs::read_to_string(licenses.join("MIT.txt")).unwrap();
        assert!(mit.contains("Permission is hereby granted"));
        assert!(mit.contains("USE OR OTHER DEALINGS IN THE SOFTWARE."));
        let spdx = "SPDX-License-Identifier: GPL-2.0-only OR MIT";
        assert!(include_str!("../bpf/faults.c").contains(spdx));
        assert!(include_str!("../bpf/collect.h").contains(spdx));
        let object = object::File::parse(OBJECT).unwrap();
        let comment = object.section_by_name(".comment").unwrap().data().unwrap();
        assert!(
            comment
                .split(|byte| *byte == 0)
                .any(|entry| entry == spdx.as_bytes())
        );
        let kernel_license = object.section_by_name("license").unwrap().data().unwrap();
        assert_eq!(kernel_license, b"Dual MIT/GPL\0");
    }

    #[test]
    fn aya_parses_the_collector_and_its_map_layouts() -> Result<(), Box<dyn std::error::Error>> {
        use crate::{FAULTS, FaultKey, FaultValue, LOST, PROGRAM};

        let relocated = relocate(OBJECT, &validate(FORMAT)?)?;
        let mut object = aya_obj::Object::parse(&relocated)?;
        let pid = 279u32.to_ne_bytes();
        object.patch_map_data([("target_tgid", (pid.as_slice(), true))].into())?;
        let maps = object.maps.clone();
        let faults = &maps[FAULTS];
        let lost = &maps[LOST];
        let rodata = &maps[".rodata"];
        assert_eq!(rodata.data(), pid);
        assert_ne!(
            rodata.map_flags() & aya_obj::generated::BPF_F_RDONLY_PROG,
            0
        );
        assert!(object.programs.contains_key(PROGRAM));
        assert_eq!(faults.key_size() as usize, size_of::<FaultKey>());
        assert_eq!(faults.value_size() as usize, size_of::<FaultValue>());
        assert_eq!(lost.key_size() as usize, size_of::<u32>());
        assert_eq!(lost.value_size() as usize, size_of::<u64>());
        object.relocate_maps(
            [
                (FAULTS, 101, faults),
                (LOST, 102, lost),
                (".rodata", 103, rodata),
            ]
            .into_iter(),
            &Default::default(),
        )?;
        Ok(())
    }
}
