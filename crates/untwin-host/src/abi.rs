// SPDX-FileCopyrightText: 2026 Azin Tech Operating Company B.V.
// SPDX-License-Identifier: MIT
// Layouts ported from Virtax v0.1.21 worker/kernel/zig/abi.zig. See THIRD_PARTY.md.
use std::mem::{offset_of, size_of};

pub type Name = [u8; 64];

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(C)]
pub struct Listed {
    pub region: Name,
    pub own: Name,
    pub memory: Name,
    pub size: u64,
    pub held: u64,
    pub away: u64,
    pub taken: u32,
    pub mapped: u32,
}

impl Default for Listed {
    fn default() -> Self {
        Self {
            region: [0; 64],
            own: [0; 64],
            memory: [0; 64],
            size: 0,
            held: 0,
            away: 0,
            taken: 0,
            mapped: 0,
        }
    }
}

/// A byte range relative to the start of a layer or region.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, serde::Serialize)]
#[repr(C)]
pub struct Pages {
    pub from: u64,
    pub size: u64,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
#[repr(C)]
pub struct Held {
    pub in_memory: u64,
    pub put_away: u64,
    pub room: u64,
    pub layers: u64,
    pub regions: u64,
}

#[repr(C)]
pub(crate) struct Regions {
    pub entries: u64,
    pub capacity: u64,
    pub from: u64,
    pub count: u64,
    pub total: u64,
}

#[repr(C)]
pub(crate) struct Holds {
    pub layer: Name,
    pub runs: u64,
    pub capacity: u64,
    pub count: u64,
    pub failure: u32,
    pub reserved: u32,
}

#[repr(C)]
pub(crate) struct Read {
    pub region: Name,
    pub from: u64,
    pub size: u64,
    pub buffer: u64,
    pub zeros: u64,
    pub capacity: u64,
    pub count: u64,
    pub failure: u32,
    pub reserved: u32,
}

macro_rules! check_layout {
    ($ty:ty, $size:literal, $($field:ident: $offset:literal),+ $(,)?) => {
        const _: () = {
            assert!(size_of::<$ty>() == $size);
            $(assert!(offset_of!($ty, $field) == $offset);)+
        };
    };
}

const _: () = assert!(size_of::<Name>() == 64);
check_layout!(Listed, 224, region: 0, own: 64, memory: 128, size: 192, held: 200, away: 208, taken: 216, mapped: 220);
check_layout!(Pages, 16, from: 0, size: 8);
check_layout!(Held, 40, in_memory: 0, put_away: 8, room: 16, layers: 24, regions: 32);
check_layout!(Regions, 40, entries: 0, capacity: 8, from: 16, count: 24, total: 32);
check_layout!(Holds, 96, layer: 0, runs: 64, capacity: 72, count: 80, failure: 88, reserved: 92);
check_layout!(Read, 120, region: 0, from: 64, size: 72, buffer: 80, zeros: 88, capacity: 96, count: 104, failure: 112, reserved: 116);
