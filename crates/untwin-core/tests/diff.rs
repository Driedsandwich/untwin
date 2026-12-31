#[path = "common/rng.rs"]
mod rng;

use std::collections::BTreeSet;

use rng::Rng;
use untwin_core::{Change, Chosen, CoreError, Fault, PAGE, choose_vmm, classify};

const CASES: usize = 120;

fn reference_classify(base: &[u8; PAGE], now: &[u8; PAGE]) -> Change {
    if base == now {
        return Change::Same;
    }
    if now.iter().all(|&byte| byte == 0) {
        return Change::Zeroed;
    }

    fn word(bytes: &[u8]) -> i128 {
        bytes
            .iter()
            .rev()
            .fold(0, |acc, &byte| acc * 256 + i128::from(byte))
    }

    let changes: Vec<_> = base
        .as_chunks::<8>()
        .0
        .iter()
        .zip(now.as_chunks::<8>().0)
        .filter(|(old, new)| old != new)
        .map(|(old, new)| (word(old), word(new)))
        .collect();
    if changes.iter().all(|&(old, new)| {
        (1..4_294_967_296).contains(&old) && (-4096..=4096).contains(&(new - old))
    }) {
        Change::Counter
    } else if changes.len() <= 8 {
        Change::FewWords
    } else {
        Change::Rewritten
    }
}

fn write_word(page: &mut [u8; PAGE], index: usize, value: u64) {
    page[index * 8..][..8].copy_from_slice(&value.to_le_bytes());
}

#[test]
fn diff_classify_matches_a_byte_decoding_reference() {
    let mut rng = Rng::new(0x238d_19e4_c1a5_51f7);
    for index in 0..CASES {
        let mut base = [0; PAGE];
        for word in [0, 255, 511] {
            write_word(&mut base, word, 1 + rng.below(u32::MAX.into()));
        }
        let mut now = base;
        match index % 6 {
            0 => {}
            1 => now.fill(0),
            kind => {
                let words = match kind {
                    2 | 3 => 1 + rng.below(8),
                    _ => 9 + rng.below(16),
                };
                for word in 1..=words as usize {
                    let (old, new) = match kind {
                        2 | 4 => {
                            let old = 4097 + rng.below(u64::from(u32::MAX) - 4096);
                            let delta = 1 + rng.below(4096);
                            (
                                old,
                                if rng.below(2) == 0 {
                                    old + delta
                                } else {
                                    old - delta
                                },
                            )
                        }
                        _ => match rng.below(3) {
                            0 => (0, 1 + rng.below(u64::MAX)),
                            1 => (1 + rng.below(5000), u64::MAX - rng.below(5000)),
                            _ => (u64::MAX - rng.below(5000), rng.below(5000)),
                        },
                    };
                    write_word(&mut base, word * 7, old);
                    write_word(&mut now, word * 7, new);
                }
            }
        }
        assert_eq!(
            classify(&base, &now),
            reference_classify(&base, &now),
            "case {index}"
        );
    }
}

fn reference_choose(
    grown: &BTreeSet<u64>,
    held_after: &BTreeSet<u64>,
    faults: &[Fault],
) -> Result<Chosen, CoreError> {
    if grown.is_empty() {
        return Err(CoreError::NothingGrew);
    }
    let tgids: BTreeSet<_> = faults.iter().map(|fault| fault.tgid).collect();
    let candidates: Vec<_> = tgids
        .into_iter()
        .filter_map(|tgid| {
            let written: BTreeSet<_> = faults
                .iter()
                .filter(|fault| fault.tgid == tgid)
                .map(|fault| fault.pfn)
                .collect();
            let named = written.intersection(grown).count() as u64;
            let outside = written.difference(held_after).count() as u64;
            // On these small sets, the 5% rule is equivalent to one outside page per 19 named pages.
            (named > 0 && outside <= named / 19).then_some(Chosen {
                tgid,
                named,
                outside,
            })
        })
        .collect();
    let best = candidates
        .iter()
        .max_by_key(|candidate| candidate.named)
        .ok_or(CoreError::NoVmm)?;
    if candidates
        .iter()
        .any(|candidate| candidate.tgid != best.tgid && candidate.named > best.named / 2)
    {
        Err(CoreError::AmbiguousVmm)
    } else {
        Ok(*best)
    }
}

#[test]
fn diff_choose_vmm_matches_a_set_based_reference() {
    let mut rng = Rng::new(0x8b1d_5a0f_f387_915f);
    for index in 0..CASES {
        let start = rng.below(10_000);
        let grown: BTreeSet<_> = (start..start + rng.below(75)).collect();
        let held_after: BTreeSet<_> = grown
            .iter()
            .copied()
            .chain(start + 75..start + 100)
            .collect();
        let mut faults = Vec::new();
        for tgid in 100..100 + rng.below(5) as u32 {
            let density = rng.below(100);
            let outside = rng.below(5);
            for pfn in start..start + 100 + outside {
                if (held_after.contains(&pfn) && rng.below(100) < density) || pfn >= start + 100 {
                    faults.push(Fault {
                        tgid,
                        pfn,
                        rip: rng.below(u64::MAX),
                        first_ns: rng.below(1000),
                        hits: 1 + rng.below(200) as u32,
                    });
                }
            }
        }
        assert_eq!(
            choose_vmm(&grown, &held_after, &faults),
            reference_choose(&grown, &held_after, &faults),
            "case {index}"
        );
    }
}
