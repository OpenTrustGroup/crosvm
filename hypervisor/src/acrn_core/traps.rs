// SPDX-License-Identifier: BSD-3-Clause

// Copyright 2026 Open Trust Group. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! OTG: the MMIO ranges `acrn` asks nebula to trap for a user VM.
//!
//! nebula forwards a user VM's access to this process only inside the
//! ranges registered before the VM starts (ACRN_IOCTL_ADD_MMIO_MAPPING): its
//! vmm reads them once, when it comes up. KVM, by contrast, exits on any
//! address that is not memory. So the backend hands nebula, before the
//! start, exactly the ranges crosvm serves: those on its MMIO bus once
//! every device is on it (`Served`, taken in `IrqChip::finalize_devices`),
//! page-rounded and merged (`trap_set`), never RAM, the vGIC or what nebula
//! serves itself (spec E9, E9a; design/acrn-traps-from-bus.md). Nothing is
//! derived from the device tree: a tree can carry nodes crosvm does not
//! serve.
//!
//! `fdt_extent` (spec E10.1-2) sits here too: where the device tree lies
//! and how large it may be; the tree itself is read back in `fdt`.
//!
//! Pure functions, built and checked on any host: unit tests, and for
//! `trap_set` a Kani proof and fuzz/fuzz_targets/acrn_traps_fuzzer.rs.

use std::mem::size_of;

/// The granule nebula traps in.
pub const PAGE: u64 = 0x1000;

/// A guest-physical range, `size` bytes at `base`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Range {
    pub base: u64,
    pub size: u64,
}

/// Why no trap set could be made.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrapError {
    /// The range, page-rounded, runs past the end of the address space.
    Overflow(Range),
    /// The page-rounded range `trap` covers part of `excluded`, which must
    /// not be trapped (memory, the vGIC).
    Overlaps { trap: Range, excluded: Range },
}

impl std::fmt::Display for TrapError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            TrapError::Overflow(r) => {
                write!(f, "range {:#x}+{:#x} overflows", r.base, r.size)
            }
            TrapError::Overlaps { trap, excluded } => write!(
                f,
                "trap {:#x}+{:#x} overlaps {:#x}+{:#x}",
                trap.base, trap.size, excluded.base, excluded.size
            ),
        }
    }
}

// [start, end) of `range` rounded out to whole pages; None if it
// overflows.
fn page_bounds(range: &Range) -> Option<(u64, u64)> {
    let end = range.base.checked_add(range.size)?;
    let rounded_end = end.checked_add(PAGE - 1)? & !(PAGE - 1);
    let rounded_start = range.base & !(PAGE - 1);
    Some((rounded_start, rounded_end))
}

/// The trap set for device `ranges`: each rounded out to whole pages, then
/// merged where they overlap or touch, in ascending order. Empty ranges are
/// dropped. Fails if a range overflows once rounded, or if a rounded range
/// covers any byte of an `excluded` range.
pub fn trap_set(ranges: &[Range], excluded: &[Range]) -> Result<Vec<Range>, TrapError> {
    let mut spans = vec![(0u64, 0u64); ranges.len()];
    let trap_count = trap_spans(ranges, excluded, &mut spans)?;
    Ok(spans[..trap_count]
        .iter()
        .map(|&span| span_range(span))
        .collect())
}

// The range [start, end) covers.
fn span_range((start, end): (u64, u64)) -> Range {
    Range {
        base: start,
        size: end - start,
    }
}

// `trap_set` on slices, with no allocation, as the Kani proof takes it:
// writes the traps as [start, end) pairs at the front of `spans`, which
// holds at least as many pairs as `ranges` has ranges, and returns how
// many there are.
fn trap_spans(
    ranges: &[Range],
    excluded: &[Range],
    spans: &mut [(u64, u64)],
) -> Result<usize, TrapError> {
    let rounded_count = round_out_into(ranges, spans)?;
    let rounded = &mut spans[..rounded_count];
    sort_by_start(rounded);
    let trap_count = merge_sorted(rounded);
    let traps = &spans[..trap_count];
    for &trap in traps {
        if let Some(overlapped) = first_overlapped(trap, excluded) {
            return Err(TrapError::Overlaps {
                trap: span_range(trap),
                excluded: overlapped,
            });
        }
    }
    Ok(trap_count)
}

// Writes the page-rounded bounds of every non-empty range at the front of
// `spans`, in input order, and returns how many there are.
fn round_out_into(ranges: &[Range], spans: &mut [(u64, u64)]) -> Result<usize, TrapError> {
    let mut count = 0;
    for range in ranges.iter().filter(|range| range.size != 0) {
        spans[count] = page_bounds(range).ok_or(TrapError::Overflow(*range))?;
        count += 1;
    }
    Ok(count)
}

// Sorts `spans` by start: an insertion sort, as there are a handful.
fn sort_by_start(spans: &mut [(u64, u64)]) {
    for unsorted in 1..spans.len() {
        let mut i = unsorted;
        while i > 0 && spans[i - 1].0 > spans[i].0 {
            spans.swap(i - 1, i);
            i -= 1;
        }
    }
}

// Merges, in place, the spans sorted by start that overlap or touch;
// returns how many are left at the front.
fn merge_sorted(spans: &mut [(u64, u64)]) -> usize {
    let mut merged = 0;
    for i in 0..spans.len() {
        let (start, end) = spans[i];
        let touches_last = merged > 0 && start <= spans[merged - 1].1;
        if touches_last {
            spans[merged - 1].1 = spans[merged - 1].1.max(end);
        } else {
            spans[merged] = (start, end);
            merged += 1;
        }
    }
    merged
}

// The first non-empty `excluded` range any byte of [start, end) lies in.
fn first_overlapped((start, end): (u64, u64), excluded: &[Range]) -> Option<Range> {
    excluded
        .iter()
        .find(|range| {
            let range_end = range.base.saturating_add(range.size);
            range.size != 0 && start < range_end && range.base < end
        })
        .copied()
}

/// Why the served ranges cannot be had.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ServedError {
    /// The I/O port bus holds `0` ranges: the HSM has no port I/O on arm64.
    Pio(usize),
    /// The ranges were taken already: the snapshot is taken once.
    Again,
    /// The ranges were never taken (no `IrqChip::finalize_devices`).
    NotTaken,
    /// The MMIO bus holds nothing, which a VM never does (the PCI CAM, the
    /// RTC and the watchdog are always there).
    Empty,
}

impl std::fmt::Display for ServedError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            ServedError::Pio(n) => write!(f, "{n} port I/O ranges; the HSM serves MMIO only"),
            ServedError::Again => write!(f, "the bus ranges were taken already"),
            ServedError::NotTaken => {
                write!(f, "no bus ranges: IrqChip::finalize_devices was not called")
            }
            ServedError::Empty => write!(f, "the MMIO bus is empty"),
        }
    }
}

/// The MMIO ranges crosvm serves, taken from its bus once, when every
/// device is on it and before the VM starts (spec E9a.2-3).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Served(Option<Vec<Range>>);

impl Served {
    /// Takes the bus's ranges: `pio` I/O port ranges, which must be none,
    /// and the MMIO ranges, kept as they are. A second call is refused.
    pub fn take(
        &mut self,
        pio: usize,
        mmio: impl IntoIterator<Item = Range>,
    ) -> Result<(), ServedError> {
        if self.0.is_some() {
            return Err(ServedError::Again);
        }
        if pio != 0 {
            return Err(ServedError::Pio(pio));
        }
        self.0 = Some(mmio.into_iter().collect());
        Ok(())
    }

    /// The ranges taken; refused if none were taken, or none were there.
    pub fn ranges(&self) -> Result<&[Range], ServedError> {
        match &self.0 {
            None => Err(ServedError::NotTaken),
            Some(ranges) if ranges.is_empty() => Err(ServedError::Empty),
            Some(ranges) => Ok(ranges),
        }
    }
}

const FDT_MAGIC: u32 = 0xd00d_feed;
/// Bytes in a version 17 device tree header.
pub const FDT_HEADER_SIZE: usize = 40;
// Where a device tree header holds its magic and its totalsize
// (Devicetree Specification v0.4, 5.2).
const FDT_MAGIC_OFFSET: usize = 0;
pub(super) const FDT_TOTALSIZE_OFFSET: usize = 4;

// The big-endian word at `offset` of a device tree header.
pub(super) fn header_word(header: &[u8; FDT_HEADER_SIZE], offset: usize) -> u32 {
    let mut word = [0u8; size_of::<u32>()];
    word.copy_from_slice(&header[offset..offset + size_of::<u32>()]);
    u32::from_be_bytes(word)
}

/// Why the device tree crosvm wrote cannot be handed to nebula.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExtentError {
    /// Nebula's two-page patch window at the tree's address is not inside
    /// RAM.
    OutsideRam { fdt: u64 },
    /// Not a device tree header.
    Malformed,
    /// Larger than the room nebula leaves it.
    TooBig { size: usize, max: usize },
}

impl std::fmt::Display for ExtentError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            ExtentError::OutsideRam { fdt } => write!(
                f,
                "nebula's devicetree window at {fdt:#x} (+{FDT_WINDOW:#x}) is not in RAM"
            ),
            ExtentError::Malformed => write!(f, "malformed device tree header"),
            ExtentError::TooBig { size, max } => {
                write!(f, "the devicetree is {size:#x} bytes; nebula leaves it {max:#x}")
            }
        }
    }
}

/// The window nebula's UOS vmm maps at the device tree's address and
/// patches the tree in: two pages (garnet/bin/guest/main_uos.cc,
/// `dtb_size = 2 * PAGE_SIZE`).
pub const FDT_WINDOW: u64 = 0x2000;

/// The bytes the tree crosvm writes leaves nebula's UOS vmm to patch in
/// (spec E10.2, Q11): nebula reserves none, each patch step works in the
/// two-page window and fails, aborting the vmm, when it runs out. The
/// estimate (Q11: about 170 bytes per rproc node, plus 16 per local and 4
/// per remote interrupt, plus property names) is not a nebula constant;
/// measure it for the target configuration.
pub const NEBULA_FDT_HEADROOM: usize = 0x800;

/// The largest device tree crosvm may write: nebula's window less the
/// headroom it needs.
pub const FDT_SIZE_MAX: usize = FDT_WINDOW as usize - NEBULA_FDT_HEADROOM;

/// The size of the device tree crosvm wrote at `fdt` (spec E10.1-2, C7),
/// from its header, read once: the two-page window nebula patches it in
/// must lie inside `ram`, and the tree must leave nebula
/// `NEBULA_FDT_HEADROOM` bytes of it.
pub fn fdt_extent(
    header: &[u8; FDT_HEADER_SIZE],
    fdt: u64,
    ram: Range,
) -> Result<usize, ExtentError> {
    if !window_in_ram(fdt, ram) {
        return Err(ExtentError::OutsideRam { fdt });
    }
    if header_word(header, FDT_MAGIC_OFFSET) != FDT_MAGIC {
        return Err(ExtentError::Malformed);
    }
    let size = header_word(header, FDT_TOTALSIZE_OFFSET) as usize;
    if size < FDT_HEADER_SIZE {
        return Err(ExtentError::Malformed);
    }
    if size > FDT_SIZE_MAX {
        return Err(ExtentError::TooBig {
            size,
            max: FDT_SIZE_MAX,
        });
    }
    Ok(size)
}

// Whether nebula's patch window at `fdt` lies inside `ram`. Ends are
// u128: RAM may end at 2^64.
fn window_in_ram(fdt: u64, ram: Range) -> bool {
    let ram_end = ram.base as u128 + ram.size as u128;
    let window_end = fdt as u128 + FDT_WINDOW as u128;
    fdt >= ram.base && window_end <= ram_end
}

#[cfg(test)]
mod tests {
    use cros_fdt::Fdt;

    use super::*;

    fn r(base: u64, size: u64) -> Range {
        Range { base, size }
    }

    #[test]
    fn rounds_merges_and_sorts() {
        // An 8-byte UART, the RTC and watchdog pages, the PCI CAM.
        let traps = trap_set(
            &[
                r(0x1001_0000, 0x100_0000),
                r(0x3f8, 8),
                r(0x3000, 0x1000),
                r(0x2000, 0x1000),
            ],
            &[r(0x8000_0000, 0x600_0000)],
        )
        .unwrap();
        assert_eq!(
            traps,
            vec![r(0, 0x1000), r(0x2000, 0x2000), r(0x1001_0000, 0x100_0000)]
        );
    }

    #[test]
    fn touching_and_overlapping_ranges_merge() {
        assert_eq!(
            trap_set(
                &[r(0x1000, 0x1000), r(0x2000, 0x10), r(0x1800, 0x2000)],
                &[]
            )
            .unwrap(),
            vec![r(0x1000, 0x3000)]
        );
        assert_eq!(trap_set(&[r(0x5000, 0)], &[]).unwrap(), vec![]);
    }

    #[test]
    fn refuses_memory_and_overflow() {
        let gicd = r(0x3fff_0000, 0x1_0000);
        // A trap whose last page reaches into the distributor.
        assert_eq!(
            trap_set(&[r(0x3ffe_0000, 0x1_0001)], &[gicd]),
            Err(TrapError::Overlaps {
                trap: r(0x3ffe_0000, 0x1_1000),
                excluded: gicd
            })
        );
        assert_eq!(
            trap_set(&[r(u64::MAX - 0x10, 0x8)], &[]),
            Err(TrapError::Overflow(r(u64::MAX - 0x10, 0x8)))
        );
    }

    #[test]
    fn refuses_a_range_on_any_excluded_range() {
        // Production passes RAM, GICD, GICR and more; an overlap with the
        // last one counts as much as with the first (audit 1, mutant T4).
        let ram = r(0x2_3800_0000, 0x2000_0000);
        let gicd = r(0x3fff_0000, 0x1_0000);
        let gicr = r(0x3ffd_0000, 0x2_0000);
        let excluded = [ram, gicd, gicr];
        assert_eq!(
            trap_set(&[r(0x3ffd_8000, 0x10)], &excluded),
            Err(TrapError::Overlaps {
                trap: r(0x3ffd_8000, 0x1000),
                excluded: gicr
            })
        );
        assert_eq!(
            trap_set(&[r(0x2_3800_0000 + 0x1fff_fff8, 8)], &excluded),
            Err(TrapError::Overlaps {
                trap: r(0x2_3800_0000 + 0x1fff_f000, 0x1000),
                excluded: ram
            })
        );
        // A range that only touches an excluded one is fine; an empty
        // excluded range excludes nothing.
        assert_eq!(
            trap_set(&[r(0x3ffc_f000, 0x1000)], &[ram, gicd, gicr, r(0x3ffc_f000, 0)]),
            Ok(vec![r(0x3ffc_f000, 0x1000)])
        );
    }

    // crosvm's aarch64 bus for a user VM with two virtio-pci devices (BAR0
    // of 32 KiB each in the 32-bit window, one MSI-X BAR4 of 4 KiB for the
    // second), as arch::aarch64 builds it: page 0 holds the four 8-byte
    // UARTs, the RTC and the watchdog touch, the CAM is one range. The
    // expected traps are worked out by hand.
    #[test]
    fn traps_crosvm_aarch64_bus_exactly() {
        let bus = [
            r(0x2e8, 8),
            r(0x2f8, 8),
            r(0x3e8, 8),
            r(0x3f8, 8),
            r(0x2000, 0x1000),
            r(0x3000, 0x1000),
            r(0x1_0000, 0x100_0000),
            r(0x200_0000, 0x8000),
            r(0x200_8000, 0x8000),
            r(0x201_0000, 0x1000),
        ];
        let vgic = crate::acrn_core::vgic::place(2, true).unwrap();
        let ram = r(0x2_3800_0000, 0x2000_0000);
        let excluded = crate::acrn_core::vgic::excluded(&[ram], &vgic, 2, 35);
        assert_eq!(
            trap_set(&bus, &excluded),
            Ok(vec![
                r(0, 0x1000),
                r(0x2000, 0x2000),
                r(0x1_0000, 0x100_0000),
                r(0x200_0000, 0x1_1000),
            ])
        );
        // A BAR past the IPA size, or on a range nebula serves, is refused.
        assert!(matches!(
            trap_set(&[r(0x8_0000_0000, 0x1000)], &excluded),
            Err(TrapError::Overlaps { .. })
        ));
        assert!(matches!(
            trap_set(&[r(0x7_ffff_f000, 0x2000)], &excluded),
            Err(TrapError::Overlaps { .. })
        ));
    }

    #[test]
    fn the_bus_snapshot_is_taken_once_and_never_empty() {
        let mut served = Served::default();
        assert_eq!(served.ranges(), Err(ServedError::NotTaken));
        assert_eq!(served.take(1, [r(0x2000, 0x1000)]), Err(ServedError::Pio(1)));
        assert_eq!(served.ranges(), Err(ServedError::NotTaken));
        assert_eq!(served.take(0, [r(0x2000, 0x1000), r(0x3f8, 8)]), Ok(()));
        // Forwarded unchanged, in the bus's order.
        assert_eq!(served.ranges(), Ok(&[r(0x2000, 0x1000), r(0x3f8, 8)][..]));
        assert_eq!(served.take(0, [r(0x4000, 0x1000)]), Err(ServedError::Again));
        assert_eq!(served.ranges(), Ok(&[r(0x2000, 0x1000), r(0x3f8, 8)][..]));
        let mut empty = Served::default();
        assert_eq!(empty.take(0, []), Ok(()));
        assert_eq!(empty.ranges(), Err(ServedError::Empty));
    }

    #[test]
    fn the_tree_fits_nebulas_window_in_ram() {
        let ram = r(0x2_3800_0000, 0x2000_0000);
        let end = ram.base + ram.size;
        let blob = Fdt::new(&[]).finish().unwrap();
        let header: [u8; FDT_HEADER_SIZE] = blob[..FDT_HEADER_SIZE].try_into().unwrap();
        assert_eq!(fdt_extent(&header, end - 0x20_0000, ram), Ok(blob.len()));
        // The two pages nebula maps must be in RAM.
        assert_eq!(fdt_extent(&header, end - 0x2000, ram), Ok(blob.len()));
        assert_eq!(
            fdt_extent(&header, end - 0x1000, ram),
            Err(ExtentError::OutsideRam { fdt: end - 0x1000 })
        );
        assert_eq!(
            fdt_extent(&header, ram.base - 0x1000, ram),
            Err(ExtentError::OutsideRam {
                fdt: ram.base - 0x1000
            })
        );
        assert_eq!(
            fdt_extent(&header, u64::MAX - 0xfff, r(u64::MAX - 0xffff, 0xffff)),
            Err(ExtentError::OutsideRam {
                fdt: u64::MAX - 0xfff
            })
        );
        // Room for nebula's patches: its 8 KiB window less the headroom.
        const NEBULA_DTB_WINDOW: usize = 0x2000;
        let totalsize_field = 4..8;
        let mut big = header;
        let max = NEBULA_DTB_WINDOW - NEBULA_FDT_HEADROOM;
        big[totalsize_field.clone()].copy_from_slice(&(max as u32).to_be_bytes());
        assert_eq!(fdt_extent(&big, ram.base, ram), Ok(max));
        big[totalsize_field].copy_from_slice(&(max as u32 + 1).to_be_bytes());
        assert_eq!(
            fdt_extent(&big, ram.base, ram),
            Err(ExtentError::TooBig {
                size: max + 1,
                max
            })
        );
        let mut bad = header;
        bad[0] = 0;
        assert_eq!(fdt_extent(&bad, ram.base, ram), Err(ExtentError::Malformed));
    }
}

#[cfg(kani)]
mod kani_proofs {
    //! trap_set's proofs at the spec's bound, three device ranges and
    //! three excluded ranges (one excluded range in the implementer's
    //! full_size_trap_set_any_ranges). They are named full_size_*, as
    //! gic-core's full-size proofs are, because they take about 19
    //! minutes together: the per-change set (`--harness
    //! kani_proofs::proof_`) leaves them out, and the nightly set
    //! (`--harness kani_proofs::full_size_`) runs them, as does every
    //! change to this file (README.otg.md).

    use super::*;

    // The spec's bound: three device ranges, three excluded ranges.
    const DEVICE_RANGES: usize = 3;
    const EXCLUDED_RANGES: usize = 3;
    const EMPTY: Range = Range { base: 0, size: 0 };

    fn any_range() -> Range {
        Range {
            base: kani::any(),
            size: kani::any(),
        }
    }

    /// A range's bounds rounded out to whole pages, worked out here in u128
    /// rather than with `page_bounds`, so that the proof does not take the
    /// code under test as its reference; None if the rounded end does not
    /// fit in a u64.
    fn rounded_out(range: &Range) -> Option<(u64, u64)> {
        let page = PAGE as u128;
        let start = range.base as u128 / page * page;
        let end = (range.base as u128 + range.size as u128).div_ceil(page) * page;
        if end > u64::MAX as u128 {
            None
        } else {
            Some((start as u64, end as u64))
        }
    }

    /// Proves, for any three ranges and any excluded range, that traps are
    /// made exactly when no rounded range overflows or touches the excluded
    /// one; and that then every trap is page-aligned and not empty, the
    /// traps are ascending and apart (merged), every input byte lies in a
    /// trap, no trap reaches the excluded range, and each trap starts and
    /// ends exactly where some input's page-rounded bounds do (rounded by
    /// `rounded_out`, independently of `page_bounds`). (`trap_set` only
    /// copies these pairs into ranges.)
    #[kani::proof]
    #[kani::unwind(4)]
    #[kani::solver(cadical)]
    fn full_size_trap_set_any_ranges() {
        let inputs = [any_range(), any_range(), any_range()];
        let excluded = any_range();
        let mut spans = [(0u64, 0u64); DEVICE_RANGES];
        let result = trap_spans(&inputs, &[excluded], &mut spans);
        let excluded_end = excluded.base.saturating_add(excluded.size);
        let mut overflow = false;
        let mut rounded = [None; DEVICE_RANGES];
        for (i, input) in inputs.iter().enumerate() {
            if input.size == 0 {
                continue;
            }
            rounded[i] = rounded_out(input);
            overflow |= rounded[i].is_none();
        }
        let touches = rounded
            .iter()
            .flatten()
            .any(|&(start, end)| excluded.size != 0 && start < excluded_end && excluded.base < end);
        match result {
            Err(TrapError::Overflow(_)) => assert!(overflow),
            Err(TrapError::Overlaps { .. }) => assert!(!overflow && touches),
            Ok(trap_count) => {
                assert!(!overflow && !touches);
                check_traps_of_any_ranges(&spans[..trap_count], &inputs, &excluded, &rounded);
            }
        }
    }

    // full_size_trap_set_any_ranges' checks on the traps it got.
    fn check_traps_of_any_ranges(
        traps: &[(u64, u64)],
        inputs: &[Range],
        excluded: &Range,
        rounded: &[Option<(u64, u64)>],
    ) {
        let excluded_end = excluded.base.saturating_add(excluded.size);
        for i in 0..traps.len() {
            let (start, end) = traps[i];
            assert!(start < end && start % PAGE == 0 && end % PAGE == 0);
            if i + 1 < traps.len() {
                assert!(end < traps[i + 1].0);
            }
            assert!(excluded.size == 0 || excluded_end <= start || end <= excluded.base);
            let starts_at_a_rounded_start = rounded
                .iter()
                .any(|input_bounds| matches!(input_bounds, Some((s, _)) if *s == start));
            assert!(starts_at_a_rounded_start);
            let ends_at_a_rounded_end = rounded
                .iter()
                .any(|input_bounds| matches!(input_bounds, Some((_, e)) if *e == end));
            assert!(ends_at_a_rounded_end);
        }
        for input in inputs.iter().filter(|input| input.size != 0) {
            let input_end = input.base + input.size;
            let trapped = traps
                .iter()
                .any(|&(start, end)| start <= input.base && input_end <= end);
            assert!(trapped);
        }
    }

    // ---- Prover's proofs of the spec's E9 (design/acrn-spec-draft.md).
    // Expected values are worked out here from the spec in u128 page
    // arithmetic, never with page_bounds, trap_spans or PAGE; they call
    // `trap_set` itself (not `trap_spans`), with three device ranges and
    // three excluded ranges, so that an excluded range other than the
    // first is checked too (audit gap 2).

    // A 4 KiB page: an address is page-aligned when its low 12 bits are
    // zero (masks, not division: u128 division is costly for the solver).
    const PAGE_OFFSET_MASK: u128 = 0xfff;

    fn any_ranges<const N: usize>() -> [Range; N] {
        [(); N].map(|_| any_range())
    }

    // [start, end) of a range, in u128: the end may be 2^64 or more.
    fn bounds(range: &Range) -> (u128, u128) {
        let start = range.base as u128;
        (start, start + range.size as u128)
    }

    fn holds_byte(range: &Range, byte: u128) -> bool {
        let (start, end) = bounds(range);
        start <= byte && byte < end
    }

    // [start, end) of a range rounded out to whole pages, in u128: the end
    // may be 2^64 or more.
    fn rounded_bounds(range: &Range) -> (u128, u128) {
        let (start, end) = bounds(range);
        (
            start & !PAGE_OFFSET_MASK,
            (end + PAGE_OFFSET_MASK) & !PAGE_OFFSET_MASK,
        )
    }

    // E9.6: a non-empty range whose rounded end is 2^64 or more (which
    // includes every range whose last byte lies past 2^64 - 1).
    fn overflows_once_rounded(range: &Range) -> bool {
        range.size != 0 && rounded_bounds(range).1 > u64::MAX as u128
    }

    // Whether [start, end) covers a byte of `excluded` (an empty excluded
    // range has none).
    fn covers_a_byte_of(start: u128, end: u128, excluded: &Range) -> bool {
        let (excluded_start, excluded_end) = bounds(excluded);
        excluded.size != 0 && start < excluded_end && excluded_start < end
    }

    // E9.7: a non-empty, non-overflowing input whose rounded range covers
    // a byte of a non-empty excluded range.
    fn some_rounded_input_hits(inputs: &[Range], excluded: &[Range]) -> bool {
        inputs.iter().any(|input| {
            let (start, end) = rounded_bounds(input);
            let hits = excluded
                .iter()
                .any(|range| covers_a_byte_of(start, end, range));
            input.size != 0 && !overflows_once_rounded(input) && hits
        })
    }

    // The first `N` traps at fixed indices (an empty range past the end)
    // and how many there are. Reading a symbolic index of the Vec, or
    // comparing two Vecs, costs the solver minutes; fixed reads do not
    // (full_size_trap_set_covers went from out of memory to under 2 minutes).
    // Callers assert or know that there are at most `N` traps, so none is
    // left unread.
    fn first_traps<const N: usize>(traps: &[Range]) -> (usize, [Range; N]) {
        let mut first = [EMPTY; N];
        for (i, trap) in first.iter_mut().enumerate() {
            if i < traps.len() {
                *trap = traps[i];
            }
        }
        (traps.len(), first)
    }

    /// E9.5-7: for any three device ranges and any three excluded ranges,
    /// the trap set is refused exactly when a non-empty range overflows
    /// once rounded (Overflow, naming that range) or covers, rounded, a
    /// byte of a non-empty excluded range (Overlaps, naming that excluded
    /// range and a trap that covers part of it). Empty inputs and empty
    /// excluded ranges count for nothing, whatever their base.
    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(cadical)]
    fn full_size_trap_set_decides() {
        let inputs: [Range; DEVICE_RANGES] = any_ranges();
        let excluded: [Range; EXCLUDED_RANGES] = any_ranges();
        let got = trap_set(&inputs, &excluded);
        let overflow = inputs.iter().any(overflows_once_rounded);
        let overlap = some_rounded_input_hits(&inputs, &excluded);
        match got {
            Err(TrapError::Overflow(range)) => {
                let names_it = inputs.contains(&range) && overflows_once_rounded(&range);
                assert!(names_it, "E9.6: names it");
            }
            Err(TrapError::Overlaps {
                trap,
                excluded: hit,
            }) => {
                assert!(overlap, "E9.7: refused only for a real overlap");
                assert!(excluded.contains(&hit) && hit.size != 0, "E9.7: names it");
                let (start, end) = bounds(&trap);
                assert!(
                    covers_a_byte_of(start, end, &hit),
                    "E9.7: an offending pair"
                );
            }
            Ok(_) => {
                assert!(!overflow, "E9.6");
                assert!(!overlap, "E9.7");
            }
        }
    }

    /// E9.1, E9.2, E9.7, E9.10: whenever traps are made (any three
    /// device ranges, any three excluded ranges), there are no more of
    /// them than non-empty inputs, and any one of them is page-aligned
    /// and non-empty, lies below and apart from the next (ascending, not
    /// touching) and covers no excluded byte.
    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(cadical)]
    fn full_size_trap_set_shape() {
        let inputs: [Range; DEVICE_RANGES] = any_ranges();
        let excluded: [Range; EXCLUDED_RANGES] = any_ranges();
        let Ok(traps) = trap_set(&inputs, &excluded) else {
            return;
        };
        let nonempty_inputs = inputs.iter().filter(|range| range.size != 0).count();
        assert!(traps.len() <= nonempty_inputs, "E9.10");
        // At most three traps (E9.10 above): every one is read.
        let (trap_count, first) = first_traps::<DEVICE_RANGES>(&traps);
        for k in 0..DEVICE_RANGES {
            if k >= trap_count {
                continue;
            }
            let trap = first[k];
            let (start, end) = bounds(&trap);
            let aligned =
                start & PAGE_OFFSET_MASK == 0 && trap.size as u128 & PAGE_OFFSET_MASK == 0;
            assert!(aligned && trap.size > 0, "E9.1");
            if k + 1 < trap_count {
                assert!(end < first[k + 1].base as u128, "E9.2: ascending, apart");
            }
            for range in &excluded {
                assert!(!covers_a_byte_of(start, end, range), "E9.7");
            }
        }
    }

    // traps[index], or an empty range past the end.
    fn trap_or_empty(traps: &[Range], index: usize) -> Range {
        if index < traps.len() {
            traps[index]
        } else {
            EMPTY
        }
    }

    /// E9.3: whenever traps are made (any three device ranges, any three
    /// excluded ranges), every byte of any non-empty input lies in one of
    /// them. A symbolic byte, the spec's own wording. The traps are read
    /// at fixed indices 0 to 2 (E9.10, full_size_trap_set_shape: at most one
    /// per input; a fourth would only make this fail): a loop over the
    /// Vec ran out of memory at 25-48 GB.
    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(cadical)]
    fn full_size_trap_set_covers() {
        let inputs: [Range; DEVICE_RANGES] = any_ranges();
        let excluded: [Range; EXCLUDED_RANGES] = any_ranges();
        let byte: u128 = kani::any::<u64>() as u128;
        let Ok(traps) = trap_set(&inputs, &excluded) else {
            return;
        };
        let first_trap = trap_or_empty(&traps, 0);
        let second_trap = trap_or_empty(&traps, 1);
        let third_trap = trap_or_empty(&traps, 2);
        let trapped = holds_byte(&first_trap, byte)
            || holds_byte(&second_trap, byte)
            || holds_byte(&third_trap, byte);
        for input in &inputs {
            if holds_byte(input, byte) {
                assert!(trapped, "E9.3: every input byte is trapped");
            }
        }
        let trap_count = traps.len();
        let all_nonempty = inputs.iter().all(|range| range.size != 0);
        kani::cover!(trap_count == 1 && all_nonempty, "three merged into one");
        kani::cover!(trap_count == 3, "three apart");
    }

    /// E9.4, E9.5: every page of every trap holds a byte of some non-empty
    /// input (the old page_bounds rounded a page too far): for any inputs
    /// and excluded ranges, any trap and any page in it.
    #[kani::proof]
    #[kani::unwind(5)]
    #[kani::solver(cadical)]
    fn full_size_trap_set_is_tight() {
        let inputs: [Range; DEVICE_RANGES] = any_ranges();
        let excluded: [Range; EXCLUDED_RANGES] = any_ranges();
        let Ok(traps) = trap_set(&inputs, &excluded) else {
            return;
        };
        // At most one trap per input (E9.10), so all are read.
        assert!(traps.len() <= DEVICE_RANGES, "E9.10");
        let (trap_count, first) = first_traps::<DEVICE_RANGES>(&traps);
        let page: u128 = kani::any::<u64>() as u128;
        kani::assume(page & PAGE_OFFSET_MASK == 0);
        let holds_input = inputs.iter().any(|input| {
            let (start, end) = rounded_bounds(input);
            input.size != 0 && start <= page && page < end
        });
        for k in 0..DEVICE_RANGES {
            if k < trap_count && holds_byte(&first[k], page) {
                assert!(holds_input, "E9.4, E9.5: the page holds an input byte");
            }
        }
    }

    /// E9.8: the same traps (or a refusal both times) for the inputs in
    /// another order and with a duplicate. Only whether and which traps
    /// are made is compared: an error names the first offending range it
    /// meets, which depends on the order.
    #[kani::proof]
    #[kani::unwind(6)]
    #[kani::solver(cadical)]
    fn full_size_trap_set_ignores_order_and_duplicates() {
        // Four inputs: the three, reordered, and the first again.
        const REORDERED_INPUTS: usize = DEVICE_RANGES + 1;
        let [a, b, c]: [Range; DEVICE_RANGES] = any_ranges();
        let excluded: [Range; EXCLUDED_RANGES] = any_ranges();
        let in_order = trap_set(&[a, b, c], &excluded);
        let reordered = trap_set(&[c, a, b, a], &excluded);
        assert!(in_order.is_ok() == reordered.is_ok(), "E9.8");
        let (Ok(in_order), Ok(reordered)) = (in_order, reordered) else {
            return;
        };
        // The same traps: as many, and equal one by one. At most four
        // (E9.10: four inputs), all read.
        assert!(
            in_order.len() <= REORDERED_INPUTS && reordered.len() <= REORDERED_INPUTS,
            "E9.10"
        );
        let (in_order_count, in_order_first) = first_traps::<REORDERED_INPUTS>(&in_order);
        let (reordered_count, reordered_first) = first_traps::<REORDERED_INPUTS>(&reordered);
        assert!(
            in_order_count == reordered_count && in_order_first == reordered_first,
            "E9.8"
        );
    }
}
