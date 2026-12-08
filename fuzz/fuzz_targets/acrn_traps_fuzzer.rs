// SPDX-License-Identifier: BSD-3-Clause

// Copyright 2026 Open Trust Group. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! OTG: fuzzes `hypervisor::acrn_core::traps::trap_set` with bus-shaped
//! inputs against design/acrn-spec-draft.md E9.3, E9.4, E9.6-8 and E9.10
//! (and E9.1, 2, 5, which the exact oracle implies).
//!
//! The input builds what crosvm's MMIO bus looks like: a few clusters
//! (low MMIO, a PCI BAR window, near 2^ipa_bits, near 2^64), many small
//! and sub-page ranges in them, BAR-like power-of-two ranges, empty
//! ranges anywhere; and at least three excluded ranges (RAM, the vGIC,
//! [2^ipa_bits, 2^64)), some placed right at, one byte into, or in the
//! same page as a device's rounded range, some empty.
//!
//! The oracle is interval arithmetic in u128, written here from the spec
//! (not with the crate's helpers): each non-empty range rounded out to
//! whole 4 KiB pages; overflow when the rounded end is 2^64 or more; an
//! overlap when a rounded range shares a byte with a non-empty excluded
//! range; otherwise the result must be exactly the maximal runs of
//! rounded pages, ascending. That is the only list that is page-aligned,
//! disjoint, not touching, covers every input byte and holds no page
//! without an input byte, so equality checks coverage (E9.3) and tightness
//! (E9.4, the over-rounding defect) at once.

#![cfg(not(test))]
#![no_main]

use crosvm_fuzz::acrn_input::Input;
use crosvm_fuzz::fuzz_target;
use hypervisor::acrn_core::traps::trap_set;
use hypervisor::acrn_core::traps::Range;
use hypervisor::acrn_core::traps::TrapError;

const PAGE: u128 = 4096;
/// 2^64: one past the last address.
const TOP: u128 = 1 << 64;

// The bus the input builds.
const MAX_CLUSTERS: usize = 4;
const MAX_RANGES: usize = 160;
/// Low MMIO: page 0 serial, RTC, vmwdt, the CAM, below 32 MiB.
const LOW_MMIO_END: usize = 0x0200_0000;
/// The PCI BAR window above RAM, in 2^20 steps of 16 KiB (16 GiB).
const PCI_WINDOW_BASE: u64 = 0x1_0000_0000;
const PCI_WINDOW_STEP: u64 = 0x4000;
const PCI_WINDOW_STEPS: usize = 1 << 20;
/// Spec E9a.6: the IPA cap is 35 bits.
const IPA_LIMIT: u64 = 1 << 35;
/// How far around the IPA limit and below 2^64 a cluster may start.
const NEAR_IPA_LIMIT: u64 = 0x4000;
const NEAR_TOP: usize = 0x6000;
/// Sub-page ranges sit within the first 16 KiB of their cluster.
const CLUSTER_SPREAD: usize = 0x4000;
/// BAR-like ranges are aligned to up to 2^19 and are among the first 64
/// of their alignment in their cluster.
const BAR_ALIGNMENT_BITS: usize = 20;
const BAR_SLOTS: usize = 64;
const SMALL_RANGE_LIMIT: usize = 0x100;
const EDGE_SIZES: [u64; 8] = [1, 2, 4, 8, 0xfff, 0x1000, 0x1001, 0x2000];
const POWER_OF_TWO_BITS: usize = 24;
const MEGABYTE: usize = 0x10_0000;
/// Spec E9a.5: at least three excluded ranges (RAM, the vGIC,
/// [2^ipa_bits, 2^64)); at most 3 + 5.
const MIN_EXCLUDED: usize = 3;
const EXTRA_EXCLUDED: usize = 6;
/// An excluded range placed near a device is 1..=0x2000 bytes long.
const NEAR_DEVICE_LENGTH: usize = 0x2000;
/// [2^ipa_bits, 2^64) for ipa_bits 32..=48.
const MIN_IPA_BITS: u32 = 32;
const IPA_BITS_TRIED: usize = 17;
/// Duplicates added when reordering the inputs (E9.8): 0..=7.
const MAX_DUPLICATES: usize = 8;
/// One range in 16 is empty, anywhere (E9.5).
const EMPTY_RANGE_ONE_IN: usize = 16;

// ---- u128 intervals ----

/// The bytes [start, end), in u128 so that an end of 2^64 or more is
/// exact.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Interval {
    start: u128,
    end: u128,
}

impl Interval {
    fn of(range: &Range) -> Interval {
        let start = range.base as u128;
        Interval {
            start,
            end: start + range.size as u128,
        }
    }

    /// Rounded out to whole pages.
    fn rounded_out(range: &Range) -> Interval {
        let bytes = Interval::of(range);
        Interval {
            start: bytes.start / PAGE * PAGE,
            end: bytes.end.div_ceil(PAGE) * PAGE,
        }
    }

    fn is_empty(&self) -> bool {
        self.start >= self.end
    }

    fn overlaps(&self, other: &Interval) -> bool {
        self.start < other.end && other.start < self.end
    }

    fn contains(&self, other: &Interval) -> bool {
        self.start <= other.start && other.end <= self.end
    }

    fn to_range(self) -> Range {
        Range {
            base: self.start as u64,
            size: (self.end - self.start) as u64,
        }
    }
}

/// The maximal runs of `intervals`' bytes, ascending (touching ones merge,
/// empty ones vanish).
fn maximal_runs(mut intervals: Vec<Interval>) -> Vec<Interval> {
    intervals.retain(|interval| !interval.is_empty());
    intervals.sort();
    let mut runs: Vec<Interval> = Vec::new();
    for interval in intervals {
        match runs.last_mut() {
            Some(last) if interval.start <= last.end => last.end = last.end.max(interval.end),
            _ => runs.push(interval),
        }
    }
    runs
}

fn page_holding(address: u64) -> u64 {
    address & !(PAGE as u64 - 1)
}

// ---- the oracle for trap_set (E9) ----

struct SpecOutcome {
    /// E9.6: non-empty inputs whose rounded end is 2^64 or more.
    overflowing: Vec<Range>,
    /// E9.7: a rounded input shares a byte with a non-empty excluded
    /// range.
    overlaps_excluded: bool,
    /// The maximal runs of the rounded, non-overflowing, non-empty inputs.
    runs: Vec<Interval>,
}

fn spec_outcome(ranges: &[Range], excluded: &[Range]) -> SpecOutcome {
    let mut overflowing = Vec::new();
    let mut rounded = Vec::new();
    for range in ranges.iter().filter(|range| range.size != 0) {
        let pages = Interval::rounded_out(range);
        if pages.end >= TOP {
            overflowing.push(*range);
        } else {
            rounded.push(pages);
        }
    }
    let excluded_bytes: Vec<Interval> = excluded
        .iter()
        .filter(|range| range.size != 0)
        .map(Interval::of)
        .collect();
    let overlaps_excluded = rounded.iter().any(|pages| {
        excluded_bytes
            .iter()
            .any(|excluded| pages.overlaps(excluded))
    });
    SpecOutcome {
        overflowing,
        overlaps_excluded,
        runs: maximal_runs(rounded),
    }
}

fn check_trap_set(ranges: &[Range], excluded: &[Range], got: &Result<Vec<Range>, TrapError>) {
    let outcome = spec_outcome(ranges, excluded);
    match got {
        Ok(traps) => check_ok(ranges, &outcome, traps),
        Err(TrapError::Overflow(range)) => {
            assert!(
                outcome.overflowing.contains(range),
                "E9.6 Overflow({range:?}) names no overflowing input"
            );
        }
        Err(TrapError::Overlaps {
            trap,
            excluded: named,
        }) => check_overlap(excluded, &outcome, trap, named),
    }
}

fn check_ok(ranges: &[Range], outcome: &SpecOutcome, traps: &[Range]) {
    assert!(
        outcome.overflowing.is_empty(),
        "E9.6 Ok despite overflow {:?}",
        outcome.overflowing
    );
    assert!(
        !outcome.overlaps_excluded,
        "E9.7 Ok despite an excluded overlap"
    );
    let expected: Vec<Range> = outcome.runs.iter().map(|run| run.to_range()).collect();
    assert_eq!(traps, &expected, "E9.1-4 trap set");
    let non_empty_inputs = ranges.iter().filter(|range| range.size != 0).count();
    assert!(
        traps.len() <= non_empty_inputs,
        "E9.10 more outputs than inputs"
    );
}

fn check_overlap(excluded: &[Range], outcome: &SpecOutcome, trap: &Range, named: &Range) {
    assert!(outcome.overlaps_excluded, "E9.7 Overlaps with no overlap");
    assert!(
        named.size != 0 && excluded.contains(named),
        "E9.7 names {named:?}"
    );
    let page = PAGE as u64;
    let is_page_range =
        trap.size != 0 && trap.base.is_multiple_of(page) && trap.size.is_multiple_of(page);
    assert!(is_page_range, "E9.7 trap {trap:?} not a page range");
    let trap_bytes = Interval::of(trap);
    assert!(
        trap_bytes.overlaps(&Interval::of(named)),
        "E9.7 {trap:?} misses {named:?}"
    );
    let made_of_inputs = outcome.runs.iter().any(|run| run.contains(&trap_bytes));
    assert!(
        made_of_inputs,
        "E9.7 {trap:?} is not made of rounded inputs"
    );
}

/// E9.8: the same result for the reordered inputs; which offender an
/// error names is not specified, its kind is when only one kind applies.
fn check_same_result(
    ranges: &[Range],
    excluded: &[Range],
    first: &Result<Vec<Range>, TrapError>,
    again: &Result<Vec<Range>, TrapError>,
) {
    match (first, again) {
        (Ok(a), Ok(b)) => assert_eq!(a, b, "E9.8 permutation changed the trap set"),
        (Ok(_), Err(_)) | (Err(_), Ok(_)) => panic!("E9.8 {first:?} vs {again:?}"),
        (Err(a), Err(b)) => {
            let outcome = spec_outcome(ranges, excluded);
            let both_kinds_apply = !outcome.overflowing.is_empty() && outcome.overlaps_excluded;
            if !both_kinds_apply {
                let same_kind = std::mem::discriminant(a) == std::mem::discriminant(b);
                assert!(same_kind, "E9.8 {a:?} vs {b:?}");
            }
        }
    }
}

// ---- the trap set scenario, decoded from the input ----

#[derive(Clone, Copy)]
enum ClusterKind {
    LowMmio,
    PciWindow,
    NearIpaLimit,
    TopOfAddressSpace,
    Anywhere,
}

const CLUSTER_KINDS: [(usize, ClusterKind); 5] = [
    (2, ClusterKind::LowMmio),
    (2, ClusterKind::PciWindow),
    (1, ClusterKind::NearIpaLimit),
    (1, ClusterKind::TopOfAddressSpace),
    (2, ClusterKind::Anywhere),
];

#[derive(Clone, Copy)]
enum RangeSizeKind {
    Empty,
    Small,
    Edge,
    PowerOfTwo,
    UpToAMegabyte,
    Anything,
}

const RANGE_SIZE_KINDS: [(usize, RangeSizeKind); 6] = [
    (1, RangeSizeKind::Empty),
    (6, RangeSizeKind::Small),
    (2, RangeSizeKind::Edge),
    (4, RangeSizeKind::PowerOfTwo),
    (1, RangeSizeKind::UpToAMegabyte),
    (2, RangeSizeKind::Anything),
];

/// Where an excluded range goes relative to a device's rounded range.
#[derive(Clone, Copy)]
enum PlaceNearADevice {
    /// At the rounded end (no overlap) or one byte before it (overlap).
    AtRoundedEnd,
    /// Ending at the rounded start or one byte after it.
    AtRoundedStart,
    /// In the device's first page, below its first byte: no byte of the
    /// device, but a byte of its rounded range.
    InFirstPageBelowDevice,
    /// Empty, right inside the device (ignored, E9.7).
    EmptyInside,
}

#[derive(Clone, Copy)]
enum ExcludedKind {
    AboveIpaLimit,
    RamLike,
    NearADevice(PlaceNearADevice),
    /// Anything, also wrapping past 2^64 (no panic, E9.7).
    Anything,
}

const EXCLUDED_KINDS: [(usize, ExcludedKind); 7] = [
    (1, ExcludedKind::AboveIpaLimit),
    (1, ExcludedKind::RamLike),
    (1, ExcludedKind::NearADevice(PlaceNearADevice::AtRoundedEnd)),
    (
        1,
        ExcludedKind::NearADevice(PlaceNearADevice::AtRoundedStart),
    ),
    (
        1,
        ExcludedKind::NearADevice(PlaceNearADevice::InFirstPageBelowDevice),
    ),
    (1, ExcludedKind::NearADevice(PlaceNearADevice::EmptyInside)),
    (2, ExcludedKind::Anything),
];

struct TrapSetScenario {
    ranges: Vec<Range>,
    excluded: Vec<Range>,
    /// `ranges` reversed, rotated and with duplicates (E9.8).
    reordered: Vec<Range>,
}

fn decode_trap_set_scenario(input: &mut Input) -> TrapSetScenario {
    let ranges = decode_ranges(input, MAX_RANGES);
    let excluded = decode_excluded(input, &ranges);
    let reordered = decode_reordering(input, &ranges);
    TrapSetScenario {
        ranges,
        excluded,
        reordered,
    }
}

fn decode_cluster_base(input: &mut Input) -> u64 {
    match input.pick_weighted(&CLUSTER_KINDS) {
        ClusterKind::LowMmio => input.below(LOW_MMIO_END) as u64,
        ClusterKind::PciWindow => {
            let step = input.below(PCI_WINDOW_STEPS) as u64;
            PCI_WINDOW_BASE + step * PCI_WINDOW_STEP
        }
        ClusterKind::NearIpaLimit => {
            let below_limit = IPA_LIMIT - NEAR_IPA_LIMIT;
            below_limit + input.below(2 * NEAR_IPA_LIMIT as usize) as u64
        }
        ClusterKind::TopOfAddressSpace => u64::MAX - input.below(NEAR_TOP) as u64,
        ClusterKind::Anywhere => input.u64(),
    }
}

fn decode_range_size(input: &mut Input) -> u64 {
    match input.pick_weighted(&RANGE_SIZE_KINDS) {
        RangeSizeKind::Empty => 0,
        RangeSizeKind::Small => 1 + input.below(SMALL_RANGE_LIMIT) as u64,
        RangeSizeKind::Edge => input.pick(&EDGE_SIZES),
        RangeSizeKind::PowerOfTwo => 1u64 << input.below(POWER_OF_TWO_BITS),
        RangeSizeKind::UpToAMegabyte => input.below(MEGABYTE) as u64,
        RangeSizeKind::Anything => input.u64(),
    }
}

/// Up to `max - 1` ranges in up to four clusters.
fn decode_ranges(input: &mut Input, max: usize) -> Vec<Range> {
    let cluster_count = 1 + input.below(MAX_CLUSTERS);
    let clusters: Vec<u64> = (0..cluster_count)
        .map(|_| decode_cluster_base(input))
        .collect();
    let count = input.below(max);
    (0..count).map(|_| decode_range(input, &clusters)).collect()
}

fn decode_range(input: &mut Input, clusters: &[u64]) -> Range {
    if input.one_in(EMPTY_RANGE_ONE_IN) {
        // An empty range anywhere, even unaligned or near 2^64 (E9.5).
        return Range {
            base: input.u64(),
            size: 0,
        };
    }
    let cluster = input.pick(clusters);
    let offset = if input.bool() {
        input.below(CLUSTER_SPREAD) as u64
    } else {
        bar_like_offset(input)
    };
    Range {
        base: cluster.wrapping_add(offset),
        size: decode_range_size(input),
    }
}

/// An offset aligned to a power of two, as a BAR is to its size.
fn bar_like_offset(input: &mut Input) -> u64 {
    let alignment = 1u64 << input.below(BAR_ALIGNMENT_BITS);
    let slot = input.below(BAR_SLOTS) as u64;
    slot * alignment
}

fn decode_excluded(input: &mut Input, ranges: &[Range]) -> Vec<Range> {
    let count = MIN_EXCLUDED + input.below(EXTRA_EXCLUDED);
    let devices: Vec<Range> = ranges
        .iter()
        .copied()
        .filter(|range| range.size != 0)
        .collect();
    (0..count)
        .map(|_| decode_excluded_range(input, &devices))
        .collect()
}

fn decode_excluded_range(input: &mut Input, devices: &[Range]) -> Range {
    match input.pick_weighted(&EXCLUDED_KINDS) {
        ExcludedKind::AboveIpaLimit => decode_above_ipa_limit(input),
        ExcludedKind::RamLike => decode_ram_like(input),
        ExcludedKind::NearADevice(place) => {
            match decode_excluded_near_a_device(input, place, devices) {
                Some(range) => range,
                None => decode_any_range(input),
            }
        }
        ExcludedKind::Anything => decode_any_range(input),
    }
}

/// [2^ipa_bits, 2^64) for an ipa_bits of 32..=48.
fn decode_above_ipa_limit(input: &mut Input) -> Range {
    let ipa_bits = MIN_IPA_BITS + input.below(IPA_BITS_TRIED) as u32;
    let ipa_limit = 1u128 << ipa_bits;
    Range {
        base: ipa_limit as u64,
        size: (TOP - ipa_limit) as u64,
    }
}

/// Page-aligned and large, as a RAM region.
fn decode_ram_like(input: &mut Input) -> Range {
    let base = page_holding(input.u64());
    let pages = input.u32() as u64 + 1;
    Range {
        base,
        size: pages * PAGE as u64,
    }
}

/// Anything, also wrapping past 2^64 (no panic, E9.7).
fn decode_any_range(input: &mut Input) -> Range {
    Range {
        base: input.u64(),
        size: input.u64(),
    }
}

/// An excluded range at `place` near a device; None if there is no device
/// or the place lies at 2^64 or above.
fn decode_excluded_near_a_device(
    input: &mut Input,
    place: PlaceNearADevice,
    devices: &[Range],
) -> Option<Range> {
    if devices.is_empty() {
        return None;
    }
    let device = input.pick(devices);
    let pages = Interval::rounded_out(&device);
    let length = 1 + input.below(NEAR_DEVICE_LENGTH) as u128;
    let (start, size) = match place {
        PlaceNearADevice::AtRoundedEnd => {
            let one_byte_in = input.below(2) as u128;
            (pages.end - one_byte_in, length)
        }
        PlaceNearADevice::AtRoundedStart => {
            let size = length.min(pages.start);
            let one_byte_in = (input.below(2) as u128).min(size);
            (pages.start - size + one_byte_in, size)
        }
        PlaceNearADevice::InFirstPageBelowDevice => {
            let gap = device.base as u128 - pages.start;
            if gap == 0 {
                (pages.end, length)
            } else {
                (pages.start, 1 + input.below(gap as usize) as u128)
            }
        }
        PlaceNearADevice::EmptyInside => (device.base as u128, 0),
    };
    if start >= TOP {
        return None;
    }
    Some(Range {
        base: start as u64,
        size: size.min(TOP - start) as u64,
    })
}

fn decode_reordering(input: &mut Input, ranges: &[Range]) -> Vec<Range> {
    let mut reordered = ranges.to_vec();
    reordered.reverse();
    if reordered.is_empty() {
        return reordered;
    }
    let rotation = input.below(reordered.len());
    reordered.rotate_left(rotation);
    for _ in 0..input.below(MAX_DUPLICATES) {
        let duplicate = input.pick(&reordered);
        let at = input.below(reordered.len() + 1);
        reordered.insert(at, duplicate);
    }
    reordered
}

fn fuzz_trap_set(input: &mut Input) {
    let scenario = decode_trap_set_scenario(input);
    let first = trap_set(&scenario.ranges, &scenario.excluded);
    check_trap_set(&scenario.ranges, &scenario.excluded, &first);

    let mut excluded_reversed = scenario.excluded.clone();
    excluded_reversed.reverse();
    let again = trap_set(&scenario.reordered, &excluded_reversed);
    check_trap_set(&scenario.reordered, &excluded_reversed, &again);
    check_same_result(&scenario.ranges, &scenario.excluded, &first, &again);
}

fuzz_target!(|bytes| {
    let mut input = Input::new(bytes);
    fuzz_trap_set(&mut input);
});
