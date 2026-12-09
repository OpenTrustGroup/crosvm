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
//!
//! A second mode fuzzes the bell pages of spec E6.3/E6.4 on a bus of
//! virtio-pci BAR 0s, other BARs and stray ranges:
//! `hypervisor::acrn_core::ioevent::bell_page` (a BAR 0's notification
//! page, the page at offset 0x3000, only if the BAR holds it whole),
//! `without_bell_pages` (the served ranges with the bell pages cut out:
//! byte sets in u128), and the two passed on to `trap_set` as
//! init_arch does (E9a): no synchronous trap ever covers a bell page,
//! bell pages inside their BAR 0s never stop the start, and the edge
//! cases of E6.4 hold exactly: a served range reaching 2^64 is passed on
//! whole and refused as an overflow (a), a bell page only partly served
//! stays and is refused as an overlap (b), and an unaligned BAR 0 or one
//! not holding its notification page has no bell page (c).

#![cfg(not(test))]
#![no_main]

use crosvm_fuzz::acrn_input::Input;
use crosvm_fuzz::fuzz_target;
use hypervisor::acrn_core::ioevent::bell_page;
use hypervisor::acrn_core::ioevent::without_bell_pages;
use hypervisor::acrn_core::traps::trap_set;
use hypervisor::acrn_core::traps::Range;
use hypervisor::acrn_core::traps::TrapError;

const PAGE: u128 = 4096;
/// 2^64: one past the last address.
const TOP: u128 = 1 << 64;
/// Spec E6.3: crosvm's notification region, a page at BAR 0 + 0x3000.
const NOTIFICATION_OFFSET: u128 = 0x3000;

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

// The virtio bus of the bell page mode.
const MAX_STRAY_RANGES: usize = 16;
/// A BAR 0 off its page alignment (E6.4 c): one in 16.
const UNALIGNED_BAR0_ONE_IN: usize = 16;

/// What a bus has near 2^64. Most buses have nothing there, so that they
/// reach the E6.4 b and held-whole checks; the first entry is also what a
/// used-up input (zeros) picks.
#[derive(Clone, Copy)]
enum NearTheTop {
    Nothing,
    /// A range that is anything, wrapping past 2^64 too.
    AnyRange,
    /// A range ending exactly at 2^64 (E6.4 a, Q10).
    RangeEndingAtTop,
}

const NEAR_THE_TOP_KINDS: [(usize, NearTheTop); 3] = [
    (13, NearTheTop::Nothing),
    (1, NearTheTop::AnyRange),
    (2, NearTheTop::RangeEndingAtTop),
];
const MAX_DEVICES: usize = 8;
/// Edge BAR 0s start 1..=8 pages below 2^64.
const MAX_PAGES_BELOW_TOP: usize = 8;
/// The PCI window of the virtio devices moves in 1 MiB steps.
const DEVICE_WINDOW_STEP: u64 = 0x10_0000;
/// (weight, size) of a BAR 0: crosvm's virtio-pci BAR 0 most, smaller
/// ones (no whole notification page) and larger ones too.
const BAR0_SIZES: [(usize, u64); 6] = [
    (4, 0x4000),
    (1, 0x1000),
    (1, 0x2000),
    (2, 0x8000),
    (1, 0x1_0000),
    (1, 0x10_0000),
];
const OTHER_BAR_SIZES: [u64; 3] = [0x1000, 0x4000, 0x10_0000];
const MAX_EXTRA_BELL_PAGES: usize = 4;
/// BAR 0 sizes around a notification page's end (0x4000).
const EDGE_BAR0_SIZES: [u64; 6] = [0, 0x3fff, 0x4000, 0x4001, 0x8000, u64::MAX];

#[derive(Clone, Copy)]
enum Mode {
    TrapSet,
    BellPages,
}

const MODES: [(usize, Mode); 2] = [(1, Mode::TrapSet), (1, Mode::BellPages)];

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

    /// The page at `page_base`.
    fn page(page_base: u64) -> Interval {
        let start = page_base as u128;
        Interval {
            start,
            end: start + PAGE,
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

/// `whole` without the bytes of `holes`.
fn subtract(whole: Interval, holes: &[Interval]) -> Vec<Interval> {
    let mut remaining = vec![whole];
    for hole in holes {
        remaining = remaining
            .into_iter()
            .flat_map(|piece| {
                let below = Interval {
                    start: piece.start,
                    end: piece.end.min(hole.start),
                };
                let above = Interval {
                    start: piece.start.max(hole.end),
                    end: piece.end,
                };
                [below, above]
            })
            .filter(|piece| !piece.is_empty())
            .collect();
    }
    remaining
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

// ---- the oracle for bell pages (E6.3, E6.4 a-c, E9a.4-5) ----

/// A BAR 0's notification page (E6.3), worked out here from the spec.
struct NotificationPage {
    start: u128,
    /// E6.4 c: the BAR 0 is page-aligned and holds the whole page, inside
    /// the address space.
    is_a_bell: bool,
}

fn notification_page_of(bar0: &Range) -> NotificationPage {
    let bar = Interval::of(bar0);
    let start = bar.start + NOTIFICATION_OFFSET;
    let page_end = start + PAGE;
    let held = page_end <= bar.end && page_end <= TOP;
    let aligned = bar.start.is_multiple_of(PAGE);
    NotificationPage {
        start,
        is_a_bell: aligned && held,
    }
}

/// E6.3, E6.4 c: a BAR 0's bell page is its notification page, at offset
/// 0x3000, if the BAR 0 is page-aligned and holds that whole page; None
/// otherwise.
fn check_bell_page(bar0: Range, got: Option<u64>) {
    let page = notification_page_of(&bar0);
    let expected = page.is_a_bell.then_some(page.start as u64);
    assert_eq!(got, expected, "E6.3/E6.4 c bell page of {bar0:?}");
}

/// Whether `range` ends at or past 2^64 (exactly 2^64 included, Q10).
fn reaches_top(range: &Range) -> bool {
    Interval::of(range).end >= TOP
}

/// E6.4: the served bytes `without_bell_pages` keeps. A range that
/// reaches 2^64 is kept whole (a), for trap_set to refuse as an overflow;
/// from any other range every bell page it holds whole is cut out, and a
/// page it only overlaps stays (b), for trap_set to refuse.
fn served_without_bells(served: &[Range], bell_pages: &[u64]) -> Vec<Interval> {
    let pages: Vec<Interval> = bell_pages
        .iter()
        .map(|&page| Interval::page(page))
        .collect();
    let mut kept = Vec::new();
    for range in served {
        let bytes = Interval::of(range);
        if reaches_top(range) {
            kept.push(bytes);
            continue;
        }
        let holes: Vec<Interval> = pages
            .iter()
            .copied()
            .filter(|page| bytes.contains(page))
            .collect();
        kept.extend(subtract(bytes, &holes));
    }
    maximal_runs(kept)
}

/// E6.4 a, b: `without_bell_pages` keeps exactly the bytes the spec says.
fn check_without_bell_pages(served: &[Range], bell_pages: &[u64], got: &[Range]) {
    let kept = maximal_runs(got.iter().map(Interval::of).collect());
    let expected = served_without_bells(served, bell_pages);
    assert_eq!(
        kept, expected,
        "E6.4 a/b without_bell_pages bytes: {got:x?}"
    );
}

/// Whether a bell page shares a byte with a served range that does not
/// hold it whole (an empty range has no byte, E9.5).
fn some_bell_page_partly_served(served: &[Range], bell_pages: &[u64]) -> bool {
    let partly = |bytes: &Interval, page: &Interval| bytes.overlaps(page) && !bytes.contains(page);
    let mut non_empty = served.iter().filter(|range| range.size != 0);
    non_empty.any(|range| {
        let bytes = Interval::of(range);
        bell_pages
            .iter()
            .any(|&page| partly(&bytes, &Interval::page(page)))
    })
}

/// E6.4, E9a.4-5: init_arch traps `trap_set(served without bell pages,
/// excluded)` with the bell pages excluded: no trap covers a bell page; a
/// range reaching 2^64 is refused (a: Overflow), a bell page only partly
/// served is refused (b: Overlaps), and bell pages held whole by their
/// ranges never stop the start.
fn check_bells_never_trapped(served: &[Range], bell_pages: &[u64]) {
    let synchronous = without_bell_pages(served, bell_pages);
    let excluded: Vec<Range> = bell_pages
        .iter()
        .map(|&page| Range {
            base: page,
            size: PAGE as u64,
        })
        .collect();
    let got = trap_set(&synchronous, &excluded);
    check_trap_set(&synchronous, &excluded, &got);
    let traps: &[Range] = got.as_deref().unwrap_or_default();
    for trap in traps {
        let trap_bytes = Interval::of(trap);
        let covers_a_bell = bell_pages
            .iter()
            .any(|&page| trap_bytes.overlaps(&Interval::page(page)));
        assert!(
            !covers_a_bell,
            "E6.4 synchronous trap {trap:x?} covers a bell page"
        );
    }
    let overflows = !spec_outcome(&synchronous, &excluded).overflowing.is_empty();
    if served.iter().any(reaches_top) {
        // E6.4 a: passed on whole, so trap_set sees the overflow.
        assert!(
            overflows,
            "E6.4 a a range reaching 2^64 was cut: {synchronous:x?}"
        );
    }
    let partly_served = some_bell_page_partly_served(served, bell_pages);
    match (overflows, partly_served) {
        // E9 leaves the kind open when both errors apply.
        (true, true) => assert!(got.is_err(), "E6.4 a/b/E9.6 not refused: {got:x?}"),
        // E6.4 a: a range reaching 2^64 is refused as an overflow, also
        // when it holds a bell page whole.
        (true, false) => {
            let refused = matches!(got, Err(TrapError::Overflow(_)));
            assert!(
                refused,
                "E6.4 a/E9.6 an overflow not refused as one: {got:x?}"
            );
        }
        (false, true) => {
            let refused = matches!(got, Err(TrapError::Overlaps { .. }));
            assert!(
                refused,
                "E6.4 b/E9a.5 a partly served bell page not refused: {got:x?}"
            );
        }
        (false, false) => assert!(
            got.is_ok(),
            "E6.4/E9a.4 bell pages held whole refused: {got:x?}"
        ),
    }
}

// ---- the bell page scenario, decoded from the input ----

#[derive(Clone, Copy)]
enum ExtraBellKind {
    /// The page of some served byte: held whole, or only overlapping.
    PageOfAServedByte,
    Anywhere,
    TopPage,
    Duplicate,
}

const EXTRA_BELL_KINDS: [(usize, ExtraBellKind); 4] = [
    (3, ExtraBellKind::PageOfAServedByte),
    (1, ExtraBellKind::Anywhere),
    (1, ExtraBellKind::TopPage),
    (1, ExtraBellKind::Duplicate),
];

#[derive(Clone, Copy)]
enum EdgeBaseKind {
    BelowTop,
    PageAligned,
    Unaligned,
}

const EDGE_BASE_KINDS: [(usize, EdgeBaseKind); 3] = [
    (1, EdgeBaseKind::BelowTop),
    (1, EdgeBaseKind::PageAligned),
    (1, EdgeBaseKind::Unaligned),
];

struct BellScenario {
    /// The bus: stray ranges, BAR 0s and other BARs.
    served: Vec<Range>,
    /// The virtio-pci BAR 0s among `served`.
    bar0s: Vec<Range>,
    /// BAR 0s at the edges of E6.3, for `bell_page` alone.
    edge_bar0s: Vec<Range>,
    /// Bell pages besides the BAR 0s' own (adversarial).
    extra_bell_pages: Vec<u64>,
}

fn decode_bell_scenario(input: &mut Input) -> BellScenario {
    let mut served = decode_stray_ranges(input);
    match input.pick_weighted(&NEAR_THE_TOP_KINDS) {
        NearTheTop::Nothing => {}
        NearTheTop::AnyRange => served.push(decode_any_range(input)),
        NearTheTop::RangeEndingAtTop => served.push(decode_range_ending_at_top(input)),
    }
    let (bar0s, other_bars) = decode_virtio_devices(input);
    served.extend(&bar0s);
    served.extend(&other_bars);
    let edge_bar0s = (0..input.below(MAX_DEVICES))
        .map(|_| decode_edge_bar0(input))
        .collect();
    let mut extra_bell_pages = Vec::new();
    for _ in 0..input.below(MAX_EXTRA_BELL_PAGES + 1) {
        let page = decode_extra_bell_page(input, &served, &extra_bell_pages);
        extra_bell_pages.push(page);
    }
    BellScenario {
        served,
        bar0s,
        edge_bar0s,
        extra_bell_pages,
    }
}

#[derive(Clone, Copy)]
enum StraySizeKind {
    Small,
    Edge,
    PowerOfTwo,
}

const STRAY_SIZE_KINDS: [(usize, StraySizeKind); 3] = [
    (6, StraySizeKind::Small),
    (2, StraySizeKind::Edge),
    (4, StraySizeKind::PowerOfTwo),
];

/// Ranges crosvm's bus has besides the virtio BARs: in low MMIO or the PCI
/// window, never empty, never near 2^64.
fn decode_stray_ranges(input: &mut Input) -> Vec<Range> {
    (0..input.below(MAX_STRAY_RANGES))
        .map(|_| decode_stray_range(input))
        .collect()
}

fn decode_stray_range(input: &mut Input) -> Range {
    let base = if input.bool() {
        input.below(LOW_MMIO_END) as u64
    } else {
        let step = input.below(PCI_WINDOW_STEPS) as u64;
        let offset = input.below(CLUSTER_SPREAD) as u64;
        PCI_WINDOW_BASE + step * PCI_WINDOW_STEP + offset
    };
    let size = match input.pick_weighted(&STRAY_SIZE_KINDS) {
        StraySizeKind::Small => 1 + input.below(SMALL_RANGE_LIMIT) as u64,
        StraySizeKind::Edge => input.pick(&EDGE_SIZES),
        StraySizeKind::PowerOfTwo => 1u64 << input.below(POWER_OF_TWO_BITS),
    };
    Range { base, size }
}

/// A range ending exactly at 2^64 (E6.4 a, Q10), starting 1..=8 pages
/// below it, now and then off page alignment.
fn decode_range_ending_at_top(input: &mut Input) -> Range {
    let pages_below_top = 1 + input.below(MAX_PAGES_BELOW_TOP) as u128;
    let mut base = TOP - pages_below_top * PAGE;
    if input.bool() {
        base += input.below(PAGE as usize) as u128; // 0..=4095
    }
    Range {
        base: base as u64,
        size: (TOP - base) as u64,
    }
}

/// Virtio-pci devices packed into a PCI window, each BAR aligned to its
/// size; now and then a BAR 0 off its alignment.
fn decode_virtio_devices(input: &mut Input) -> (Vec<Range>, Vec<Range>) {
    let mut next_free = PCI_WINDOW_BASE + input.u16() as u64 * DEVICE_WINDOW_STEP;
    let mut bar0s = Vec::new();
    let mut other_bars = Vec::new();
    for _ in 0..input.below(MAX_DEVICES + 1) {
        let mut bar0 = place_bar(&mut next_free, input.pick_weighted(&BAR0_SIZES));
        if input.one_in(UNALIGNED_BAR0_ONE_IN) {
            let off_alignment = 1 + input.below(PAGE as usize - 1) as u64; // 1..=4095
            bar0.base += off_alignment;
        }
        bar0s.push(bar0);
        if input.bool() {
            other_bars.push(place_bar(&mut next_free, input.pick(&OTHER_BAR_SIZES)));
        }
    }
    (bar0s, other_bars)
}

/// A BAR of `size` at the first address from `next_free` aligned to its
/// size; moves `next_free` past it.
fn place_bar(next_free: &mut u64, size: u64) -> Range {
    let base = next_free.div_ceil(size) * size;
    *next_free = base + size;
    Range { base, size }
}

fn decode_edge_bar0(input: &mut Input) -> Range {
    let base = match input.pick_weighted(&EDGE_BASE_KINDS) {
        EdgeBaseKind::BelowTop => {
            let pages_below_top = 1 + input.below(MAX_PAGES_BELOW_TOP) as u64;
            0u64.wrapping_sub(pages_below_top * PAGE as u64)
        }
        EdgeBaseKind::PageAligned => page_holding(input.u64()),
        EdgeBaseKind::Unaligned => input.u64(),
    };
    let size = if input.bool() {
        input.pick(&EDGE_BAR0_SIZES)
    } else {
        input.u64()
    };
    Range { base, size }
}

fn decode_extra_bell_page(input: &mut Input, served: &[Range], bells_so_far: &[u64]) -> u64 {
    let kind = input.pick_weighted(&EXTRA_BELL_KINDS);
    let page = match kind {
        ExtraBellKind::PageOfAServedByte => decode_page_of_a_served_byte(input, served),
        ExtraBellKind::Duplicate => decode_one_of(input, bells_so_far),
        ExtraBellKind::TopPage => Some(page_holding(u64::MAX)),
        ExtraBellKind::Anywhere => None,
    };
    match page {
        Some(page) => page,
        None => page_holding(input.u64()),
    }
}

fn decode_one_of(input: &mut Input, pages: &[u64]) -> Option<u64> {
    if pages.is_empty() {
        return None;
    }
    Some(input.pick(pages))
}

fn decode_page_of_a_served_byte(input: &mut Input, served: &[Range]) -> Option<u64> {
    if served.is_empty() {
        return None;
    }
    let range = input.pick(served);
    let offset = input.u64() % range.size.max(1);
    Some(page_holding(range.base.wrapping_add(offset)))
}

/// The bell pages init_arch makes (E6): the notification page of every
/// page-aligned BAR 0 that holds it (worked out here, not by `bell_page`).
fn bell_pages_of(bar0s: &[Range]) -> Vec<u64> {
    let mut pages = Vec::new();
    for page in bar0s.iter().map(notification_page_of) {
        if page.is_a_bell {
            pages.push(page.start as u64);
        }
    }
    pages
}

fn fuzz_bell_pages(input: &mut Input) {
    let scenario = decode_bell_scenario(input);
    for &bar0 in scenario.bar0s.iter().chain(&scenario.edge_bar0s) {
        check_bell_page(bar0, bell_page(bar0));
    }
    let mut bell_pages = bell_pages_of(&scenario.bar0s);
    bell_pages.extend(&scenario.extra_bell_pages);
    let synchronous = without_bell_pages(&scenario.served, &bell_pages);
    check_without_bell_pages(&scenario.served, &bell_pages, &synchronous);
    check_bells_never_trapped(&scenario.served, &bell_pages);
}

fuzz_target!(|bytes| {
    let mut input = Input::new(bytes);
    match input.pick_weighted(&MODES) {
        Mode::TrapSet => fuzz_trap_set(&mut input),
        Mode::BellPages => fuzz_bell_pages(&mut input),
    }
});
