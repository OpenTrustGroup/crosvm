// SPDX-License-Identifier: BSD-3-Clause

// Copyright 2026 Open Trust Group. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! OTG: fuzzes `hypervisor::acrn_core::ioreq::decode_async`, the drainer's
//! decode of ACRN_IOCTL_ASYNC_IOREQS batches, over long batch streams
//! against design/acrn-spec-draft.md E16.4-8.
//!
//! Two sources of batches, interleaved:
//! - the HSM as the spec describes it (E16 protocol): guest bell writes go through a sideband slot
//!   whose `value` keeps the bytes above each write's size from earlier, wider writes (stale), are
//!   added at the head of `vm->async_ioreqs` and taken up to 8 at a time from the head; result k of
//!   a batch must be item k (E16.8: array order, no reversal; no order between writes is promised),
//!   and every write must come out exactly once or be dropped for its size, its end or its page;
//! - raw batches: any count (0..8 and out of range) and any items, with the items past `count`
//!   changed between two decodes to show they are never read.
//!
//! The oracle is written here from the spec; struct acrn_async_ioreqs
//! (count, items[8] of address, value, size) is the HSM's uapi type.
//!
//! The exactly-once ledger (E16.1's share of the decode) follows from the
//! per-item check, result k = item k, as long as this target's model of
//! the HSM queue and of the batches it builds is right: it is a check of
//! that model, and fails if the model drops or repeats a write across
//! batches. It is no evidence for E16.1 beyond E16.4-8; the TLA+ model
//! acrn_doorbell (ExactlyOnce) covers E16.1.

#![cfg(not(test))]
#![no_main]

use std::cell::RefCell;
use std::collections::BTreeSet;
use std::collections::VecDeque;

use crosvm_fuzz::acrn_input::stale_bytes;
use crosvm_fuzz::acrn_input::Input;
use crosvm_fuzz::fuzz_target;
use hypervisor::acrn_core::bindings::acrn_async_ioreq_item;
use hypervisor::acrn_core::bindings::acrn_async_ioreqs;
use hypervisor::acrn_core::ioreq::decode_async;
use hypervisor::acrn_core::ioreq::AsyncDrop;
use hypervisor::acrn_core::ioreq::AsyncWrite;
use hypervisor::acrn_core::ioreq::BatchCount;

/// acrn.h: ACRN_ASYNC_IOREQ_MAX.
const BATCH_CAPACITY: usize = 8;
const PAGE: u64 = 4096;
/// The sizes an item may have (E16.5).
const SPEC_ACCESS_SIZES: [u64; 4] = [1, 2, 4, 8];
/// The widest access, a u64: the bytes of `value`.
const MAX_ACCESS_SIZE: usize = 8;
/// Keeps one run short enough for libFuzzer's time limit.
const MAX_STEPS: usize = 20_000;
/// The sideband slots (14 and 15) that bell writes go through.
const SIDEBAND_SLOTS: usize = 2;

// The fuzzed virtio-pci devices: BAR 0s of four pages each, side by side
// in a PCI window above 4 GiB that the input moves in 64 KiB steps.
// crosvm's notification region is the page at BAR 0 + 0x3000 (spec E6.3).
const PCI_WINDOW_BASE: u64 = 0x1_0000_0000;
const PCI_WINDOW_STEP: u64 = 0x1_0000;
const BAR0_SIZE: u64 = 0x4000;
const NOTIFICATION_OFFSET: u64 = 0x3000;
const MAX_DEVICES: usize = 5;
/// The page at the top of the address space, where a write can run past
/// 2^64 - 1.
const TOP_PAGE: u64 = u64::MAX - (PAGE - 1);
/// crosvm's notify multiplier (spec E6.8): a dword register per queue.
const NOTIFY_MULTIPLIER: u64 = 4;
/// The queue registers a write aims at: the first 64 of a bell page.
const QUEUES_AIMED_AT: usize = 64;

/// (weight, size): guests write the 4-byte notify register most.
const LEGAL_SIZES: [(usize, u64); 4] = [(2, 4), (1, 2), (1, 1), (1, 8)];
/// Sizes E16.5 drops, including one whose low 32 bits are legal.
const ILLEGAL_SIZES: [u64; 6] = [0, 3, 5, 7, 16, 0x1_0000_0004];
/// How far the second decode moves the size of an item past count: 1..=7.
const MAX_SIZE_SHIFT: usize = 7;
/// Counts E16.4 refuses.
const OUT_OF_RANGE_COUNTS: [i32; 5] = [-1, i32::MIN, 9, 16, i32::MAX];

#[derive(Clone, Copy)]
enum StepKind {
    GuestWrite,
    Drain,
    RawBatch,
}

const STEP_KINDS: [(usize, StepKind); 3] = [
    (4, StepKind::GuestWrite),
    (2, StepKind::Drain),
    (2, StepKind::RawBatch),
];

#[derive(Clone, Copy)]
enum PlaceNearABell {
    EndOfPage,
    QueueNotify,
    NeighbourPage,
}

#[derive(Clone, Copy)]
enum AddressKind {
    NearABell(PlaceNearABell),
    Anywhere,
}

const ADDRESS_KINDS: [(usize, AddressKind); 4] = [
    (1, AddressKind::NearABell(PlaceNearABell::EndOfPage)),
    (5, AddressKind::NearABell(PlaceNearABell::QueueNotify)),
    (1, AddressKind::NearABell(PlaceNearABell::NeighbourPage)),
    (1, AddressKind::Anywhere),
];

#[derive(Clone, Copy)]
enum SizeKind {
    Arbitrary,
    Illegal,
    Legal,
}

const SIZE_KINDS: [(usize, SizeKind); 3] = [
    (1, SizeKind::Arbitrary),
    (1, SizeKind::Illegal),
    (14, SizeKind::Legal),
];

#[derive(Clone, Copy)]
enum CountKind {
    Arbitrary,
    OutOfRange,
    InRange,
}

const COUNT_KINDS: [(usize, CountKind); 3] = [
    (1, CountKind::Arbitrary),
    (1, CountKind::OutOfRange),
    (6, CountKind::InRange),
];

// ---- the scenario, decoded from the input ----

/// The registered bell pages, ascending and without duplicates.
struct BellPages(Vec<u64>);

impl BellPages {
    fn contains(&self, page: u64) -> bool {
        self.0.binary_search(&page).is_ok()
    }

    fn as_slice(&self) -> &[u64] {
        &self.0
    }
}

/// What is fixed for a whole run.
struct Setup {
    bell_pages: BellPages,
    /// What the sideband slots' value fields hold before the first write.
    stale_sideband_values: [u64; SIDEBAND_SLOTS],
}

/// A guest bell write, as nebula sees it.
#[derive(Clone, Copy)]
struct GuestWrite {
    address: u64,
    size: u64,
    sideband_slot: usize,
    value: u64,
}

/// One thing that happens.
enum Step {
    GuestWrite(GuestWrite),
    /// ACRN_IOCTL_ASYNC_IOREQS: up to 8 items from the queue's head; the
    /// array past count holds stale items made from the seed.
    Drain {
        stale_seed: u64,
    },
    RawBatch(Box<RawBatch>),
}

/// A batch with any count and any items; the second decode adds
/// `size_shifts[k]` (1..=7) to the size of each item k past count.
struct RawBatch {
    batch: acrn_async_ioreqs,
    size_shifts: [u64; BATCH_CAPACITY],
}

fn decode_setup(input: &mut Input) -> Setup {
    let mut bell_pages = BTreeSet::new();
    let pci_window = PCI_WINDOW_BASE + input.u16() as u64 * PCI_WINDOW_STEP;
    let device_count = input.below(MAX_DEVICES + 1);
    for device in 0..device_count as u64 {
        let bar0 = pci_window + device * BAR0_SIZE;
        bell_pages.insert(bar0 + NOTIFICATION_OFFSET);
    }
    if input.bool() {
        bell_pages.insert(decode_stray_bell_page(input));
    }
    Setup {
        bell_pages: BellPages(bell_pages.into_iter().collect()),
        stale_sideband_values: [input.u64(), input.u64()],
    }
}

/// A bell page outside the PCI window, e.g. at the top of the address
/// space.
fn decode_stray_bell_page(input: &mut Input) -> u64 {
    if input.bool() {
        TOP_PAGE
    } else {
        page_holding(input.u64())
    }
}

fn decode_step(input: &mut Input, bell_pages: &[u64]) -> Step {
    match input.pick_weighted(&STEP_KINDS) {
        StepKind::GuestWrite => Step::GuestWrite(decode_guest_write(input, bell_pages)),
        StepKind::Drain => Step::Drain {
            stale_seed: input.u64(),
        },
        StepKind::RawBatch => decode_raw_batch(input, bell_pages),
    }
}

fn decode_guest_write(input: &mut Input, bell_pages: &[u64]) -> GuestWrite {
    GuestWrite {
        address: decode_write_address(input, bell_pages),
        size: decode_access_size(input),
        sideband_slot: input.below(SIDEBAND_SLOTS),
        value: input.u64(),
    }
}

/// A bell write's address: mostly a queue notify register, also the
/// last bytes of a bell page, the pages around one, or anywhere.
fn decode_write_address(input: &mut Input, bell_pages: &[u64]) -> u64 {
    let kind = input.pick_weighted(&ADDRESS_KINDS);
    let AddressKind::NearABell(place) = kind else {
        return input.u64();
    };
    if bell_pages.is_empty() {
        return input.u64();
    }
    let bell_page = input.pick(bell_pages);
    address_near_a_bell(input, place, bell_page)
}

fn address_near_a_bell(input: &mut Input, place: PlaceNearABell, bell_page: u64) -> u64 {
    match place {
        PlaceNearABell::EndOfPage => address_near_end_of_page(input, bell_page),
        PlaceNearABell::QueueNotify => queue_notify_register(input, bell_page),
        PlaceNearABell::NeighbourPage => address_in_a_neighbour_page(input, bell_page),
    }
}

/// One of the last 8 bytes of `bell_page`: a wide write there runs past
/// the page, or past 2^64 - 1 on the top page.
fn address_near_end_of_page(input: &mut Input, bell_page: u64) -> u64 {
    let last_byte_of_page = bell_page + (PAGE - 1);
    let back = input.below(MAX_ACCESS_SIZE) as u64; // 0..=7
    last_byte_of_page - back
}

fn queue_notify_register(input: &mut Input, bell_page: u64) -> u64 {
    let queue = input.below(QUEUES_AIMED_AT) as u64;
    bell_page + queue * NOTIFY_MULTIPLIER
}

/// An address in the page below or above `bell_page` (wrapping around
/// the ends of the address space).
fn address_in_a_neighbour_page(input: &mut Input, bell_page: u64) -> u64 {
    let below = input.bool();
    let distance = input.below(PAGE as usize) as u64; // 0..=4095
    if below {
        let last_byte_below = bell_page.wrapping_sub(1);
        last_byte_below.wrapping_sub(distance)
    } else {
        let next_page = bell_page.wrapping_add(PAGE);
        next_page.wrapping_add(distance)
    }
}

fn decode_access_size(input: &mut Input) -> u64 {
    match input.pick_weighted(&SIZE_KINDS) {
        SizeKind::Arbitrary => input.u64(),
        SizeKind::Illegal => input.pick(&ILLEGAL_SIZES),
        SizeKind::Legal => input.pick_weighted(&LEGAL_SIZES),
    }
}

fn decode_raw_batch(input: &mut Input, bell_pages: &[u64]) -> Step {
    let mut batch = acrn_async_ioreqs {
        count: decode_raw_count(input),
        ..Default::default()
    };
    for item in batch.items.iter_mut() {
        *item = decode_raw_item(input, bell_pages);
    }
    let size_shifts = std::array::from_fn(|_| 1 + input.below(MAX_SIZE_SHIFT) as u64);
    Step::RawBatch(Box::new(RawBatch { batch, size_shifts }))
}

fn decode_raw_count(input: &mut Input) -> i32 {
    match input.pick_weighted(&COUNT_KINDS) {
        CountKind::Arbitrary => input.u32() as i32,
        CountKind::OutOfRange => input.pick(&OUT_OF_RANGE_COUNTS),
        CountKind::InRange => input.below(BATCH_CAPACITY + 1) as i32,
    }
}

fn decode_raw_item(input: &mut Input, bell_pages: &[u64]) -> acrn_async_ioreq_item {
    let address = decode_raw_address(input, bell_pages);
    let value = input.u64();
    let size = if input.bool() {
        input.pick(&SPEC_ACCESS_SIZES)
    } else {
        input.u64()
    };
    acrn_async_ioreq_item {
        address,
        value,
        size,
    }
}

fn decode_raw_address(input: &mut Input, bell_pages: &[u64]) -> u64 {
    let on_a_bell_page = !bell_pages.is_empty() && input.bool();
    if !on_a_bell_page {
        return input.u64();
    }
    let bell_page = input.pick(bell_pages);
    let offset = input.below(PAGE as usize) as u64; // 0..=4095
    bell_page + offset
}

/// The array of a batch past `taken`: items an earlier batch left there.
fn stale_items(seed: u64) -> [acrn_async_ioreq_item; BATCH_CAPACITY] {
    const ITEM_BYTES: usize = std::mem::size_of::<acrn_async_ioreq_item>();
    let bytes = stale_bytes(seed, BATCH_CAPACITY * ITEM_BYTES);
    let mut words = bytes
        .chunks_exact(std::mem::size_of::<u64>())
        .map(|word| u64::from_le_bytes(word.try_into().unwrap()));
    let mut next_word = || words.next().unwrap();
    std::array::from_fn(|_| acrn_async_ioreq_item {
        address: next_word(),
        value: next_word(),
        size: next_word(),
    })
}

// ---- the oracle: what the spec says one item becomes (E16.5-6) ----

#[derive(Debug, PartialEq, Eq)]
enum Expected {
    Write {
        address: u64,
        size: usize,
        data: [u8; MAX_ACCESS_SIZE],
    },
    /// Size not 1, 2, 4 or 8, or last byte past 2^64 - 1.
    BadAccess,
    /// Not inside a registered bell page.
    NotABell,
    /// Both reasons hold; either drop reason is acceptable (E16.6a).
    BadAccessNotABell,
}

fn page_holding(address: u64) -> u64 {
    address / PAGE * PAGE
}

fn is_bad_access(item: &acrn_async_ioreq_item) -> bool {
    if !SPEC_ACCESS_SIZES.contains(&item.size) {
        return true;
    }
    let last_byte = item.address as u128 + item.size as u128 - 1;
    last_byte > u64::MAX as u128
}

/// The low `size` bytes of `value`, little-endian; zeros above.
fn low_bytes(value: u64, size: usize) -> [u8; MAX_ACCESS_SIZE] {
    let mut data = [0u8; MAX_ACCESS_SIZE];
    data[..size].copy_from_slice(&value.to_le_bytes()[..size]);
    data
}

fn expected(item: &acrn_async_ioreq_item, bell_pages: &BellPages) -> Expected {
    let bad_access = is_bad_access(item);
    let on_a_bell = bell_pages.contains(page_holding(item.address));
    match (bad_access, on_a_bell) {
        (true, true) => Expected::BadAccess,
        (true, false) => Expected::BadAccessNotABell,
        (false, false) => Expected::NotABell,
        (false, true) => {
            let size = item.size as usize;
            let data = low_bytes(item.value, size);
            Expected::Write {
                address: item.address,
                size,
                data,
            }
        }
    }
}

/// Result `index` against item `index` (E16.8: array order): a result
/// that belongs to another item fails here.
fn check_item(
    index: usize,
    got: &Result<AsyncWrite, AsyncDrop>,
    item: &acrn_async_ioreq_item,
    bell_pages: &BellPages,
) {
    let want = expected(item, bell_pages);
    match (got, &want) {
        (
            Ok(write),
            Expected::Write {
                address,
                size,
                data,
            },
        ) => {
            assert_eq!(
                (write.address, write.size, write.data),
                (*address, *size, *data),
                "E16.8/E16.5/7 result {index}, write of {item:?}"
            );
        }
        (
            Err(AsyncDrop::Access { address, size }),
            Expected::BadAccess | Expected::BadAccessNotABell,
        ) => {
            assert_eq!(
                (*address, *size),
                (item.address, item.size),
                "E16.8/E16.5 result {index}: the drop names its item"
            );
        }
        (
            Err(AsyncDrop::NotABell { address }),
            Expected::NotABell | Expected::BadAccessNotABell,
        ) => {
            assert_eq!(
                *address, item.address,
                "E16.8/E16.6 result {index}: the drop names its item"
            );
        }
        _ => panic!("E16.8/E16.5/6 result {index}, {item:?}: got {got:?}, spec says {want:?}"),
    }
}

fn is_valid_count(count: i32) -> bool {
    (0..=BATCH_CAPACITY as i32).contains(&count)
}

/// E16.6: every page asked about holds an item within the count (an item
/// past the count is never looked at, E16.4).
fn check_pages_asked(pages_asked: &[u64], items: &[acrn_async_ioreq_item]) {
    let item_pages: BTreeSet<u64> = items
        .iter()
        .map(|item| page_holding(item.address))
        .collect();
    for page in pages_asked {
        assert!(
            item_pages.contains(page),
            "E16.4/6 asked about page {page:#x}, no item of the count is there"
        );
    }
}

/// Decodes `batch` and checks it against the spec; returns its results,
/// result k for item k.
fn decode_and_check(
    batch: &acrn_async_ioreqs,
    bell_pages: &BellPages,
) -> Vec<Result<AsyncWrite, AsyncDrop>> {
    let pages_asked = RefCell::new(Vec::new());
    let decoded = decode_async(batch, |page| {
        pages_asked.borrow_mut().push(page);
        bell_pages.contains(page)
    });
    let count = batch.count;
    if !is_valid_count(count) {
        assert_eq!(decoded, Err(BatchCount(count)), "E16.4 count {count}");
        assert!(
            pages_asked.borrow().is_empty(),
            "E16.4 page asked in a refused batch"
        );
        return Vec::new();
    }
    let decoded = decoded.unwrap_or_else(|e| panic!("E16.4 count {count} refused: {e:?}"));
    let items = &batch.items[..count as usize];
    let results = decoded.as_slice();
    assert_eq!(results.len(), items.len(), "E16.4 one result per item");
    check_pages_asked(&pages_asked.borrow(), items);
    // E16.8: result k is item k, in the batch's array order.
    for (index, (result, item)) in results.iter().zip(items).enumerate() {
        check_item(index, result, item, bell_pages);
    }
    results.to_vec()
}

/// E16.4: the items past count are never read: with all of them changed,
/// the decode is the same (the whole result, hidden entries included).
fn check_items_past_count_unread(
    batch: &acrn_async_ioreqs,
    size_shifts: &[u64; BATCH_CAPACITY],
    bell_pages: &BellPages,
    first_results: &[Result<AsyncWrite, AsyncDrop>],
) {
    let has_items_past_count = (0..BATCH_CAPACITY as i32).contains(&batch.count);
    if !has_items_past_count {
        return;
    }
    let mut changed = *batch;
    let first_past_count = batch.count as usize;
    let items_and_shifts = changed.items.iter_mut().zip(size_shifts);
    for (item, shift) in items_and_shifts.skip(first_past_count) {
        item.address = !item.address;
        item.value = !item.value;
        item.size = item.size.wrapping_add(*shift);
    }
    let is_bell_page = |page| bell_pages.contains(page);
    assert_eq!(
        decode_async(batch, is_bell_page),
        decode_async(&changed, is_bell_page),
        "E16.4 an item past count was read"
    );
    assert_eq!(first_results, decode_and_check(&changed, bell_pages));
}

// ---- the HSM model and the exactly-once ledger (E16 protocol, E16.1) ----

/// A guest bell write as it leaves the sideband slot; `seq` numbers
/// writes in the order the guest made them, for the ledger only.
#[derive(Clone, Copy, Debug)]
struct Sent {
    item: acrn_async_ioreq_item,
    seq: u64,
}

struct Hsm {
    /// The sideband slots' value fields: a write leaves the bytes above
    /// its size as an earlier write left them.
    sideband_values: [u64; SIDEBAND_SLOTS],
    /// vm->async_ioreqs, head at the front.
    queue: VecDeque<Sent>,
    next_seq: u64,
}

impl Hsm {
    fn new(stale_sideband_values: [u64; SIDEBAND_SLOTS]) -> Self {
        Hsm {
            sideband_values: stale_sideband_values,
            queue: VecDeque::new(),
            next_seq: 0,
        }
    }

    /// nebula copies the write's low `size` bytes into its sideband slot's
    /// value (vhm_device.cc:546); the HSM adds the item at the head of the
    /// queue (ioreq.c:531).
    fn post(&mut self, write: &GuestWrite) -> Sent {
        let copied = (write.size as usize).min(MAX_ACCESS_SIZE);
        let slot_value = &mut self.sideband_values[write.sideband_slot];
        let mut value_bytes = slot_value.to_le_bytes();
        value_bytes[..copied].copy_from_slice(&write.value.to_le_bytes()[..copied]);
        *slot_value = u64::from_le_bytes(value_bytes);
        let item = acrn_async_ioreq_item {
            address: write.address,
            value: *slot_value,
            size: write.size,
        };
        let sent = Sent {
            item,
            seq: self.next_seq,
        };
        self.next_seq += 1;
        self.queue.push_front(sent);
        sent
    }

    /// ACRN_IOCTL_ASYNC_IOREQS: up to 8 items from the head of the queue
    /// (ioreq.c:714-722).
    fn take_batch(&mut self) -> Vec<Sent> {
        let taken = self.queue.len().min(BATCH_CAPACITY);
        self.queue.drain(..taken).collect()
    }
}

/// The writes the spec says must reach a device (E16.1), by `seq`.
#[derive(Default)]
struct Ledger {
    owed: BTreeSet<u64>,
    delivered: BTreeSet<u64>,
}

impl Ledger {
    fn record_sent(&mut self, sent: &Sent, bell_pages: &BellPages) {
        if matches!(expected(&sent.item, bell_pages), Expected::Write { .. }) {
            self.owed.insert(sent.seq);
        }
    }

    fn record_delivery(&mut self, seq: u64) {
        assert!(
            self.owed.contains(&seq),
            "E16.1 write {seq} delivered, spec says drop"
        );
        assert!(
            self.delivered.insert(seq),
            "E16.1 write {seq} delivered twice"
        );
    }

    /// Every owed write came out exactly once or is still queued.
    fn check_exactly_once(&self, queue: &VecDeque<Sent>) {
        let queued: BTreeSet<u64> = queue
            .iter()
            .map(|sent| sent.seq)
            .filter(|seq| self.owed.contains(seq))
            .collect();
        let accounted: BTreeSet<u64> = self.delivered.union(&queued).copied().collect();
        assert_eq!(accounted, self.owed, "E16.1 lost or duplicated");
    }
}

/// A batch of `taken` items, the rest of its array stale.
fn batch_of(taken: &[Sent], stale_seed: u64) -> acrn_async_ioreqs {
    let mut batch = acrn_async_ioreqs {
        count: taken.len() as i32,
        items: stale_items(stale_seed),
    };
    for (item, sent) in batch.items.iter_mut().zip(taken) {
        *item = sent.item;
    }
    batch
}

fn drain(hsm: &mut Hsm, ledger: &mut Ledger, bell_pages: &BellPages, stale_seed: u64) {
    let taken = hsm.take_batch();
    let batch = batch_of(&taken, stale_seed);
    let results = decode_and_check(&batch, bell_pages);
    for (sent, result) in taken.iter().zip(&results) {
        if result.is_ok() {
            ledger.record_delivery(sent.seq);
        }
    }
}

/// The steps of the input, decoded before any is run (decoding reads no
/// model state).
fn decode_steps(input: &mut Input, bell_pages: &BellPages) -> Vec<Step> {
    let mut steps = Vec::new();
    while !input.is_empty() && steps.len() < MAX_STEPS {
        steps.push(decode_step(input, bell_pages.as_slice()));
    }
    steps
}

fuzz_target!(|bytes| {
    let mut input = Input::new(bytes);
    let setup = decode_setup(&mut input);
    let bell_pages = &setup.bell_pages;
    let steps = decode_steps(&mut input, bell_pages);
    let mut hsm = Hsm::new(setup.stale_sideband_values);
    let mut ledger = Ledger::default();
    for step in steps {
        match step {
            Step::GuestWrite(write) => {
                let sent = hsm.post(&write);
                ledger.record_sent(&sent, bell_pages);
            }
            Step::Drain { stale_seed } => drain(&mut hsm, &mut ledger, bell_pages, stale_seed),
            Step::RawBatch(raw) => {
                let results = decode_and_check(&raw.batch, bell_pages);
                check_items_past_count_unread(&raw.batch, &raw.size_shifts, bell_pages, &results);
            }
        }
    }
    ledger.check_exactly_once(&hsm.queue);
});
