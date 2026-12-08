// SPDX-License-Identifier: BSD-3-Clause

// Copyright 2026 Open Trust Group. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! OTG: fuzzes the synchronous ioreq path of acrn (hypervisor::acrn_core::
//! ioreq: `scan`, `serve`, `decode_mmio`, `complete`, `notify_vcpu`) over
//! long sequences on one 4 KiB slot page, against design/acrn-spec-draft.md
//! E2, E3, E4.1-3/5 and E5.2-5.
//!
//! The input is a seed for the page's stale contents, `num_vcpus`, the
//! busy-table length, then a sequence of steps: nebula posting a request,
//! the HSM or a stale writer changing any bytes, a scan, a vCPU server
//! answering one handed slot through a device that fills some of the read
//! buffer and succeeds or fails, and `complete` on any answer.
//!
//! Oracles are written here from the spec and the HSM's header
//! (linux-6.6/drivers/virt/grt/include/uapi/acrn.h, struct acrn_io_request
//! and struct acrn_mmio_request), with literal offsets and own
//! little-endian reads, never with the crate's constants or helpers.

#![cfg(not(test))]
#![no_main]

use crosvm_fuzz::acrn_input::stale_bytes;
use crosvm_fuzz::acrn_input::Input;
use crosvm_fuzz::fuzz_target;
use hypervisor::acrn_core::ioreq::complete;
use hypervisor::acrn_core::ioreq::decode_mmio;
use hypervisor::acrn_core::ioreq::notify_vcpu;
use hypervisor::acrn_core::ioreq::scan;
use hypervisor::acrn_core::ioreq::serve;
use hypervisor::acrn_core::ioreq::Answer;
use hypervisor::acrn_core::ioreq::MmioRequest;
use hypervisor::acrn_core::ioreq::SlotWrites;
use hypervisor::IoOperation;
use hypervisor::IoParams;

// acrn.h: struct acrn_io_request is 256 bytes, aligned(256), and
// ACRN_IO_REQUEST_MAX = 16 of them fill struct acrn_io_request_buffer
// (4096 bytes). Field offsets: u32 type @0, u32 completion_polling @4,
// u32 status @8, u32 reserved0[13] @12..64, union reqs @64..128 (the
// largest member is __u64 data[8]); struct acrn_mmio_request in it: u32
// direction @64, u32 reserved @68, u64 address @72, u64 size @80, u64
// value @88; then u32 reserved1 @128, u32 kernel_handled @132, u32
// processed @136.
const SLOT_SIZE: usize = 256;
const SLOT_COUNT: usize = 16;
const PAGE_SIZE: usize = SLOT_SIZE * SLOT_COUNT;
const OFFSET_TYPE: usize = 0;
const OFFSET_STATUS: usize = 8;
const OFFSET_DIRECTION: usize = 64;
const OFFSET_ADDRESS: usize = 72;
const OFFSET_SIZE: usize = 80;
const OFFSET_VALUE: usize = 88;
const OFFSET_PROCESSED: usize = 136;
// acrn.h: ACRN_IOREQ_TYPE_MMIO 1, ACRN_IOREQ_DIR_READ 0 / _WRITE 1,
// ACRN_IOREQ_STATE_COMPLETE 1 / _PROCESSING 2.
const TYPE_MMIO: u32 = 1;
const DIRECTION_READ: u32 = 0;
const DIRECTION_WRITE: u32 = 1;
const STATE_COMPLETE: u32 = 1;
const STATE_PROCESSING: u32 = 2;
// Spec E3.4: the error status is ZX_ERR_NOT_FOUND (-25); never
// ZX_ERR_PCI_BAR_REALLOC (-100) or ZX_ERR_STOP (-60).
const ZX_OK: i32 = 0;
const ERROR_STATUS: i32 = -25;
const ZX_ERR_PCI_BAR_REALLOC: i32 = -100;
const ZX_ERR_STOP: i32 = -60;
// Spec E1.4, decision N1: at most 12 vCPU slots (12..15 are sideband).
const VCPU_SLOTS: usize = 12;
/// The sizes a request may have (E2.4).
const SPEC_ACCESS_SIZES: [u64; 4] = [1, 2, 4, 8];
/// The widest access, a u64: the bytes of `value`.
const MAX_ACCESS_SIZE: usize = 8;
/// Keeps one run short enough for libFuzzer's time limit.
const MAX_STEPS: usize = 10_000;
/// The most bytes one stale writer changes at once (0..=23).
const SCRIBBLE_LIMIT: usize = 24;
/// The largest answer size `complete` is tried with besides any (0..=11).
const SMALL_ANSWER_SIZES: usize = 12;
/// Sizes E2.4 refuses, including ones whose low 32 bits are legal.
const ILLEGAL_SIZES: [u64; 10] = [0, 3, 5, 6, 7, 9, 16, 0x1_0000_0004, 0x1_0000_0001, u64::MAX];
/// How far below 2^64 - 1 a request near the top may start (0..=15).
const NEAR_TOP: usize = 16;
const PAGE: u64 = 4096;

// How rare each case is: "one in N".
/// A post whose type is anything (E2.3), or whose processed state is.
const ARBITRARY_TYPE_ONE_IN: usize = 8;
const ARBITRARY_PROCESSED_ONE_IN: usize = 8;
/// A device whose access fails (E3.8).
const FAILING_DEVICE_ONE_IN: usize = 4;

#[derive(Clone, Copy)]
enum StepKind {
    Post,
    Scribble,
    Scan,
    Serve,
    CompleteAnyAnswer,
}

const STEP_KINDS: [(usize, StepKind); 5] = [
    (2, StepKind::Post),
    (1, StepKind::Scribble),
    (2, StepKind::Scan),
    (2, StepKind::Serve),
    (1, StepKind::CompleteAnyAnswer),
];

#[derive(Clone, Copy)]
enum DirectionKind {
    Arbitrary,
    Read,
    Write,
}

const DIRECTION_KINDS: [(usize, DirectionKind); 3] = [
    (1, DirectionKind::Arbitrary),
    (4, DirectionKind::Read),
    (3, DirectionKind::Write),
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
enum AddressKind {
    NearTop,
    NearEndOfPage,
    Anywhere,
}

const ADDRESS_KINDS: [(usize, AddressKind); 3] = [
    (1, AddressKind::NearTop),
    (1, AddressKind::NearEndOfPage),
    (6, AddressKind::Anywhere),
];

#[derive(Clone, Copy)]
enum AnswerKind {
    Read,
    Write,
    Unsupported,
}

const ANSWER_KINDS: [(usize, AnswerKind); 3] = [
    (1, AnswerKind::Read),
    (1, AnswerKind::Write),
    (1, AnswerKind::Unsupported),
];

// ---- little-endian fields of the page ----

const U32_BYTES: usize = std::mem::size_of::<u32>();
const U64_BYTES: usize = std::mem::size_of::<u64>();

fn read_u32(bytes: &[u8], offset: usize) -> u32 {
    u32::from_le_bytes(bytes[offset..offset + U32_BYTES].try_into().unwrap())
}

fn read_u64(bytes: &[u8], offset: usize) -> u64 {
    u64::from_le_bytes(bytes[offset..offset + U64_BYTES].try_into().unwrap())
}

fn write_u32(bytes: &mut [u8], offset: usize, value: u32) {
    bytes[offset..offset + U32_BYTES].copy_from_slice(&value.to_le_bytes());
}

fn write_u64(bytes: &mut [u8], offset: usize, value: u64) {
    bytes[offset..offset + U64_BYTES].copy_from_slice(&value.to_le_bytes());
}

// ---- the oracle: what a slot asks for (E2.3-8) ----

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Expected {
    Read {
        address: u64,
        size: usize,
    },
    Write {
        address: u64,
        size: usize,
        data: [u8; MAX_ACCESS_SIZE],
    },
    Unsupported,
}

fn runs_past_top(address: u64, size: u64) -> bool {
    let last_byte = address as u128 + size as u128 - 1;
    last_byte > u64::MAX as u128
}

fn expected_request(slot: &[u8]) -> Expected {
    // E2.3: type != 1 -> Unsupported.
    if read_u32(slot, OFFSET_TYPE) != TYPE_MMIO {
        return Expected::Unsupported;
    }
    // E2.5: direction 0 read, 1 write, else Unsupported.
    let direction = read_u32(slot, OFFSET_DIRECTION);
    if direction != DIRECTION_READ && direction != DIRECTION_WRITE {
        return Expected::Unsupported;
    }
    // E2.4: size compared as the full u64.
    let size = read_u64(slot, OFFSET_SIZE);
    if !SPEC_ACCESS_SIZES.contains(&size) {
        return Expected::Unsupported;
    }
    // E2.8: the last byte must not lie past 2^64 - 1.
    let address = read_u64(slot, OFFSET_ADDRESS);
    if runs_past_top(address, size) {
        return Expected::Unsupported;
    }
    let size = size as usize;
    if direction == DIRECTION_READ {
        return Expected::Read { address, size };
    }
    // E2.7: the low `size` bytes of value, little-endian; zeros above.
    let mut data = [0u8; MAX_ACCESS_SIZE];
    data[..size].copy_from_slice(&slot[OFFSET_VALUE..OFFSET_VALUE + size]);
    Expected::Write {
        address,
        size,
        data,
    }
}

fn check_decoded(got: &MmioRequest, want: &Expected) {
    match (got, want) {
        (
            MmioRequest::Read { address, size },
            Expected::Read {
                address: expected_address,
                size: expected_size,
            },
        ) => {
            let fields = (*address, *size);
            assert_eq!(
                fields,
                (*expected_address, *expected_size),
                "E2.6 read fields"
            );
        }
        (
            MmioRequest::Write {
                address,
                data,
                size,
            },
            Expected::Write {
                address: expected_address,
                size: expected_size,
                data: expected_data,
            },
        ) => {
            let fields = (*address, *size);
            assert_eq!(
                fields,
                (*expected_address, *expected_size),
                "E2.6 write fields"
            );
            assert_eq!(data, expected_data, "E2.7 write data, zero above size");
        }
        (MmioRequest::Unsupported(_), Expected::Unsupported) => {}
        _ => panic!("E2 decode: got {got:?}, spec says {want:?}"),
    }
}

/// E3.2: applies `writes` to the slot at `slot_base` of `page`; no write
/// may reach past the slot.
fn apply_slot_writes(page: &mut [u8], slot_base: usize, writes: &SlotWrites) {
    writes.for_each(|offset, bytes| {
        let end = offset + bytes.len();
        assert!(
            end <= SLOT_SIZE,
            "E3.2 write {offset}+{} past the slot",
            bytes.len()
        );
        page[slot_base + offset..slot_base + end].copy_from_slice(bytes);
    });
}

/// E3.3, E3.5: what a completion leaves in the slot: `status` always,
/// and for a read `value` = the bytes read, zeros above (E3.6/7: a write
/// or unsupported leaves value alone).
fn expected_after_completion(
    before: &[u8],
    slot_base: usize,
    status: i32,
    read_value: Option<[u8; MAX_ACCESS_SIZE]>,
) -> Vec<u8> {
    let mut expected = before.to_vec();
    write_u32(&mut expected, slot_base + OFFSET_STATUS, status as u32);
    if let Some(value) = read_value {
        let value_field = slot_base + OFFSET_VALUE..slot_base + OFFSET_VALUE + MAX_ACCESS_SIZE;
        expected[value_field].copy_from_slice(&value);
    }
    expected
}

// ---- the scenario, decoded from the input ----

/// nebula posting a trapped access: the guest controls address, size,
/// direction and write data; type and processed come from nebula/HSM.
struct Post {
    slot: usize,
    request_type: u32,
    direction: u32,
    size: u64,
    address: u64,
    value: u64,
    processed: u32,
}

/// A device on the bus: it fills `fill_len % (size + 1)` bytes of a read
/// with `fill_data`, then succeeds or fails.
struct Device {
    succeeds: bool,
    fill_len: usize,
    fill_data: [u8; MAX_ACCESS_SIZE],
}

/// One thing that happens.
enum Step {
    Post(Post),
    /// The HSM, nebula or anything stale changes any bytes of any slot
    /// (status, processed, reserved, the union).
    Scribble {
        offset: usize,
        bytes: Vec<u8>,
    },
    Scan,
    /// A vCPU server answers one handed slot: `slot_choice` picks it among
    /// the handed ones.
    Serve {
        slot_choice: usize,
        device: Device,
    },
    CompleteAnyAnswer {
        answer: Answer,
        stale_seed: u64,
    },
}

fn decode_step(input: &mut Input) -> Step {
    match input.pick_weighted(&STEP_KINDS) {
        StepKind::Post => Step::Post(decode_post(input)),
        StepKind::Scribble => decode_scribble(input),
        StepKind::Scan => Step::Scan,
        StepKind::Serve => Step::Serve {
            slot_choice: input.u8() as usize,
            device: decode_device(input),
        },
        StepKind::CompleteAnyAnswer => Step::CompleteAnyAnswer {
            answer: decode_answer(input),
            stale_seed: input.u64(),
        },
    }
}

fn decode_post(input: &mut Input) -> Post {
    let slot = input.below(SLOT_COUNT);
    let request_type = if input.one_in(ARBITRARY_TYPE_ONE_IN) {
        input.u32()
    } else {
        TYPE_MMIO
    };
    let direction = match input.pick_weighted(&DIRECTION_KINDS) {
        DirectionKind::Arbitrary => input.u32(),
        DirectionKind::Read => DIRECTION_READ,
        DirectionKind::Write => DIRECTION_WRITE,
    };
    let size = match input.pick_weighted(&SIZE_KINDS) {
        SizeKind::Arbitrary => input.u64(),
        SizeKind::Illegal => input.pick(&ILLEGAL_SIZES),
        SizeKind::Legal => input.pick(&SPEC_ACCESS_SIZES),
    };
    let address = decode_address(input);
    let value = input.u64();
    let processed = if input.one_in(ARBITRARY_PROCESSED_ONE_IN) {
        input.u32()
    } else {
        STATE_PROCESSING
    };
    Post {
        slot,
        request_type,
        direction,
        size,
        address,
        value,
        processed,
    }
}

fn decode_address(input: &mut Input) -> u64 {
    match input.pick_weighted(&ADDRESS_KINDS) {
        AddressKind::NearTop => u64::MAX - input.below(NEAR_TOP) as u64,
        AddressKind::NearEndOfPage => {
            let page = input.u64() / PAGE * PAGE;
            let last_byte_of_page = page + (PAGE - 1);
            let back = input.below(MAX_ACCESS_SIZE) as u64; // 0..=7
            last_byte_of_page - back
        }
        AddressKind::Anywhere => input.u64(),
    }
}

fn decode_scribble(input: &mut Input) -> Step {
    let offset = input.below(PAGE_SIZE);
    let len = input.below(SCRIBBLE_LIMIT).min(PAGE_SIZE - offset);
    Step::Scribble {
        offset,
        bytes: input.slice(len).to_vec(),
    }
}

fn decode_device(input: &mut Input) -> Device {
    let succeeds = !input.one_in(FAILING_DEVICE_ONE_IN);
    let fill_len = input.u8() as usize;
    let fill_data = input.u64().to_le_bytes();
    Device {
        succeeds,
        fill_len,
        fill_data,
    }
}

/// Any answer, including read sizes no decode gives.
fn decode_answer(input: &mut Input) -> Answer {
    match input.pick_weighted(&ANSWER_KINDS) {
        AnswerKind::Read => {
            let size = if input.bool() {
                input.below(SMALL_ANSWER_SIZES)
            } else {
                input.u64() as usize
            };
            Answer::Read {
                size,
                data: input.u64().to_le_bytes(),
                ok: input.bool(),
            }
        }
        AnswerKind::Write => Answer::Write { ok: input.bool() },
        AnswerKind::Unsupported => Answer::Unsupported,
    }
}

// ---- running the scenario against the model ----

/// The slot page and crosvm's busy table.
struct Model {
    page: Vec<u8>,
    num_vcpus: usize,
    busy: Vec<bool>,
}

impl Model {
    fn post(&mut self, post: &Post) {
        let slot_base = post.slot * SLOT_SIZE;
        let slot = &mut self.page[slot_base..slot_base + SLOT_SIZE];
        write_u32(slot, OFFSET_TYPE, post.request_type);
        write_u32(slot, OFFSET_DIRECTION, post.direction);
        write_u64(slot, OFFSET_ADDRESS, post.address);
        write_u64(slot, OFFSET_SIZE, post.size);
        // nebula copies only access_size bytes of a write: the bytes above
        // stay as they were (stale).
        let copied = post.size.min(MAX_ACCESS_SIZE as u64) as usize;
        let value_bytes = post.value.to_le_bytes();
        slot[OFFSET_VALUE..OFFSET_VALUE + copied].copy_from_slice(&value_bytes[..copied]);
        write_u32(slot, OFFSET_PROCESSED, post.processed);
    }

    fn scribble(&mut self, offset: usize, bytes: &[u8]) {
        self.page[offset..offset + bytes.len()].copy_from_slice(bytes);
    }

    fn processed(&self, slot: usize) -> u32 {
        read_u32(&self.page, slot * SLOT_SIZE + OFFSET_PROCESSED)
    }

    /// The slots a scan may look at: below num_vcpus, the 12 vCPU slots
    /// and the busy table's length.
    fn scannable_slots(&self) -> usize {
        self.num_vcpus.min(VCPU_SLOTS).min(self.busy.len())
    }

    // E4.1-3, 5: the scan hands slot i iff i < num_vcpus, i < 12, i <
    // busy.len(), !busy[i] and processed(i) == 2; it reads processed only
    // of such vCPU slots (never a slot >= num_vcpus, never 12..15).
    fn scan(&mut self) {
        let mut slots_read = Vec::new();
        let hand = scan(self.num_vcpus, &self.busy, |slot| {
            slots_read.push(slot);
            assert!(
                slot < SLOT_COUNT,
                "E4.1 processed read of slot {slot} past the page"
            );
            self.processed(slot)
        });
        let limit = self.scannable_slots();
        for &slot in &slots_read {
            assert!(
                slot < limit,
                "E4.1/E4.5 slot {slot} read (num_vcpus {}, busy {})",
                self.num_vcpus,
                self.busy.len()
            );
        }
        let ready = |slot: usize| !self.busy[slot] && self.processed(slot) == STATE_PROCESSING;
        let expected_hand = (0..limit)
            .filter(|&slot| ready(slot))
            .fold(0u16, |bits, slot| bits | 1 << slot);
        assert_eq!(hand, expected_hand, "E4.1-3 hand-out bitmap");
        for slot in (0..limit).filter(|&slot| hand & (1 << slot) != 0) {
            self.busy[slot] = true;
        }
    }

    fn handed_slots(&self) -> Vec<usize> {
        (0..self.busy.len().min(VCPU_SLOTS))
            .filter(|&slot| self.busy[slot])
            .collect()
    }

    /// The handed slot `slot_choice` picks, if any slot is handed.
    fn pick_handed_slot(&self, slot_choice: usize) -> Option<usize> {
        let handed = self.handed_slots();
        if handed.is_empty() {
            return None;
        }
        Some(handed[slot_choice % handed.len()])
    }

    fn slot_bytes(&self, slot: usize) -> [u8; SLOT_SIZE] {
        let slot_base = slot * SLOT_SIZE;
        let mut slot_bytes = [0u8; SLOT_SIZE];
        slot_bytes.copy_from_slice(&self.page[slot_base..slot_base + SLOT_SIZE]);
        slot_bytes
    }

    // E5.2-5 + E3: a vCPU server answers its handed slot.
    fn serve(&mut self, slot_choice: usize, device: &Device) {
        let Some(slot) = self.pick_handed_slot(slot_choice) else {
            return;
        };
        let slot_bytes = self.slot_bytes(slot);
        let want = expected_request(&slot_bytes);
        check_decoded(&decode_mmio(&slot_bytes), &want);
        let served = serve_through_fake_bus(&slot_bytes, &want, device);
        self.check_completion(slot, &served, &want);
        self.finish(slot);
    }

    /// E3.2-3, E3.5-8: the completion `serve` returned, applied to the
    /// page, changes the status, and for a read the value, and nothing
    /// else.
    fn check_completion(&mut self, slot: usize, served: &Served, want: &Expected) {
        let slot_base = slot * SLOT_SIZE;
        let before = self.page.clone();
        apply_slot_writes(&mut self.page, slot_base, &served.writes);
        let read_value = matches!(want, Expected::Read { .. }).then_some(served.read_value);
        let expected_page =
            expected_after_completion(&before, slot_base, served.status, read_value);
        check_page(&self.page, &expected_page, served.status, want);
    }

    /// E5.7: the device model then stores processed = COMPLETE; E5.5: the
    /// NOTIFY names its own slot, below num_vcpus <= 12.
    fn finish(&mut self, slot: usize) {
        write_u32(
            &mut self.page,
            slot * SLOT_SIZE + OFFSET_PROCESSED,
            STATE_COMPLETE,
        );
        let notifiable = self.num_vcpus <= VCPU_SLOTS && slot < self.num_vcpus;
        let expected_notify = notifiable.then_some(slot as u32);
        assert_eq!(
            notify_vcpu(slot, self.num_vcpus),
            expected_notify,
            "E5.5 notify vcpu"
        );
        self.busy[slot] = false;
    }
}

/// The bus `serve` calls: checks the call against the slot's request
/// (E5.2-4) and answers as `device` says.
struct FakeBus<'a> {
    want: Expected,
    device: &'a Device,
    calls: usize,
    /// What the read slice holds after the device: its bytes, zeros above.
    read_value: [u8; MAX_ACCESS_SIZE],
}

impl FakeBus<'_> {
    fn access(&mut self, params: IoParams) -> Result<(), ()> {
        self.calls += 1;
        match (params.operation, self.want) {
            (IoOperation::Read(buffer), Expected::Read { address, size }) => {
                assert_eq!(params.address, address, "E5.2 bus address");
                assert_eq!(buffer.len(), size, "E5.3 read slice is exactly size");
                assert!(
                    buffer.iter().all(|&byte| byte == 0),
                    "E5.3 read slice zeroed"
                );
                // A device fills any prefix of the slice (a bus miss fills
                // none).
                let filled = self.device.fill_len % (size + 1);
                buffer[..filled].copy_from_slice(&self.device.fill_data[..filled]);
                self.read_value[..size].copy_from_slice(buffer);
            }
            (
                IoOperation::Write(buffer),
                Expected::Write {
                    address,
                    size,
                    data,
                },
            ) => {
                assert_eq!(params.address, address, "E5.2 bus address");
                assert_eq!(buffer, &data[..size], "E5.4 write slice");
            }
            (operation, want) => panic!("E5.2 bus call {operation:?} for {want:?}"),
        }
        if self.device.succeeds {
            Ok(())
        } else {
            Err(())
        }
    }
}

/// What `serve` returned, and what the device's read produced.
struct Served {
    status: i32,
    writes: SlotWrites,
    read_value: [u8; MAX_ACCESS_SIZE],
}

/// E5.2-4, E3.4: `serve` on `slot_bytes` through a fake bus that checks
/// each call; at most one call, none for an unsupported request, and the
/// status the device's answer calls for.
fn serve_through_fake_bus(
    slot_bytes: &[u8; SLOT_SIZE],
    want: &Expected,
    device: &Device,
) -> Served {
    let mut bus = FakeBus {
        want: *want,
        device,
        calls: 0,
        read_value: [0; MAX_ACCESS_SIZE],
    };
    let (request, status, writes) = serve(slot_bytes, |params| bus.access(params));
    check_decoded(&request, want);
    let is_served = *want != Expected::Unsupported;
    assert_eq!(
        bus.calls, is_served as usize,
        "E5.2 at most one bus call, none if unsupported"
    );
    check_status(status, is_served && device.succeeds);
    Served {
        status,
        writes,
        read_value: bus.read_value,
    }
}

/// E3.4, E3.7, E3.8: OK only for a request served by a device that
/// succeeded, the error status otherwise, never -100 or -60.
fn check_status(status: i32, ok: bool) {
    assert_ne!(status, ZX_ERR_PCI_BAR_REALLOC, "E3.4 status -100");
    assert_ne!(status, ZX_ERR_STOP, "E3.4 status -60");
    let expected_status = if ok { ZX_OK } else { ERROR_STATUS };
    assert_eq!(status, expected_status, "E3.4/7/8 status");
}

/// E3.2: no byte of the page changes but those the completion writes.
fn check_page(page: &[u8], expected_page: &[u8], status: i32, want: &Expected) {
    for (i, (got, expected)) in page.iter().zip(expected_page).enumerate() {
        assert_eq!(
            got,
            expected,
            "E3.2/3/5/6 byte {} of slot {} (status {status}, {want:?})",
            i % SLOT_SIZE,
            i / SLOT_SIZE
        );
    }
}

/// E3 on any answer, on a slot of stale bytes.
fn check_complete_on_any_answer(answer: Answer, stale_seed: u64) {
    let (status, writes) = complete(answer);
    let ok = matches!(
        answer,
        Answer::Read { ok: true, .. } | Answer::Write { ok: true }
    );
    let expected_status = if ok { ZX_OK } else { ERROR_STATUS };
    assert_eq!(status, expected_status, "E3.4/7/8 status of {answer:?}");
    let mut slot = stale_bytes(stale_seed, SLOT_SIZE);
    let before = slot.clone();
    apply_slot_writes(&mut slot, 0, &writes);
    let read_value = match answer {
        Answer::Read { size, data, .. } => {
            let kept = size.min(MAX_ACCESS_SIZE);
            let mut value = [0u8; MAX_ACCESS_SIZE];
            value[..kept].copy_from_slice(&data[..kept]);
            Some(value)
        }
        _ => None,
    };
    let expected_slot = expected_after_completion(&before, 0, status, read_value);
    assert_eq!(
        slot, expected_slot,
        "E3.2/3/5/6/7 slot after complete({answer:?})"
    );
}

/// The steps of the input, decoded before any is run (decoding reads no
/// model state).
fn decode_steps(input: &mut Input) -> Vec<Step> {
    let mut steps = Vec::new();
    while !input.is_empty() && steps.len() < MAX_STEPS {
        steps.push(decode_step(input));
    }
    steps
}

fuzz_target!(|bytes| {
    let mut input = Input::new(bytes);
    let page = stale_bytes(input.u64(), PAGE_SIZE);
    let num_vcpus = input.below(SLOT_COUNT + 1);
    let busy_len = input.below(SLOT_COUNT + 1);
    let steps = decode_steps(&mut input);
    let mut model = Model {
        page,
        num_vcpus,
        busy: vec![false; busy_len],
    };
    for step in steps {
        match step {
            Step::Post(post) => model.post(&post),
            Step::Scribble { offset, bytes } => model.scribble(offset, &bytes),
            Step::Scan => model.scan(),
            Step::Serve {
                slot_choice,
                device,
            } => model.serve(slot_choice, &device),
            Step::CompleteAnyAnswer { answer, stale_seed } => {
                check_complete_on_any_answer(answer, stale_seed)
            }
        }
    }
});
