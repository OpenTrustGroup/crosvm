// SPDX-License-Identifier: BSD-3-Clause

// Copyright 2026 Open Trust Group. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! OTG: the ioreq protocol of nebula's ACRN-style HSM, as `acrn`'s
//! device model reads and answers it: pure functions over one slot's bytes,
//! so that they build and are checked on any host (Kani proofs at the end,
//! fuzz/fuzz_targets/acrn_ioreq_fuzzer.rs for the slot path and
//! acrn_async_fuzzer.rs for `decode_async`, unit tests).
//!
//! Everything a slot holds comes from the guest through the SOS kernel; no
//! value in it is trusted.

use std::mem::offset_of;
use std::mem::size_of;

use super::bindings::acrn_async_ioreq_item;
use super::bindings::acrn_async_ioreqs;
use super::bindings::acrn_io_request;
use super::bindings::acrn_io_request__bindgen_ty_1;
use super::bindings::acrn_mmio_request;
use super::bindings::ACRN_ASYNC_IOREQ_MAX;
use super::bindings::ACRN_IOREQ_DIR_READ;
use super::bindings::ACRN_IOREQ_DIR_WRITE;
use super::bindings::ACRN_IOREQ_STATE_COMPLETE;
use super::bindings::ACRN_IOREQ_STATE_FREE;
use super::bindings::ACRN_IOREQ_STATE_KERN_PROCESSING;
use super::bindings::ACRN_IOREQ_STATE_PENDING;
use super::bindings::ACRN_IOREQ_STATE_PROCESSING;
use super::bindings::ACRN_IOREQ_TYPE_MMIO;
use super::bindings::ACRN_IO_REQUEST_MAX;
use super::bindings::MAX_NUM_CPUS;
use super::bindings::NUM_VHM_SIDEBAND_CHANNELS;

/// Slots in the ioreq page.
pub const IO_REQUEST_MAX: usize = 16;
/// Bytes in a slot.
pub const SLOT_SIZE: usize = 256;
/// Bytes in the ioreq page: one page.
pub const IOREQ_PAGE_SIZE: usize = IO_REQUEST_MAX * SLOT_SIZE;

/// The slots the HSM dispatches to nebula's trap-bell threads
/// (`SIDEBAND_CHANNEL_VCPU_ID(0)` and `(1)` in the HSM's acrn.h): it
/// completes them itself (ioreq.c, `maybe_handle_ioreq_async`), so the
/// device model never reads or answers them.
pub const SIDEBAND_SLOTS: [usize; 2] = [IO_REQUEST_MAX - 1, IO_REQUEST_MAX - 2];
/// The lowest slot nebula's VhmDevice treats as a sideband slot
/// (`SIDEBAND_CHANNEL_MIN_VCPU`, garnet/lib/machina/vhm_chan_message.h):
/// slots 12 to 15 are nebula's.
pub const NEBULA_SIDEBAND_MIN_SLOT: usize = IO_REQUEST_MAX - 1 - SIDEBAND_SLOTS.len() - 1;
/// The most vCPUs a VM has: each owns the slot of its index, below
/// nebula's sideband slots.
pub const MAX_VCPUS: usize = NEBULA_SIDEBAND_MIN_SLOT;

// Offsets in a slot (struct acrn_io_request), as the SOS HSM lays it out.
pub const SLOT_TYPE: usize = 0;
pub const SLOT_COMPLETION_POLLING: usize = 4;
pub const SLOT_STATUS: usize = 8;
pub const SLOT_REQS: usize = 64;
pub const SLOT_MMIO_DIRECTION: usize = 64;
pub const SLOT_MMIO_ADDRESS: usize = 72;
pub const SLOT_MMIO_SIZE: usize = 80;
pub const SLOT_MMIO_VALUE: usize = 88;
pub const SLOT_RESERVED1: usize = 128;
pub const SLOT_KERNEL_HANDLED: usize = 132;
pub const SLOT_PROCESSED: usize = 136;

pub const IOREQ_TYPE_MMIO: u32 = 1;
pub const IOREQ_DIR_READ: u32 = 0;
pub const IOREQ_DIR_WRITE: u32 = 1;
pub const IOREQ_STATE_PENDING: u32 = 0;
pub const IOREQ_STATE_COMPLETE: u32 = 1;
pub const IOREQ_STATE_PROCESSING: u32 = 2;
pub const IOREQ_STATE_FREE: u32 = 3;
pub const IOREQ_STATE_KERN_PROCESSING: u32 = 4;

// Every number above, checked against the HSM's header as bindgen renders
// it: the header is the oracle, not the numbers typed here.
const _: () = {
    assert!(size_of::<acrn_io_request>() == SLOT_SIZE);
    assert!(ACRN_IO_REQUEST_MAX as usize == IO_REQUEST_MAX);
    assert!(IOREQ_PAGE_SIZE == 4096);
    assert!(offset_of!(acrn_io_request, type_) == SLOT_TYPE);
    assert!(offset_of!(acrn_io_request, completion_polling) == SLOT_COMPLETION_POLLING);
    assert!(offset_of!(acrn_io_request, status) == SLOT_STATUS);
    assert!(offset_of!(acrn_io_request, reqs) == SLOT_REQS);
    assert!(offset_of!(acrn_io_request__bindgen_ty_1, mmio_request) == 0);
    assert!(SLOT_REQS + offset_of!(acrn_mmio_request, direction) == SLOT_MMIO_DIRECTION);
    assert!(SLOT_REQS + offset_of!(acrn_mmio_request, address) == SLOT_MMIO_ADDRESS);
    assert!(SLOT_REQS + offset_of!(acrn_mmio_request, size) == SLOT_MMIO_SIZE);
    assert!(SLOT_REQS + offset_of!(acrn_mmio_request, value) == SLOT_MMIO_VALUE);
    assert!(offset_of!(acrn_io_request, reserved1) == SLOT_RESERVED1);
    assert!(offset_of!(acrn_io_request, kernel_handled) == SLOT_KERNEL_HANDLED);
    assert!(offset_of!(acrn_io_request, processed) == SLOT_PROCESSED);
    assert!(ACRN_IOREQ_TYPE_MMIO == IOREQ_TYPE_MMIO);
    assert!(ACRN_IOREQ_DIR_READ == IOREQ_DIR_READ);
    assert!(ACRN_IOREQ_DIR_WRITE == IOREQ_DIR_WRITE);
    assert!(ACRN_IOREQ_STATE_PENDING == IOREQ_STATE_PENDING);
    assert!(ACRN_IOREQ_STATE_COMPLETE == IOREQ_STATE_COMPLETE);
    assert!(ACRN_IOREQ_STATE_PROCESSING == IOREQ_STATE_PROCESSING);
    assert!(ACRN_IOREQ_STATE_FREE == IOREQ_STATE_FREE);
    assert!(ACRN_IOREQ_STATE_KERN_PROCESSING == IOREQ_STATE_KERN_PROCESSING);
    // The HSM's two sideband slots are the last two, nebula's four from 12
    // include them, and the vCPU slots stay below every one of them and
    // within the HSM's MAX_NUM_CPUS.
    assert!(NUM_VHM_SIDEBAND_CHANNELS as usize == SIDEBAND_SLOTS.len());
    assert!(SIDEBAND_SLOTS[0] == 15 && SIDEBAND_SLOTS[1] == 14);
    assert!(NEBULA_SIDEBAND_MIN_SLOT == 12);
    assert!(MAX_VCPUS == 12 && MAX_VCPUS <= MAX_NUM_CPUS as usize);
};

/// The status a request completes with when nothing serves it: nebula's
/// vCPU loop then injects a data abort into the guest (spec E3.7, Q3).
/// Never ZX_ERR_PCI_BAR_REALLOC (-100), on which nebula moves traps, nor
/// ZX_ERR_STOP (-60), on which it stops the whole guest.
pub const ZX_ERR_NOT_FOUND: i32 = -25;
/// The status of a request served.
pub const ZX_OK: i32 = 0;

/// The most bytes one MMIO access moves.
pub const MMIO_MAX: usize = 8;

/// One slot's bytes.
pub type Slot = [u8; SLOT_SIZE];

fn read_u32(slot: &Slot, offset: usize) -> u32 {
    let mut bytes = [0u8; size_of::<u32>()];
    bytes.copy_from_slice(&slot[offset..offset + size_of::<u32>()]);
    u32::from_le_bytes(bytes)
}

fn read_u64(slot: &Slot, offset: usize) -> u64 {
    let mut bytes = [0u8; size_of::<u64>()];
    bytes.copy_from_slice(&slot[offset..offset + size_of::<u64>()]);
    u64::from_le_bytes(bytes)
}

/// Whether an access of `size` bytes is one the device model serves: 1, 2,
/// 4 or 8 bytes (spec E2.4, Q1).
pub fn size_ok(size: u64) -> bool {
    matches!(size, 1 | 2 | 4 | 8)
}

/// Whether `size` bytes at `address` end at or below 2^64 - 1 (spec E2.8).
pub fn end_ok(address: u64, size: u64) -> bool {
    size != 0 && address.checked_add(size - 1).is_some()
}

/// Why a slot is not served.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unsupported {
    /// Not an MMIO request.
    Type(u32),
    /// A direction that is neither read (0) nor write (1).
    Direction(u32),
    /// A size other than 1, 2, 4 or 8 bytes.
    Size(u64),
    /// An access whose last byte would lie past 2^64 - 1.
    PastEnd { address: u64, size: u64 },
}

/// What a slot asks of the device model.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MmioRequest {
    /// Read `size` bytes at `address`.
    Read { address: u64, size: usize },
    /// Write `data[..size]` at `address`; `data[size..]` is zero.
    Write {
        address: u64,
        data: [u8; MMIO_MAX],
        size: usize,
    },
    /// Not an access the device model serves; answered with
    /// ZX_ERR_NOT_FOUND.
    Unsupported(Unsupported),
}

/// Decodes the request in `slot` from its type (bytes 0..4) and its MMIO
/// fields (64..96) only, whatever the other bytes hold (spec E2).
///
/// It is served only if it is an MMIO request (type 1) of direction read
/// (0) or write (1), of 1, 2, 4 or 8 bytes, whose last byte lies at or
/// below 2^64 - 1. A write carries exactly the low `size` bytes of the
/// value field, little-endian: nebula sets only those, and the bytes above
/// can be left over from an earlier, wider access on the same slot.
pub fn decode_mmio(slot: &Slot) -> MmioRequest {
    let request_type = read_u32(slot, SLOT_TYPE);
    let direction = read_u32(slot, SLOT_MMIO_DIRECTION);
    let address = read_u64(slot, SLOT_MMIO_ADDRESS);
    let size = read_u64(slot, SLOT_MMIO_SIZE);
    if request_type != IOREQ_TYPE_MMIO {
        return MmioRequest::Unsupported(Unsupported::Type(request_type));
    }
    if direction != IOREQ_DIR_READ && direction != IOREQ_DIR_WRITE {
        return MmioRequest::Unsupported(Unsupported::Direction(direction));
    }
    if !size_ok(size) {
        return MmioRequest::Unsupported(Unsupported::Size(size));
    }
    if !end_ok(address, size) {
        return MmioRequest::Unsupported(Unsupported::PastEnd { address, size });
    }
    // 1, 2, 4 or 8.
    let size = size as usize;
    if direction == IOREQ_DIR_READ {
        return MmioRequest::Read { address, size };
    }
    let value = read_u64(slot, SLOT_MMIO_VALUE);
    MmioRequest::Write {
        address,
        data: low_bytes(value, size),
        size,
    }
}

// The low `size` bytes of `value`, little-endian, the rest zero.
fn low_bytes(value: u64, size: usize) -> [u8; MMIO_MAX] {
    let mut data = [0u8; MMIO_MAX];
    data[..size].copy_from_slice(&value.to_le_bytes()[..size]);
    data
}

/// A field of a slot the device model writes when it completes a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SlotWrite {
    U32 { offset: usize, value: u32 },
    U64 { offset: usize, value: u64 },
}

impl SlotWrite {
    /// The first byte the write covers.
    pub fn offset(&self) -> usize {
        match *self {
            SlotWrite::U32 { offset, .. } | SlotWrite::U64 { offset, .. } => offset,
        }
    }

    /// Bytes the write covers.
    pub fn width(&self) -> usize {
        match self {
            SlotWrite::U32 { .. } => size_of::<u32>(),
            SlotWrite::U64 { .. } => size_of::<u64>(),
        }
    }

    /// The bytes the write stores, little-endian: the first `width()` of
    /// the array.
    pub fn le_bytes(&self) -> [u8; size_of::<u64>()] {
        let mut bytes = [0u8; size_of::<u64>()];
        match *self {
            SlotWrite::U32 { value, .. } => {
                bytes[..size_of::<u32>()].copy_from_slice(&value.to_le_bytes())
            }
            SlotWrite::U64 { value, .. } => bytes.copy_from_slice(&value.to_le_bytes()),
        }
        bytes
    }
}

/// The most fields one completion writes: the status and a read's value.
const MAX_WRITES_PER_COMPLETION: usize = 2;

/// The slot fields one completion writes, in order: the status, then for
/// a read the value. Kept in place rather than on the heap so that Kani
/// reasons about them quickly.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotWrites {
    writes: [SlotWrite; MAX_WRITES_PER_COMPLETION],
    len: usize,
}

impl SlotWrites {
    fn new(writes: &[SlotWrite]) -> SlotWrites {
        // The entries past `len` are never read.
        let unused = SlotWrite::U32 {
            offset: 0,
            value: 0,
        };
        let mut stored = [unused; MAX_WRITES_PER_COMPLETION];
        stored[..writes.len()].copy_from_slice(writes);
        SlotWrites {
            writes: stored,
            len: writes.len(),
        }
    }

    /// The writes, in order.
    pub fn as_slice(&self) -> &[SlotWrite] {
        &self.writes[..self.len]
    }

    /// Hands `store` each write as (offset in the slot, bytes), in order.
    /// This is the one path every slot write takes: `apply` (what the
    /// checks run) and the backend's store into the shared page both go
    /// through it.
    pub fn for_each(&self, mut store: impl FnMut(usize, &[u8])) {
        for write in self.as_slice() {
            let bytes = write.le_bytes();
            store(write.offset(), &bytes[..write.width()]);
        }
    }

    /// Applies the writes to a copy of a slot.
    pub fn apply(&self, slot: &mut Slot) {
        self.for_each(|offset, bytes| {
            slot[offset..offset + bytes.len()].copy_from_slice(bytes)
        });
    }
}

/// How the device model answered a request.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Answer {
    /// A read of `size` bytes that produced `data[..size]`, or failed (`ok`
    /// false: the data is still written back).
    Read {
        size: usize,
        data: [u8; MMIO_MAX],
        ok: bool,
    },
    /// A write, done (`ok`) or not.
    Write { ok: bool },
    /// A request that was not served.
    Unsupported,
}

/// Completes a request answered with `answer`: the status (ZX_OK, or
/// ZX_ERR_NOT_FOUND for a failed or unsupported request) and every slot
/// write that carries it -- the status field, and for a read the value
/// field, with the read data in its low `size` bytes and zeros above
/// (spec E3). Nothing else is written; the processed state COMPLETE is a
/// separate, last store (spec E5.7).
pub fn complete(answer: Answer) -> (i32, SlotWrites) {
    let (status, read_value) = match answer {
        Answer::Read { size, data, ok } => (status_of(ok), Some(read_value(size, data))),
        Answer::Write { ok } => (status_of(ok), None),
        Answer::Unsupported => (ZX_ERR_NOT_FOUND, None),
    };
    let status_write = SlotWrite::U32 {
        offset: SLOT_STATUS,
        value: status as u32,
    };
    let writes = match read_value {
        Some(value) => SlotWrites::new(&[
            status_write,
            SlotWrite::U64 {
                offset: SLOT_MMIO_VALUE,
                value,
            },
        ]),
        None => SlotWrites::new(&[status_write]),
    };
    (status, writes)
}

// The status of a request the device served (`ok`) or failed.
fn status_of(ok: bool) -> i32 {
    if ok {
        ZX_OK
    } else {
        ZX_ERR_NOT_FOUND
    }
}

// The value field of a read of `size` bytes that produced `data`: the
// data in its low `size` bytes (at most 8), zeros above.
fn read_value(size: usize, data: [u8; MMIO_MAX]) -> u64 {
    let size = size.min(MMIO_MAX);
    let mut masked = [0u8; MMIO_MAX];
    masked[..size].copy_from_slice(&data[..size]);
    u64::from_le_bytes(masked)
}

/// Serves the request in `slot` (spec E5.1-4, C2): one decode of that
/// copy, then at most one `bus` call with exactly the decoded address and
/// size -- a read into a zeroed buffer of exactly `size` bytes, so that
/// bytes no device fills read as zero, or a write of exactly the decoded
/// data -- and none for an unsupported request; then the completion of
/// `complete`. Returns the request (for logging), the status and the slot
/// writes.
pub fn serve<E>(
    slot: &Slot,
    mut bus: impl FnMut(crate::IoParams) -> Result<(), E>,
) -> (MmioRequest, i32, SlotWrites) {
    let request = decode_mmio(slot);
    let answer = match request {
        MmioRequest::Unsupported(_) => Answer::Unsupported,
        MmioRequest::Read { address, size } => read_from_bus(&mut bus, address, size),
        MmioRequest::Write {
            address,
            data,
            size,
        } => write_to_bus(&mut bus, address, &data[..size]),
    };
    let (status, writes) = complete(answer);
    (request, status, writes)
}

// One bus read of `size` bytes at `address` into a zeroed buffer.
fn read_from_bus<E>(
    bus: &mut impl FnMut(crate::IoParams) -> Result<(), E>,
    address: u64,
    size: usize,
) -> Answer {
    let mut data = [0u8; MMIO_MAX];
    let operation = crate::IoOperation::Read(&mut data[..size]);
    let ok = bus(crate::IoParams { address, operation }).is_ok();
    Answer::Read { size, data, ok }
}

// One bus write of exactly `data` at `address`.
fn write_to_bus<E>(
    bus: &mut impl FnMut(crate::IoParams) -> Result<(), E>,
    address: u64,
    data: &[u8],
) -> Answer {
    let operation = crate::IoOperation::Write(data);
    let ok = bus(crate::IoParams { address, operation }).is_ok();
    Answer::Write { ok }
}

/// The `vcpu` argument of NOTIFY_REQUEST_FINISH for `slot` (spec E5.5): the
/// slot itself, if it is a vCPU slot of this VM -- below `num_vcpus`, which
/// is at most MAX_VCPUS -- and None otherwise. The HSM truncates the
/// argument to 16 bits and uses it unchecked, as a bit of a 16-bit map and
/// as an index into the slot page; nebula indexes its slots with it.
pub fn notify_vcpu(slot: usize, num_vcpus: usize) -> Option<u32> {
    if num_vcpus <= MAX_VCPUS && slot < num_vcpus {
        Some(slot as u32)
    } else {
        None
    }
}

/// The most items one ACRN_IOCTL_ASYNC_IOREQS batch holds.
pub const ASYNC_BATCH_MAX: usize = 8;

/// The granule of a doorbell (bell) trap: a page.
pub const BELL_PAGE: u64 = 0x1000;

const _: () = assert!(ACRN_ASYNC_IOREQ_MAX as usize == ASYNC_BATCH_MAX);

/// A doorbell write the HSM took from a sideband slot, to pass on to the
/// device: `data[..size]` at `address`; `data[size..]` is zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AsyncWrite {
    pub address: u64,
    pub data: [u8; MMIO_MAX],
    pub size: usize,
}

/// Why an item of a batch is dropped (there is no status to answer: the
/// HSM completed its slot already).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AsyncDrop {
    /// A size other than 1, 2, 4 or 8, or a last byte past 2^64 - 1.
    Access { address: u64, size: u64 },
    /// Not in a page crosvm registered as a doorbell.
    NotABell { address: u64 },
}

/// Why a whole batch is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct BatchCount(pub i32);

impl std::fmt::Display for BatchCount {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "async ioreq batch count {} is not 0 to {ASYNC_BATCH_MAX}", self.0)
    }
}

/// The items of one batch, in the batch's array order.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct AsyncBatch {
    items: [Result<AsyncWrite, AsyncDrop>; ASYNC_BATCH_MAX],
    len: usize,
}

impl AsyncBatch {
    /// The items, in the batch's array order.
    pub fn as_slice(&self) -> &[Result<AsyncWrite, AsyncDrop>] {
        &self.items[..self.len]
    }
}

/// Decodes one ACRN_IOCTL_ASYNC_IOREQS batch (spec E16.4-8, C11): refused
/// whole if its count is not 0 to 8, and no item past the count is read;
/// each item is dropped if its size is not 1, 2, 4 or 8 or it runs past
/// 2^64 - 1, or if `is_bell_page` says the page holding its address is not
/// a doorbell crosvm registered; otherwise it is a write of the low `size`
/// bytes of its value (little-endian), the rest of which may be stale.
/// Result i is item i: the batch's array order, which the HSM makes
/// newest first, is kept, as nbl_vmm dispatches it (spec E16.8). Nothing
/// depends on that order for correctness: only queue notify registers
/// live on a doorbell page, and notifies commute.
pub fn decode_async(
    batch: &acrn_async_ioreqs,
    is_bell_page: impl Fn(u64) -> bool,
) -> Result<AsyncBatch, BatchCount> {
    let count = batch.count;
    if count < 0 || count as usize > ASYNC_BATCH_MAX {
        return Err(BatchCount(count));
    }
    let len = count as usize;
    // The entries past `len` are never read.
    let unused = Err(AsyncDrop::NotABell { address: 0 });
    let mut items = [unused; ASYNC_BATCH_MAX];
    for (decoded, item) in items.iter_mut().zip(batch.items[..len].iter()) {
        *decoded = decode_async_item(item, &is_bell_page);
    }
    Ok(AsyncBatch { items, len })
}

// One item of a batch: a write of the low `size` bytes of its value, or
// why it is dropped (spec E16.5-6).
fn decode_async_item(
    item: &acrn_async_ioreq_item,
    is_bell_page: impl Fn(u64) -> bool,
) -> Result<AsyncWrite, AsyncDrop> {
    let (address, size) = (item.address, item.size);
    if !size_ok(size) || !end_ok(address, size) {
        return Err(AsyncDrop::Access { address, size });
    }
    let page = address & !(BELL_PAGE - 1);
    if !is_bell_page(page) {
        return Err(AsyncDrop::NotABell { address });
    }
    // 1, 2, 4 or 8.
    let size = size as usize;
    Ok(AsyncWrite {
        address,
        data: low_bytes(item.value, size),
        size,
    })
}

/// Why a vCPU count is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum VcpuError {
    /// Not 1 to MAX_VCPUS (12).
    Count(usize),
    /// CREATE_VM answered another count than the one asked for.
    Returned { requested: usize, returned: u16 },
}

impl std::fmt::Display for VcpuError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            VcpuError::Count(n) => write!(f, "{n} vCPUs; the HSM serves 1 to {MAX_VCPUS}"),
            VcpuError::Returned {
                requested,
                returned,
            } => write!(f, "asked for {requested} vCPUs, CREATE_VM made {returned}"),
        }
    }
}

/// Checks a VM's vCPU count (spec E13.1-2, decision N1): 1 to MAX_VCPUS
/// (12), so that every vCPU slot lies below nebula's sideband slots, and,
/// once CREATE_VM answered (`returned`), equal to what the HSM dispatches.
pub fn vcpus_ok(requested: usize, returned: Option<u16>) -> Result<u16, VcpuError> {
    if requested == 0 || requested > MAX_VCPUS {
        return Err(VcpuError::Count(requested));
    }
    match returned {
        Some(returned) if returned as usize != requested => Err(VcpuError::Returned {
            requested,
            returned,
        }),
        _ => Ok(requested as u16),
    }
}

/// The slots to hand to their vCPU servers now (spec E4.1-3, 5), as a
/// bitmap: slot `i` is handed when `i` is below `num_vcpus`, below
/// MAX_VCPUS and below `busy.len()`, its server holds no request of it
/// (`!busy[i]`), and `processed(i)` -- the slot's processed field, read
/// with acquire ordering by the caller -- is exactly PROCESSING.
///
/// `processed` is called only for those slots: never for a slot at or past
/// `num_vcpus`, nor for a sideband slot, which the HSM completes itself and
/// the device model never reads (decision Q4).
pub fn scan(num_vcpus: usize, busy: &[bool], mut processed: impl FnMut(usize) -> u32) -> u16 {
    let slots_to_scan = num_vcpus.min(MAX_VCPUS).min(busy.len());
    let mut to_hand = 0u16;
    for (slot, in_flight) in busy.iter().enumerate().take(slots_to_scan) {
        if !in_flight && processed(slot) == IOREQ_STATE_PROCESSING {
            to_hand |= 1 << slot;
        }
    }
    to_hand
}

#[cfg(test)]
mod tests {
    use std::ops::Range;

    use super::*;

    // The HSM header's slot layout and numbers (uapi/acrn.h) and zircon's
    // status codes, written here as literals rather than with the
    // constants under test.
    const TYPE_FIELD: Range<usize> = 0..4;
    const STATUS_FIELD: Range<usize> = 8..12;
    const DIRECTION_FIELD: Range<usize> = 64..68;
    const ADDRESS_FIELD: Range<usize> = 72..80;
    const SIZE_FIELD: Range<usize> = 80..88;
    const VALUE_FIELD: Range<usize> = 88..96;
    const MMIO: u32 = 1;
    const READ: u32 = 0;
    const WRITE: u32 = 1;
    const NOT_FOUND: i32 = -25;
    const BAR_REALLOC: i32 = -100;
    const STOP: i32 = -60;
    // What the bytes a completion must leave alone are filled with.
    const UNTOUCHED: u8 = 0xa5;

    fn encoded_slot(
        request_type: u32,
        direction: u32,
        address: u64,
        size: u64,
        value: u64,
    ) -> Slot {
        let mut slot = [0u8; SLOT_SIZE];
        slot[TYPE_FIELD].copy_from_slice(&request_type.to_le_bytes());
        slot[DIRECTION_FIELD].copy_from_slice(&direction.to_le_bytes());
        slot[ADDRESS_FIELD].copy_from_slice(&address.to_le_bytes());
        slot[SIZE_FIELD].copy_from_slice(&size.to_le_bytes());
        slot[VALUE_FIELD].copy_from_slice(&value.to_le_bytes());
        slot
    }

    // A slot asking to read or write `size` bytes at `address`.
    fn request(direction: u32, address: u64, size: u64, value: u64) -> Slot {
        encoded_slot(MMIO, direction, address, size, value)
    }

    #[test]
    fn serve_reads_into_a_zeroed_buffer_of_the_access_size() {
        let mut calls = 0;
        let (req, status, writes) = serve(&request(READ, 0x3000, 2, 0), |p| {
            calls += 1;
            assert_eq!(p.address, 0x3000);
            match p.operation {
                crate::IoOperation::Read(data) => {
                    assert_eq!(data, &[0, 0]);
                    data[0] = 0x5a;
                }
                crate::IoOperation::Write(_) => panic!("a write"),
            }
            Ok::<(), ()>(())
        });
        assert_eq!(calls, 1);
        assert_eq!(
            req,
            MmioRequest::Read {
                address: 0x3000,
                size: 2
            }
        );
        assert_eq!(status, 0);
        let mut slot = [UNTOUCHED; SLOT_SIZE];
        writes.apply(&mut slot);
        // A byte the device did not fill reads as zero.
        assert_eq!(&slot[VALUE_FIELD], &[0x5a, 0, 0, 0, 0, 0, 0, 0]);
    }

    #[test]
    fn serve_writes_exactly_the_decoded_bytes() {
        let mut seen = Vec::new();
        let (_, status, _) = serve(&request(WRITE, 0x4000, 4, 0xffff_ffff_0403_0201), |p| {
            match p.operation {
                crate::IoOperation::Write(data) => seen.extend_from_slice(data),
                crate::IoOperation::Read(_) => panic!("a read"),
            }
            Ok::<(), ()>(())
        });
        assert_eq!(seen, [1, 2, 3, 4]);
        assert_eq!(status, 0);
    }

    #[test]
    fn serve_answers_a_failed_device_call_with_not_found() {
        let (_, status, writes) = serve(&request(READ, 0x10, 4, 0), |p| {
            if let crate::IoOperation::Read(data) = p.operation {
                data.copy_from_slice(&[9, 9, 9, 9]);
            }
            Err(())
        });
        assert_eq!(status, ZX_ERR_NOT_FOUND);
        let mut slot = [0u8; SLOT_SIZE];
        writes.apply(&mut slot);
        // The read data is still written back.
        assert_eq!(&slot[VALUE_FIELD], &[9, 9, 9, 9, 0, 0, 0, 0]);
        let (_, status, _) = serve(&request(WRITE, 0x10, 4, 0), |_| Err(()));
        assert_eq!(status, ZX_ERR_NOT_FOUND);
    }

    #[test]
    fn serve_never_calls_the_bus_for_an_unsupported_request() {
        for slot in [
            encoded_slot(0, READ, 0x10, 4, 0),
            encoded_slot(MMIO, 2, 0x10, 4, 0),
            encoded_slot(MMIO, READ, 0x10, 3, 0),
            encoded_slot(MMIO, WRITE, u64::MAX, 2, 0),
        ] {
            let (req, status, writes) =
                serve(&slot, |_| -> Result<(), ()> { panic!("bus called") });
            assert!(matches!(req, MmioRequest::Unsupported(_)));
            assert_eq!(status, ZX_ERR_NOT_FOUND);
            assert_eq!(writes.as_slice().len(), 1);
        }
    }

    #[test]
    fn notify_names_only_a_vcpu_slot_of_the_vm() {
        assert_eq!(notify_vcpu(0, 1), Some(0));
        assert_eq!(notify_vcpu(11, 12), Some(11));
        assert_eq!(notify_vcpu(1, 1), None);
        assert_eq!(notify_vcpu(12, 13), None);
        assert_eq!(notify_vcpu(14, 16), None);
        assert_eq!(notify_vcpu(15, 16), None);
        // Slots well past the page's 16, and every vCPU count up to 16
        // (written out: the HSM's ACRN_IO_REQUEST_MAX, not the constant
        // under test).
        const SLOTS_IN_PAGE: usize = 16;
        for slot in 0..64 {
            for num_vcpus in 0..=SLOTS_IN_PAGE {
                let Some(vcpu) = notify_vcpu(slot, num_vcpus) else {
                    continue;
                };
                assert!((vcpu as usize) < num_vcpus && (vcpu as usize) < MAX_VCPUS);
            }
        }
    }

    // A batch of (address, value, size) items, in that array order.
    fn batch(items: &[(u64, u64, u64)]) -> acrn_async_ioreqs {
        let mut ioreqs = acrn_async_ioreqs {
            count: items.len() as i32,
            ..Default::default()
        };
        for (i, &(address, value, size)) in items.iter().enumerate() {
            ioreqs.items[i].address = address;
            ioreqs.items[i].value = value;
            ioreqs.items[i].size = size;
        }
        ioreqs
    }

    #[test]
    fn decodes_a_batch_in_array_order() {
        let is_bell_page = |page: u64| page == 0x200_3000;
        // Spec E16.8: result i is item i, whatever order the HSM put the
        // items in (it puts the newest first); nothing is reversed.
        let ioreqs = batch(&[
            (0x200_3004, 0xffff_ffff_0000_0001, 4),
            (0x200_3000, 0x11, 2),
        ]);
        assert_eq!(
            decode_async(&ioreqs, is_bell_page).unwrap().as_slice(),
            &[
                // The bytes above the size are stale and never passed on.
                Ok(AsyncWrite {
                    address: 0x200_3004,
                    data: [1, 0, 0, 0, 0, 0, 0, 0],
                    size: 4
                }),
                Ok(AsyncWrite {
                    address: 0x200_3000,
                    data: [0x11, 0, 0, 0, 0, 0, 0, 0],
                    size: 2
                }),
            ]
        );
        let empty = batch(&[]);
        assert_eq!(decode_async(&empty, is_bell_page).unwrap().as_slice(), &[]);
    }

    #[test]
    fn drops_bad_items_and_refuses_a_bad_count() {
        let is_bell_page = |page: u64| page == 0x200_3000;
        let ioreqs = batch(&[
            (0x200_3000, 0, 3),
            (0x200_4000, 0, 4),
            (u64::MAX, 0, 2),
            (0x200_3ffc, 7, 4),
        ]);
        assert_eq!(
            decode_async(&ioreqs, is_bell_page).unwrap().as_slice(),
            &[
                Err(AsyncDrop::Access {
                    address: 0x200_3000,
                    size: 3
                }),
                Err(AsyncDrop::NotABell {
                    address: 0x200_4000
                }),
                Err(AsyncDrop::Access {
                    address: u64::MAX,
                    size: 2
                }),
                Ok(AsyncWrite {
                    address: 0x200_3ffc,
                    data: [7, 0, 0, 0, 0, 0, 0, 0],
                    size: 4
                }),
            ]
        );
        for count in [-1, 9, i32::MIN, i32::MAX] {
            let mut ioreqs = batch(&[]);
            ioreqs.count = count;
            assert_eq!(decode_async(&ioreqs, is_bell_page), Err(BatchCount(count)));
        }
        // No item past the count is looked at.
        let mut ioreqs = batch(&[(0x200_3000, 1, 1)]);
        ioreqs.items[1].address = 0x200_3000;
        ioreqs.items[1].size = 1;
        let mut seen = Vec::new();
        let seen_cell = std::cell::RefCell::new(&mut seen);
        decode_async(&ioreqs, |page| {
            seen_cell.borrow_mut().push(page);
            true
        })
        .unwrap();
        assert_eq!(seen, [0x200_3000]);
    }

    #[test]
    fn vcpu_counts_are_1_to_12() {
        assert_eq!(vcpus_ok(0, None), Err(VcpuError::Count(0)));
        assert_eq!(vcpus_ok(1, None), Ok(1));
        assert_eq!(vcpus_ok(12, None), Ok(12));
        // 13 and 14 would reach nebula's sideband slots 12 and 13.
        assert_eq!(vcpus_ok(13, None), Err(VcpuError::Count(13)));
        assert_eq!(vcpus_ok(14, None), Err(VcpuError::Count(14)));
        assert_eq!(vcpus_ok(4, Some(4)), Ok(4));
        assert_eq!(
            vcpus_ok(4, Some(2)),
            Err(VcpuError::Returned {
                requested: 4,
                returned: 2
            })
        );
    }

    #[test]
    fn scan_hands_processing_slots_of_idle_vcpus() {
        let mut processed = [IOREQ_STATE_FREE; IO_REQUEST_MAX];
        processed[0] = IOREQ_STATE_PROCESSING;
        processed[1] = IOREQ_STATE_PROCESSING;
        processed[2] = IOREQ_STATE_PENDING;
        processed[3] = IOREQ_STATE_COMPLETE;
        let busy = [false, true, false, false];
        assert_eq!(scan(4, &busy, |i| processed[i]), 0b0001);
        // Only exactly PROCESSING is handed.
        for state in [0, 1, 3, 4, 5, 0x102, u32::MAX] {
            assert_eq!(scan(1, &[false], |_| state), 0, "processed {state}");
        }
    }

    #[test]
    fn scan_never_reads_a_slot_past_num_vcpus_or_a_sideband_slot() {
        for num_vcpus in 0..=IO_REQUEST_MAX {
            let busy = [false; IO_REQUEST_MAX];
            let mut read = Vec::new();
            let handed = scan(num_vcpus, &busy, |i| {
                read.push(i);
                IOREQ_STATE_PROCESSING
            });
            let vcpu_slots = num_vcpus.min(MAX_VCPUS);
            assert_eq!(read, (0..vcpu_slots).collect::<Vec<_>>());
            assert_eq!(handed as u32, (1u32 << vcpu_slots) - 1);
            assert!(read.iter().all(|i| !SIDEBAND_SLOTS.contains(i)));
        }
        // Nor past the busy table.
        let mut read = Vec::new();
        scan(8, &[false; 2], |i| {
            read.push(i);
            0
        });
        assert_eq!(read, [0, 1]);
    }

    #[test]
    fn decodes_reads_and_writes() {
        assert_eq!(
            decode_mmio(&encoded_slot(MMIO, READ, 0xc000000, 4, 0)),
            MmioRequest::Read {
                address: 0xc000000,
                size: 4
            }
        );
        assert_eq!(
            decode_mmio(&encoded_slot(MMIO, WRITE, 0x10, 2, 0x1234)),
            MmioRequest::Write {
                address: 0x10,
                data: [0x34, 0x12, 0, 0, 0, 0, 0, 0],
                size: 2
            }
        );
        // Address and size are not swapped (audit 1, mutant I10).
        assert_eq!(
            decode_mmio(&encoded_slot(MMIO, READ, 8, 1, 0)),
            MmioRequest::Read {
                address: 8,
                size: 1
            }
        );
    }

    #[test]
    fn a_write_carries_only_the_low_bytes_of_the_value() {
        // Bytes above the size are stale in nebula (an earlier, wider
        // access on the same slot) and never reach a device.
        for (size, data) in [
            (1, [0x88, 0, 0, 0, 0, 0, 0, 0]),
            (2, [0x88, 0x77, 0, 0, 0, 0, 0, 0]),
            (4, [0x88, 0x77, 0x66, 0x55, 0, 0, 0, 0]),
            (8, [0x88, 0x77, 0x66, 0x55, 0x44, 0x33, 0x22, 0x11]),
        ] {
            assert_eq!(
                decode_mmio(&encoded_slot(
                    MMIO,
                    WRITE,
                    0x1000,
                    size,
                    0x1122_3344_5566_7788
                )),
                MmioRequest::Write {
                    address: 0x1000,
                    data,
                    size: size as usize
                }
            );
        }
    }

    #[test]
    fn serves_only_sizes_1_2_4_8() {
        for size in [0u64, 3, 5, 6, 7, 9, 16, 0x1_0000_0004, u64::MAX] {
            assert_eq!(
                decode_mmio(&encoded_slot(MMIO, READ, 0x1000, size, 0)),
                MmioRequest::Unsupported(Unsupported::Size(size)),
                "size {size:#x}"
            );
        }
    }

    #[test]
    fn refuses_other_types_and_directions() {
        assert_eq!(
            decode_mmio(&encoded_slot(0, READ, 0, 4, 0)),
            MmioRequest::Unsupported(Unsupported::Type(0))
        );
        assert_eq!(
            decode_mmio(&encoded_slot(0x101, READ, 0, 4, 0)),
            MmioRequest::Unsupported(Unsupported::Type(0x101))
        );
        for dir in [2u32, 3, 0x100, u32::MAX] {
            assert_eq!(
                decode_mmio(&encoded_slot(MMIO, dir, 0, 4, 0)),
                MmioRequest::Unsupported(Unsupported::Direction(dir))
            );
        }
    }

    #[test]
    fn refuses_an_access_past_the_end_of_the_address_space() {
        assert_eq!(
            decode_mmio(&encoded_slot(MMIO, READ, u64::MAX - 3, 8, 0)),
            MmioRequest::Unsupported(Unsupported::PastEnd {
                address: u64::MAX - 3,
                size: 8
            })
        );
        // The last byte at 2^64 - 1 is fine.
        assert_eq!(
            decode_mmio(&encoded_slot(MMIO, READ, u64::MAX - 7, 8, 0)),
            MmioRequest::Read {
                address: u64::MAX - 7,
                size: 8
            }
        );
        assert_eq!(
            decode_mmio(&encoded_slot(MMIO, WRITE, u64::MAX, 1, 0xab)),
            MmioRequest::Write {
                address: u64::MAX,
                data: [0xab, 0, 0, 0, 0, 0, 0, 0],
                size: 1
            }
        );
    }

    #[test]
    fn decodes_from_the_type_and_mmio_fields_only() {
        let mut slot = encoded_slot(MMIO, WRITE, 0x2000, 4, 0xdead_beef);
        let expected = decode_mmio(&slot);
        // status, completion_polling, reserved0, the union past the MMIO
        // fields, reserved1, kernel_handled, processed and the rest.
        let other_bytes = (TYPE_FIELD.end..DIRECTION_FIELD.start).chain(VALUE_FIELD.end..SLOT_SIZE);
        for i in other_bytes {
            slot[i] = UNTOUCHED;
        }
        assert_eq!(decode_mmio(&slot), expected);
    }

    // Applies the writes of `complete` to a slot full of UNTOUCHED and
    // returns it.
    fn completed(answer: Answer) -> (i32, Slot) {
        let (status, writes) = complete(answer);
        let mut slot = [UNTOUCHED; SLOT_SIZE];
        writes.apply(&mut slot);
        (status, slot)
    }

    fn untouched_except(slot: &Slot, written: &[Range<usize>]) {
        for (i, byte) in slot.iter().enumerate() {
            let is_written = written.iter().any(|field| field.contains(&i));
            if !is_written {
                assert_eq!(*byte, UNTOUCHED, "byte {i} written");
            }
        }
    }

    #[test]
    fn completes_a_read_with_its_data_in_the_low_bytes() {
        let (status, slot) = completed(Answer::Read {
            size: 2,
            data: [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88],
            ok: true,
        });
        assert_eq!(status, 0);
        assert_eq!(&slot[STATUS_FIELD], &[0, 0, 0, 0]);
        // Read data in the low `size` bytes, zeros above.
        assert_eq!(&slot[VALUE_FIELD], &[0x11, 0x22, 0, 0, 0, 0, 0, 0]);
        untouched_except(&slot, &[STATUS_FIELD, VALUE_FIELD]);
    }

    #[test]
    fn a_failed_read_is_written_back_with_not_found() {
        let (status, slot) = completed(Answer::Read {
            size: 4,
            data: [1, 2, 3, 4, 5, 6, 7, 8],
            ok: false,
        });
        assert_eq!(status, NOT_FOUND);
        assert_eq!(&slot[STATUS_FIELD], &NOT_FOUND.to_le_bytes());
        assert_eq!(&slot[VALUE_FIELD], &[1, 2, 3, 4, 0, 0, 0, 0]);
        untouched_except(&slot, &[STATUS_FIELD, VALUE_FIELD]);
    }

    #[test]
    fn completes_a_write_with_the_status_only() {
        let (status, slot) = completed(Answer::Write { ok: true });
        assert_eq!(status, 0);
        assert_eq!(&slot[STATUS_FIELD], &[0, 0, 0, 0]);
        untouched_except(&slot, &[STATUS_FIELD]);

        let (status, slot) = completed(Answer::Write { ok: false });
        assert_eq!(status, NOT_FOUND);
        assert_eq!(&slot[STATUS_FIELD], &NOT_FOUND.to_le_bytes());
        untouched_except(&slot, &[STATUS_FIELD]);
    }

    #[test]
    fn completes_an_unsupported_request_with_not_found() {
        let (status, slot) = completed(Answer::Unsupported);
        assert_eq!(status, NOT_FOUND);
        assert_eq!(&slot[STATUS_FIELD], &NOT_FOUND.to_le_bytes());
        untouched_except(&slot, &[STATUS_FIELD]);
    }

    #[test]
    fn never_answers_bar_realloc_or_stop() {
        for answer in [
            Answer::Read {
                size: 8,
                data: [0xff; 8],
                ok: false,
            },
            Answer::Write { ok: false },
            Answer::Unsupported,
        ] {
            let (status, _) = complete(answer);
            assert!(status != BAR_REALLOC && status != STOP);
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    //! Kani proofs of the spec's E2, E3, E4, E5 and E16 properties
    //! (design/acrn-spec-draft.md), written by the prover, not by the
    //! implementer. Every expected value is worked out here from the spec
    //! and from the HSM's uapi/acrn.h, in u128 where a sum could wrap,
    //! never with the code under test's constants or helpers (no SLOT_*,
    //! size_ok, end_ok, low_bytes, apply): a proof that takes the code as
    //! its reference passes whatever the code does.

    use std::ops::Range;

    use super::complete;
    use super::decode_async;
    use super::decode_mmio;
    use super::notify_vcpu;
    use super::scan;
    use super::serve;
    use super::Answer;
    use super::AsyncDrop;
    use super::AsyncWrite;
    use super::BatchCount;
    use super::MmioRequest;
    use super::SlotWrites;
    use crate::acrn_core::bindings::acrn_async_ioreq_item;
    use crate::acrn_core::bindings::acrn_async_ioreqs;
    use crate::IoOperation;
    use crate::IoParams;

    // struct acrn_io_request, linux-6.6
    // drivers/virt/grt/include/uapi/acrn.h:155-169, aligned(256):
    //   __u32 type                      0
    //   __u32 completion_polling        4
    //   __u32 status                    8
    //   __u32 reserved0[13]            12..64
    //   union reqs (__u64 data[8])     64..128, whose
    //     struct acrn_mmio_request (acrn.h:45-51):
    //       __u32 direction            64
    //       __u32 reserved             68
    //       __u64 address              72
    //       __u64 size                 80
    //       __u64 value                88
    //   __u32 reserved1               128
    //   __u32 kernel_handled          132
    //   __u32 processed               136
    const SLOT_BYTES: usize = 256;
    const TYPE: usize = 0;
    const STATUS: usize = 8;
    const DIRECTION: usize = 64;
    const ADDRESS: usize = 72;
    const SIZE: usize = 80;
    const VALUE: usize = 88;
    const U32_BYTES: usize = 4;
    const U64_BYTES: usize = 8;
    // The bytes decode_mmio may read (E2.2): the type and the MMIO request.
    const TYPE_FIELD: Range<usize> = TYPE..TYPE + U32_BYTES;
    const MMIO_FIELDS: Range<usize> = DIRECTION..VALUE + U64_BYTES;
    // The bytes a completion may write (E3.2): the status and the value.
    const STATUS_FIELD: Range<usize> = STATUS..STATUS + U32_BYTES;
    const VALUE_FIELD: Range<usize> = VALUE..VALUE + U64_BYTES;
    // ACRN_IOREQ_TYPE_MMIO, ACRN_IOREQ_DIR_READ/WRITE, ACRN_IOREQ_STATE_
    // PROCESSING (acrn.h:22-33).
    const TYPE_MMIO: u128 = 1;
    const DIR_READ: u128 = 0;
    const DIR_WRITE: u128 = 1;
    const STATE_PROCESSING: u32 = 2;
    // ZX_OK, and the spec's E: ZX_ERR_NOT_FOUND (spec E3.4, Q3).
    const STATUS_OK: i32 = 0;
    const STATUS_NOT_FOUND: i32 = -25;
    const BITS_PER_BYTE: usize = 8;
    // ACRN_IO_REQUEST_MAX (acrn.h): the slots of the shared page.
    const SLOTS_PER_PAGE: usize = 16;
    // nebula's sideband slots start at 12 (spec E1.4, N1): vCPU slots are
    // 0..12.
    const VCPU_SLOTS: usize = 12;
    // ACRN_ASYNC_IOREQ_MAX (acrn.h): the items of one batch.
    const BATCH_MAX: usize = 8;
    // A bell page is a 4 KiB page (E16.6): its address has these bits 0.
    const PAGE_OFFSET_MASK: u64 = 0xfff;
    // The kinds of Answer any_answer picks from.
    const ANSWER_KINDS: u8 = 3;

    type Slot = [u8; SLOT_BYTES];

    // `width` bytes at `offset`, little-endian, widened.
    fn read_le(slot: &Slot, offset: usize, width: usize) -> u128 {
        let mut value = 0u128;
        let mut i = 0;
        while i < width {
            value |= (slot[offset + i] as u128) << (BITS_PER_BYTE * i);
            i += 1;
        }
        value
    }

    // What the spec says a slot asks for (E2.3-8).
    #[derive(Clone, Copy)]
    enum Expected {
        Unsupported,
        Read {
            address: u64,
            size: u128,
        },
        Write {
            address: u64,
            size: u128,
            value: u128,
        },
    }

    fn is_served_size(size: u128) -> bool {
        size == 1 || size == 2 || size == 4 || size == 8
    }

    // E2.8 (and E16.5): the access's last byte, address + size - 1,
    // computed without wrapping, lies at or below 2^64 - 1.
    fn last_byte_in_space(address: u128, size: u128) -> bool {
        size != 0 && address + size - 1 <= u64::MAX as u128
    }

    fn expected_request(slot: &Slot) -> Expected {
        let request_type = read_le(slot, TYPE, U32_BYTES);
        let direction = read_le(slot, DIRECTION, U32_BYTES);
        let address = read_le(slot, ADDRESS, U64_BYTES);
        let size = read_le(slot, SIZE, U64_BYTES);
        let value = read_le(slot, VALUE, U64_BYTES);
        let served = request_type == TYPE_MMIO
            && (direction == DIR_READ || direction == DIR_WRITE)
            && is_served_size(size)
            && last_byte_in_space(address, size);
        if !served {
            return Expected::Unsupported;
        }
        let address = address as u64;
        if direction == DIR_READ {
            Expected::Read { address, size }
        } else {
            Expected::Write {
                address,
                size,
                value,
            }
        }
    }

    // Byte `index` of a value's low `size` bytes, little-endian; 0 above.
    fn low_byte(value: u128, size: u128, index: usize) -> u8 {
        if (index as u128) < size {
            (value >> (BITS_PER_BYTE * index)) as u8
        } else {
            0
        }
    }

    /// E2.1, E2.3-8: any 256-byte slot decodes without a panic; it is
    /// served only as an MMIO (type 1) read (direction 0) or write (1) of
    /// 1, 2, 4 or 8 bytes -- the size compared as the full u64 -- whose
    /// last byte lies at or below 2^64 - 1, with the u64 at 72 as its
    /// address; a write carries exactly the low `size` bytes of the value
    /// at 88, little-endian, and zeros above. Anything else is
    /// Unsupported.
    #[kani::proof]
    #[kani::unwind(9)]
    fn proof_decode_mmio_any_slot() {
        let slot: Slot = kani::any();
        let got = decode_mmio(&slot);
        let unsupported = matches!(got, MmioRequest::Unsupported(_));
        let request_type = read_le(&slot, TYPE, U32_BYTES);
        let direction = read_le(&slot, DIRECTION, U32_BYTES);
        let address = read_le(&slot, ADDRESS, U64_BYTES);
        let size = read_le(&slot, SIZE, U64_BYTES);
        if request_type != TYPE_MMIO {
            assert!(unsupported, "E2.3");
        }
        if !is_served_size(size) {
            assert!(unsupported, "E2.4");
        }
        if direction != DIR_READ && direction != DIR_WRITE {
            assert!(unsupported, "E2.5");
        }
        if !last_byte_in_space(address, size) {
            assert!(unsupported, "E2.8");
        }
        match expected_request(&slot) {
            Expected::Unsupported => assert!(unsupported, "E2.3-5, E2.8"),
            Expected::Read { address, size } => {
                let read = MmioRequest::Read {
                    address,
                    size: size as usize,
                };
                assert!(
                    got == read,
                    "E2.5, E2.6: a read of the slot's address and size"
                );
            }
            Expected::Write {
                address,
                size,
                value,
            } => check_decoded_write(got, address, size, value),
        }
    }

    // E2.5-7: `got` is a write of `size` bytes at `address`, carrying the
    // low `size` bytes of `value` and zeros above.
    fn check_decoded_write(got: MmioRequest, address: u64, size: u128, value: u128) {
        let MmioRequest::Write {
            address: got_address,
            data,
            size: got_size,
        } = got
        else {
            panic!("E2.5: a served direction-1 slot is a write");
        };
        assert!(
            got_address == address && got_size as u128 == size,
            "E2.5, E2.6"
        );
        for i in 0..U64_BYTES {
            assert!(data[i] == low_byte(value, size, i), "E2.7");
        }
    }

    /// E2.2: two slots that agree on bytes [0, 4) and [64, 96) decode
    /// alike, whatever the other 220 bytes (status, processed,
    /// kernel_handled, completion_polling, reserved, the rest of the
    /// union) hold.
    #[kani::proof]
    fn proof_decode_mmio_reads_only_type_and_mmio_fields() {
        let slot: Slot = kani::any();
        let mut other_slot: Slot = kani::any();
        other_slot[TYPE_FIELD].copy_from_slice(&slot[TYPE_FIELD]);
        other_slot[MMIO_FIELDS].copy_from_slice(&slot[MMIO_FIELDS]);
        assert!(decode_mmio(&slot) == decode_mmio(&other_slot), "E2.2");
    }

    fn any_answer() -> Answer {
        match kani::any::<u8>() % ANSWER_KINDS {
            0 => Answer::Read {
                size: kani::any(),
                data: kani::any(),
                ok: kani::any(),
            },
            1 => Answer::Write { ok: kani::any() },
            _ => Answer::Unsupported,
        }
    }

    // Stores `writes` into `slot` byte by byte, as the backend's store into
    // the shared page does (it goes through `for_each` too), and records
    // which bytes were written. Asserts every write lies in the slot and
    // within [8, 12) or [88, 96) (E3.2: never type, completion_polling,
    // reserved0, direction, address, size, reserved1, kernel_handled or
    // processed).
    fn store(writes: &SlotWrites, slot: &mut Slot, written: &mut [bool; SLOT_BYTES]) {
        writes.for_each(|offset, bytes| {
            let end = offset as u128 + bytes.len() as u128;
            assert!(end <= SLOT_BYTES as u128, "E3.1: inside the slot");
            for (i, &byte) in bytes.iter().enumerate() {
                let at = offset + i;
                let allowed = STATUS_FIELD.contains(&at) || VALUE_FIELD.contains(&at);
                assert!(allowed, "E3.2: only status and value");
                slot[at] = byte;
                written[at] = true;
            }
        });
    }

    fn stored_status(slot: &Slot, written: &[bool; SLOT_BYTES]) -> i32 {
        for i in STATUS_FIELD {
            assert!(written[i], "E3.3: every completion writes the whole status");
        }
        read_le(slot, STATUS, U32_BYTES) as u32 as i32
    }

    // E3.4, E3.7, E3.8: ZX_OK for a served access whose device call
    // succeeded, E for anything else.
    fn expected_status(answer: Answer) -> i32 {
        match answer {
            Answer::Read { ok: true, .. } | Answer::Write { ok: true } => STATUS_OK,
            Answer::Read { ok: false, .. } | Answer::Write { ok: false } => STATUS_NOT_FOUND,
            Answer::Unsupported => STATUS_NOT_FOUND,
        }
    }

    // E3.5, E3.8: the whole value field is written, with the device's
    // `data` in its low `size` bytes and zeros above.
    fn check_read_value(
        slot: &Slot,
        written: &[bool; SLOT_BYTES],
        size: u128,
        data: [u8; U64_BYTES],
    ) {
        for i in 0..U64_BYTES {
            assert!(written[VALUE + i], "E3.5: a read writes the whole value");
            let expected = if (i as u128) < size { data[i] } else { 0 };
            assert!(slot[VALUE + i] == expected, "E3.5, E3.8");
        }
    }

    // E3.6, E3.7: a write or an unsupported request leaves the value.
    fn check_value_untouched(written: &[bool; SLOT_BYTES]) {
        for i in VALUE_FIELD {
            assert!(!written[i], "E3.6, E3.7: the value is not written");
        }
    }

    /// E3.1-8: any answer completes with writes to the status field and,
    /// for a read only, the 8-byte value field; the status is ZX_OK for a
    /// served access whose device call succeeded and E otherwise (never
    /// -100 or -60), and equals the one returned; a read's value holds the
    /// device data in its low `size` bytes and zeros above, also when the
    /// device call failed; a write's or an unsupported request's value is
    /// not written.
    #[kani::proof]
    #[kani::unwind(9)]
    fn proof_complete_any_answer() {
        let answer = any_answer();
        let mut slot: Slot = kani::any();
        let mut written = [false; SLOT_BYTES];
        let (status, writes) = complete(answer);
        store(&writes, &mut slot, &mut written);
        let stored = stored_status(&slot, &written);
        assert!(
            stored == status,
            "E3.3: the status returned is the one stored"
        );
        assert!(stored == STATUS_OK || stored == STATUS_NOT_FOUND, "E3.4");
        assert!(stored == expected_status(answer), "E3.4, E3.7, E3.8");
        match answer {
            Answer::Read { size, data, .. } => {
                check_read_value(&slot, &written, size as u128, data)
            }
            _ => check_value_untouched(&written),
        }
    }

    /// E4.1-3, E4.5: for any `processed` the HSM or the hypervisor leaves
    /// in the page (a fresh value at every read), any busy flags and any
    /// vCPU count, the scan reads `processed` once for each slot below the
    /// vCPU count and below 12 that has a server and no request in flight,
    /// and no other slot (never a sideband slot 12-15, never one at or past
    /// the count); and it hands exactly those of them whose read gave
    /// PROCESSING (2).
    #[kani::proof]
    #[kani::unwind(17)]
    fn proof_scan_any_page() {
        let num_vcpus: usize = kani::any();
        let busy_flags: [bool; SLOTS_PER_PAGE] = kani::any();
        let busy_len: usize = kani::any();
        kani::assume(busy_len <= SLOTS_PER_PAGE);
        let busy = &busy_flags[..busy_len];
        let mut reads = [0u8; SLOTS_PER_PAGE];
        let mut processed_read = [0u32; SLOTS_PER_PAGE];
        let to_hand = scan(num_vcpus, busy, |slot| {
            assert!(slot < SLOTS_PER_PAGE, "E4.1: a slot of the page");
            assert!(
                slot < num_vcpus && slot < VCPU_SLOTS,
                "E4.1, E4.5: vCPU slots of this VM only"
            );
            let processed: u32 = kani::any();
            reads[slot] += 1;
            processed_read[slot] = processed;
            processed
        });
        for slot in 0..SLOTS_PER_PAGE {
            let handed = to_hand & (1 << slot) != 0;
            let vcpu_slot = slot < num_vcpus && slot < VCPU_SLOTS;
            let free = slot < busy_len && !busy_flags[slot];
            let read_processing = processed_read[slot] == STATE_PROCESSING;
            if slot >= VCPU_SLOTS {
                assert!(!handed && reads[slot] == 0, "E4.5");
            }
            assert!(reads[slot] <= 1, "E4.2: one read decides");
            if handed {
                assert!(vcpu_slot && slot < busy_len, "E4.1");
                assert!(!busy_flags[slot], "E4.3");
                assert!(reads[slot] == 1 && read_processing, "E4.2");
            }
            if vcpu_slot && free {
                assert!(reads[slot] == 1, "E4.2: a free vCPU slot is looked at");
                assert!(handed == read_processing, "E4.2");
            }
        }
    }

    // A device that answers every call with `read_data` (for a read) and
    // `ok`, and records what it was asked.
    struct RecordingDevice {
        read_data: [u8; U64_BYTES],
        ok: bool,
        calls: u32,
        address: u64,
        len: usize,
        was_read: bool,
        buffer_zeroed: bool,
        written: [u8; U64_BYTES],
    }

    impl RecordingDevice {
        fn new(read_data: [u8; U64_BYTES], ok: bool) -> RecordingDevice {
            RecordingDevice {
                read_data,
                ok,
                calls: 0,
                address: 0,
                len: 0,
                was_read: false,
                buffer_zeroed: true,
                written: [0; U64_BYTES],
            }
        }

        fn access(&mut self, params: IoParams) -> Result<(), ()> {
            self.calls += 1;
            self.address = params.address;
            match params.operation {
                IoOperation::Read(buffer) => self.read_into(buffer),
                IoOperation::Write(bytes) => self.record_write(bytes),
            }
            if self.ok {
                Ok(())
            } else {
                Err(())
            }
        }

        fn read_into(&mut self, buffer: &mut [u8]) {
            self.was_read = true;
            self.len = buffer.len();
            for (i, byte) in buffer.iter_mut().enumerate() {
                self.buffer_zeroed &= *byte == 0;
                *byte = self.read_data[i % U64_BYTES];
            }
        }

        fn record_write(&mut self, bytes: &[u8]) {
            self.len = bytes.len();
            for (i, &byte) in bytes.iter().enumerate() {
                self.written[i % U64_BYTES] = byte;
            }
        }

        // E5.4: the device was written exactly the low `size` bytes of
        // `value`.
        fn check_written(&self, value: u128, size: u128) {
            for i in 0..self.len {
                assert!(self.written[i] == low_byte(value, size, i), "E5.4");
            }
        }

        // The status E3.4 and E3.8 give for this device's answer.
        fn status(&self) -> i32 {
            if self.ok {
                STATUS_OK
            } else {
                STATUS_NOT_FOUND
            }
        }
    }

    /// E5.1-4: for any slot and any device (any read data, success or
    /// failure), `serve` calls the device at most once, never for an
    /// unsupported request; a read with a zeroed buffer of exactly `size`
    /// bytes at the slot's address, a write of exactly the low `size`
    /// bytes of the slot's value there; and completes with the device's
    /// result per E3 (one decode of that one slot drives all of it).
    #[kani::proof]
    #[kani::unwind(9)]
    fn proof_serve_any_slot_any_device() {
        let slot: Slot = kani::any();
        let mut device = RecordingDevice::new(kani::any(), kani::any());
        let (_, status, writes) = serve(&slot, |params: IoParams| device.access(params));
        assert!(device.calls <= 1, "E5.2: at most one device call");
        let mut completed = slot;
        let mut written = [false; SLOT_BYTES];
        store(&writes, &mut completed, &mut written);
        let stored = stored_status(&completed, &written);
        assert!(stored == status);
        match expected_request(&slot) {
            Expected::Unsupported => {
                assert!(device.calls == 0, "E5.2: no device call for Unsupported");
                assert!(stored == STATUS_NOT_FOUND, "E3.7");
                check_value_untouched(&written);
            }
            Expected::Read { address, size } => {
                assert!(device.calls == 1 && device.was_read, "E5.2");
                assert!(device.address == address, "E5.1: the slot's address");
                assert!(device.len as u128 == size, "E5.3: exactly size bytes");
                assert!(device.buffer_zeroed, "E5.3: zeroed before the call");
                assert!(stored == device.status(), "E3.4, E3.8");
                check_read_value(&completed, &written, size, device.read_data);
            }
            Expected::Write {
                address,
                size,
                value,
            } => {
                assert!(device.calls == 1 && !device.was_read, "E5.2");
                assert!(device.address == address, "E5.1: the slot's address");
                assert!(device.len as u128 == size, "E5.4: exactly size bytes");
                device.check_written(value, size);
                assert!(stored == device.status(), "E3.4, E3.8");
                check_value_untouched(&written);
            }
        }
    }

    /// E5.5: NOTIFY's vcpu is the slot itself, and only for a vCPU slot of
    /// this VM (below the vCPU count, which is at most 12); never a
    /// sideband slot, never anything the HSM's u16 truncation or its
    /// 16-bit map could turn into another slot.
    #[kani::proof]
    fn proof_notify_vcpu_any_slot() {
        let slot: usize = kani::any();
        let num_vcpus: usize = kani::any();
        let got = notify_vcpu(slot, num_vcpus);
        if num_vcpus <= VCPU_SLOTS && slot < num_vcpus {
            assert!(got == Some(slot as u32), "E5.5: its own slot");
        } else {
            assert!(got.is_none(), "E5.5: no notify for any other slot");
        }
        if let Some(vcpu) = got {
            assert!((vcpu as usize) < VCPU_SLOTS, "E5.5: never a sideband slot");
        }
    }

    fn any_item() -> acrn_async_ioreq_item {
        acrn_async_ioreq_item {
            address: kani::any(),
            value: kani::any(),
            size: kani::any(),
        }
    }

    fn any_batch() -> acrn_async_ioreqs {
        let mut batch = acrn_async_ioreqs {
            count: kani::any(),
            ..Default::default()
        };
        for item in batch.items.iter_mut() {
            *item = any_item();
        }
        batch
    }

    fn any_page() -> u64 {
        let page: u64 = kani::any();
        kani::assume(page & PAGE_OFFSET_MASK == 0);
        page
    }

    fn count_in_range(count: i32) -> bool {
        (0..=BATCH_MAX as i32).contains(&count)
    }

    /// E16.4-6, E16.8: any batch with a count outside 0..=8 is refused
    /// whole; otherwise there is one result per item, and result k is
    /// item k (the batch's array order, which the HSM makes newest first,
    /// kept as nbl_vmm dispatches it: no reversal); an item passes only if
    /// its size is 1, 2, 4 or 8, its last byte lies at or below 2^64 - 1
    /// and the page holding it is a registered bell page (asked about by
    /// its page address), and then carries its address, size and exactly
    /// the low `size` bytes of its value; a dropped item names why. Bell
    /// pages: any two pages.
    #[kani::proof]
    #[kani::unwind(9)]
    fn proof_decode_async_any_batch() {
        let batch = any_batch();
        let bell_pages = [any_page(), any_page()];
        let is_bell_page = |page: u64| {
            assert!(page & PAGE_OFFSET_MASK == 0, "E16.6: asks about a page");
            bell_pages.contains(&page)
        };
        let got = decode_async(&batch, is_bell_page);
        let count = batch.count;
        if !count_in_range(count) {
            assert!(got == Err(BatchCount(count)), "E16.4: refused whole");
            return;
        }
        let decoded = got.expect("E16.4: a count of 0 to 8 is decoded");
        let results = decoded.as_slice();
        assert!(
            results.len() as i64 == count as i64,
            "E16.4: one result per item"
        );
        // Result k at a fixed index (a symbolic index of the slice costs the
        // solver more): k < count, so every result is read.
        for k in 0..BATCH_MAX {
            if k as i32 >= count {
                continue;
            }
            check_async_result(results[k], &batch.items[k], &bell_pages);
        }
    }

    // E16.5, E16.8: `write` carries item's address, size and exactly the
    // low `size` bytes of its value.
    fn check_async_write(write: &AsyncWrite, item: &acrn_async_ioreq_item) {
        let size = item.size as u128;
        assert!(write.address == item.address, "E16.8: result k is item k");
        assert!(write.size as u128 == size, "E16.5");
        for i in 0..U64_BYTES {
            let expected = low_byte(item.value as u128, size, i);
            assert!(write.data[i] == expected, "E16.5");
        }
    }

    // E16.5-6, E16.6a, E16.8: `result` is what `item` decodes to.
    fn check_async_result(
        result: Result<AsyncWrite, AsyncDrop>,
        item: &acrn_async_ioreq_item,
        bell_pages: &[u64],
    ) {
        let size = item.size as u128;
        let access_ok = is_served_size(size) && last_byte_in_space(item.address as u128, size);
        let page = item.address & !PAGE_OFFSET_MASK;
        let on_a_bell = bell_pages.contains(&page);
        match result {
            Ok(write) => {
                assert!(access_ok, "E16.5");
                assert!(on_a_bell, "E16.6");
                check_async_write(&write, item);
            }
            Err(AsyncDrop::Access {
                address,
                size: dropped_size,
            }) => {
                assert!(!access_ok, "E16.5: dropped for its access only if bad");
                let same_item = address == item.address && dropped_size == item.size;
                assert!(same_item, "E16.8: result k is item k");
            }
            Err(AsyncDrop::NotABell { address }) => {
                assert!(!on_a_bell, "E16.6: dropped as no bell only if none");
                assert!(address == item.address, "E16.8: result k is item k");
            }
        }
    }

    /// E16.4: no item past `count` is read: two batches that differ only
    /// there decode alike.
    #[kani::proof]
    #[kani::unwind(9)]
    fn proof_decode_async_ignores_items_past_count() {
        let batch = any_batch();
        kani::assume(count_in_range(batch.count));
        let mut other_batch = batch;
        for k in 0..BATCH_MAX {
            if k as i32 >= batch.count {
                other_batch.items[k] = any_item();
            }
        }
        let bell_page: u64 = kani::any();
        let is_bell_page = |page: u64| page == bell_page;
        let decoded = decode_async(&batch, is_bell_page);
        let other_decoded = decode_async(&other_batch, is_bell_page);
        assert!(decoded == other_decoded, "E16.4");
    }
}
