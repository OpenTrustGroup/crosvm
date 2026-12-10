// SPDX-License-Identifier: BSD-3-Clause

// Copyright 2026 Open Trust Group. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! OTG: which ioevents `acrn` can register as doorbells (spec E6, C3).
//!
//! Every virtio-pci device's notification page is a bell trap from before
//! the VM starts (nebula's trap-bell threads pass a write there on
//! asynchronously, and the vCPU goes on at once). A queue notify crosvm
//! registers there gets an HSM ioeventfd for the notify register, which
//! the HSM signals for an asynchronous write there. Only what both can
//! serve exactly is accepted.

use super::traps::Range;
use crate::Datamatch;
use crate::IoEventAddress;

/// The page a bell trap covers.
pub const BELL_PAGE: u64 = super::ioreq::BELL_PAGE;
/// The `len` of every HSM ioeventfd: the width of a virtio-pci queue
/// notify register.
pub const HSM_IOEVENTFD_LEN: u32 = 4;
/// crosvm's virtio-pci notify_off_multiplier (NOTIFY_OFF_MULTIPLIER,
/// devices/src/virtio/virtio_pci_device.rs): a dword per queue, so that each
/// queue has an address, and an ioeventfd, of its own.
pub const CROSVM_NOTIFY_OFF_MULTIPLIER: u32 = 4;
/// Where crosvm's virtio-pci notification region lies in BAR 0
/// (NOTIFICATION_BAR_OFFSET): a page of its own, holding the queue notify
/// registers and nothing else.
pub const VIRTIO_PCI_NOTIFICATION_OFFSET: u64 = 0x3000;
/// The PCI vendor ID of a virtio-pci device (virtio 1.2, 4.1.2.1;
/// VIRTIO_PCI_VENDOR_ID in virtio_pci_device.rs).
pub const VIRTIO_PCI_VENDOR_ID: u16 = 0x1af4;
/// The PCI device IDs of a virtio 1.x (modern) virtio-pci device: 0x1040
/// plus the virtio device ID (virtio 1.2, 4.1.2.1), the only kind crosvm
/// makes (VIRTIO_PCI_DEVICE_ID_BASE).
pub const VIRTIO_PCI_MODERN_DEVICE_IDS: std::ops::RangeInclusive<u16> = 0x1040..=0x107f;
/// The BAR crosvm puts a virtio-pci device's capabilities and notification
/// region in (CAPABILITIES_BAR_NUM in virtio_pci_device.rs).
pub const VIRTIO_PCI_CAPABILITIES_BAR: usize = 0;

/// Whether BAR `bar_index` of the PCI device `vendor_id`:`device_id` holds
/// a virtio-pci notification region: BAR 0 of a virtio 1.x device (spec
/// E6.3, E6.10). Other vendors' devices, legacy and vendor-defined virtio
/// IDs, and other BARs do not.
pub fn holds_virtio_notifications(vendor_id: u16, device_id: u16, bar_index: usize) -> bool {
    let is_virtio_vendor = vendor_id == VIRTIO_PCI_VENDOR_ID;
    let is_modern_virtio_device = VIRTIO_PCI_MODERN_DEVICE_IDS.contains(&device_id);
    let is_capabilities_bar = bar_index == VIRTIO_PCI_CAPABILITIES_BAR;
    is_virtio_vendor && is_modern_virtio_device && is_capabilities_bar
}

/// Why an ioevent cannot be a doorbell.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IoeventError {
    /// Port I/O: the HSM serves MMIO only.
    Pio,
    /// A datamatch: the HSM compares the full 64-bit value, whose bytes
    /// above the access size nebula leaves stale.
    Datamatch,
    /// A notify multiplier under the ioeventfd's length (or zero): queue
    /// registers would share addresses or ranges.
    Multiplier(u32),
    /// Not a notify register of crosvm's virtio-pci notification region:
    /// the page would hold something else.
    NotANotifyRegister(u64),
}

impl std::fmt::Display for IoeventError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            IoeventError::Pio => write!(f, "port I/O ioevents are not supported"),
            IoeventError::Datamatch => write!(f, "ioevents are Datamatch::AnyLength only"),
            IoeventError::Multiplier(m) => write!(f, "notify multiplier {m} is under 4"),
            IoeventError::NotANotifyRegister(a) => write!(
                f,
                "{a:#x} is not a queue notify register of a virtio-pci notification page"
            ),
        }
    }
}

/// A doorbell to set up: the bell trap's page and the HSM ioeventfd's
/// address and length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Bell {
    pub page: u64,
    pub addr: u64,
    pub len: u32,
}

/// Whether the ioevent at `addr` can be a doorbell, and which (spec
/// E6.1-3, E6.8): MMIO with `Datamatch::AnyLength` only; a notify
/// multiplier of at least the ioeventfd's length (4); a dword-aligned
/// address in a page that is a virtio-pci notification region -- the page
/// at offset 0x3000 of one of the `served` (bus) ranges, a BAR 0, which
/// holds the page whole. Anything else is refused, with no fallback.
pub fn registrable(
    addr: IoEventAddress,
    datamatch: Datamatch,
    served: &[Range],
    multiplier: u32,
) -> Result<Bell, IoeventError> {
    let addr = match addr {
        IoEventAddress::Mmio(mmio_addr) => mmio_addr,
        IoEventAddress::Pio(_) => return Err(IoeventError::Pio),
    };
    if datamatch != Datamatch::AnyLength {
        return Err(IoeventError::Datamatch);
    }
    if multiplier < HSM_IOEVENTFD_LEN {
        return Err(IoeventError::Multiplier(multiplier));
    }
    let page = addr & !(BELL_PAGE - 1);
    let is_notification_page = served.iter().any(|&bar0| bell_page(bar0) == Some(page));
    let dword_aligned = addr % HSM_IOEVENTFD_LEN as u64 == 0;
    if !dword_aligned || !is_notification_page {
        return Err(IoeventError::NotANotifyRegister(addr));
    }
    Ok(Bell {
        page,
        addr,
        len: HSM_IOEVENTFD_LEN,
    })
}

/// The bell page of a virtio-pci device whose BAR 0 is `bar0`: crosvm's
/// notification region, a page of its own at
/// `VIRTIO_PCI_NOTIFICATION_OFFSET` (spec E6.3). None if BAR 0 does not
/// hold that whole page.
pub fn bell_page(bar0: Range) -> Option<u64> {
    let page = bar0.base.checked_add(VIRTIO_PCI_NOTIFICATION_OFFSET)?;
    let page_end = page as u128 + BELL_PAGE as u128;
    let bar0_end = bar0.base as u128 + bar0.size as u128;
    let page_aligned = page % BELL_PAGE == 0;
    (page_aligned && page_end <= bar0_end).then_some(page)
}

/// `served` with every bell page that lies wholly inside one of its
/// ranges cut out of that range: what nebula traps synchronously, so that
/// no synchronous trap covers a bell (spec E6.4). A bell page that only
/// overlaps a range is left in it, for `trap_set` to refuse (E6.4 b). A
/// range that ends at or past 2^64 is passed on whole, for `trap_set` to
/// refuse as an overflow (E6.4 a; E9.6, where an end of exactly 2^64 is
/// one, Q10): cut, it could lose that overflow, and after the top page its
/// rest would start at 2^64 and wrap to address 0.
pub fn without_bell_pages(served: &[Range], bell_pages: &[u64]) -> Vec<Range> {
    let mut sync_ranges = Vec::new();
    for range in served {
        if reaches_the_end_of_the_address_space(range) {
            sync_ranges.push(*range);
            continue;
        }
        sync_ranges.extend(cut_pages(range, bell_pages));
    }
    sync_ranges
}

// Whether `range` ends at or past 2^64.
fn reaches_the_end_of_the_address_space(range: &Range) -> bool {
    let range_end = range.base as u128 + range.size as u128;
    let address_space_end = u64::MAX as u128 + 1;
    range_end >= address_space_end
}

fn holds_whole_page(range: &Range, page: u64) -> bool {
    let range_end = range.base as u128 + range.size as u128;
    let page_end = page as u128 + BELL_PAGE as u128;
    page >= range.base && page_end <= range_end
}

// The non-empty pieces of `range` around the bell pages it holds whole,
// in ascending order. `range` ends below 2^64. The pages are visited in
// ascending order, each once, by a walk of at most `bell_pages.len()`
// steps instead of a sort of a Vec, which Kani could not bound.
fn cut_pages(range: &Range, bell_pages: &[u64]) -> Vec<Range> {
    let mut pieces = Vec::new();
    let mut piece_start = range.base as u128;
    let mut previous_page = None;
    for _ in 0..bell_pages.len() {
        let Some(page) = next_page_inside(range, bell_pages, previous_page) else {
            break;
        };
        push_piece(&mut pieces, piece_start, page as u128);
        piece_start = page as u128 + BELL_PAGE as u128;
        previous_page = Some(page);
    }
    let range_end = range.base as u128 + range.size as u128;
    push_piece(&mut pieces, piece_start, range_end);
    pieces
}

// The lowest of `bell_pages` that `range` holds whole and that lies above
// `previous_page` (any, if None). Bell pages may overlap or repeat: the
// next one starts above the previous, not past its end.
fn next_page_inside(range: &Range, bell_pages: &[u64], previous_page: Option<u64>) -> Option<u64> {
    bell_pages
        .iter()
        .copied()
        .filter(|&page| holds_whole_page(range, page))
        .filter(|&page| previous_page.is_none_or(|previous| page > previous))
        .min()
}

// Adds [start, end) to `pieces` unless it is empty; both lie within the
// range being cut, which ends below 2^64.
fn push_piece(pieces: &mut Vec<Range>, start: u128, end: u128) {
    if end > start {
        pieces.push(Range {
            base: start as u64,
            size: (end - start) as u64,
        });
    }
}

#[cfg(test)]
mod tests {
    use super::super::traps::trap_set;
    use super::super::traps::TrapError;
    use super::*;

    fn r(base: u64, size: u64) -> Range {
        Range { base, size }
    }

    // E6.10 (O3): of the virtio vendor's devices, exactly the modern IDs
    // 0x1040..=0x107f have their notifications in BAR 0; the IDs just
    // outside (0x103f, e.g. a vendor-defined device, and 0x1080) do not,
    // nor does another vendor's device or another BAR. The IDs are written
    // out here, not taken from the code under test.
    #[test]
    fn e6_10_only_bar0_of_a_modern_virtio_device_holds_notifications() {
        const VIRTIO_VENDOR: u16 = 0x1af4;
        const REDHAT_VENDOR: u16 = 0x1b36;
        const FIRST_MODERN_ID: u16 = 0x1040;
        const LAST_MODERN_ID: u16 = 0x107f;
        const BAR0: usize = 0;
        const SHARED_MEMORY_BAR: usize = 2;
        let holds = holds_virtio_notifications;

        assert!(holds(VIRTIO_VENDOR, FIRST_MODERN_ID, BAR0));
        assert!(holds(VIRTIO_VENDOR, LAST_MODERN_ID, BAR0));
        assert!(!holds(VIRTIO_VENDOR, FIRST_MODERN_ID - 1, BAR0));
        assert!(!holds(VIRTIO_VENDOR, LAST_MODERN_ID + 1, BAR0));
        assert!(!holds(REDHAT_VENDOR, FIRST_MODERN_ID, BAR0));
        assert!(!holds(VIRTIO_VENDOR, FIRST_MODERN_ID, SHARED_MEMORY_BAR));
    }

    // Two virtio-pci devices' BAR 0 (32 KiB each) and the RTC.
    const SERVED: [Range; 3] = [
        Range {
            base: 0x2000,
            size: 0x1000,
        },
        Range {
            base: 0x200_0000,
            size: 0x8000,
        },
        Range {
            base: 0x200_8000,
            size: 0x8000,
        },
    ];

    #[test]
    fn a_notify_register_is_a_doorbell() {
        for (addr, page) in [
            (0x200_3000, 0x200_3000),
            (0x200_3004, 0x200_3000),
            (0x200_3ffc, 0x200_3000),
            (0x200_b008, 0x200_b000),
        ] {
            assert_eq!(
                registrable(IoEventAddress::Mmio(addr), Datamatch::AnyLength, &SERVED, 4),
                Ok(Bell { page, addr, len: 4 })
            );
        }
    }

    #[test]
    fn refuses_what_the_hsm_cannot_serve_exactly() {
        let reg = |addr, dm, m| registrable(addr, dm, &SERVED, m);
        assert_eq!(
            reg(IoEventAddress::Pio(0x3f8), Datamatch::AnyLength, 4),
            Err(IoeventError::Pio)
        );
        for dm in [
            Datamatch::U8(None),
            Datamatch::U16(Some(1)),
            Datamatch::U32(Some(0)),
            Datamatch::U64(None),
        ] {
            assert_eq!(
                reg(IoEventAddress::Mmio(0x200_3000), dm, 4),
                Err(IoeventError::Datamatch)
            );
        }
        // A zero multiplier puts every queue on one address.
        for multiplier in [0, 1, 2, 3] {
            assert_eq!(
                reg(
                    IoEventAddress::Mmio(0x200_3000),
                    Datamatch::AnyLength,
                    multiplier
                ),
                Err(IoeventError::Multiplier(multiplier))
            );
        }
        assert_eq!(CROSVM_NOTIFY_OFF_MULTIPLIER, 4);
    }

    #[test]
    fn the_page_must_be_a_notification_region() {
        let reg = |addr| registrable(IoEventAddress::Mmio(addr), Datamatch::AnyLength, &SERVED, 4);
        // Common config, device config, MSI-X of BAR 0.
        for addr in [0x200_0000, 0x200_2000, 0x200_4000] {
            assert_eq!(reg(addr), Err(IoeventError::NotANotifyRegister(addr)));
        }
        // Not dword aligned.
        assert_eq!(reg(0x200_3002), Err(IoeventError::NotANotifyRegister(0x200_3002)));
        // Not on the bus, or a BAR too short to hold the page.
        assert_eq!(reg(0x300_3000), Err(IoeventError::NotANotifyRegister(0x300_3000)));
        assert_eq!(
            registrable(
                IoEventAddress::Mmio(0x400_3000),
                Datamatch::AnyLength,
                &[r(0x400_0000, 0x3800)],
                4
            ),
            Err(IoeventError::NotANotifyRegister(0x400_3000))
        );
        // A BAR near 2^64 does not wrap.
        assert_eq!(
            registrable(
                IoEventAddress::Mmio(0x2000),
                Datamatch::AnyLength,
                &[r(u64::MAX - 0xfff, 0x1000)],
                4
            ),
            Err(IoeventError::NotANotifyRegister(0x2000))
        );
    }

    #[test]
    fn a_virtio_pci_bar0_has_its_notification_page_as_bell() {
        assert_eq!(bell_page(r(0x200_0000, 0x8000)), Some(0x200_3000));
        assert_eq!(bell_page(r(0x200_0000, 0x4000)), Some(0x200_3000));
        // Too small to hold the page, unaligned, or past the address space.
        assert_eq!(bell_page(r(0x200_0000, 0x3fff)), None);
        assert_eq!(bell_page(r(0x200_0800, 0x8000)), None);
        assert_eq!(bell_page(r(u64::MAX - 0x2fff, 0x3000)), None);
        // The address space's last page.
        let last_page = u64::MAX - 0xfff;
        assert_eq!(bell_page(r(u64::MAX - 0x3fff, 0x4000)), Some(last_page));
    }

    #[test]
    fn bell_pages_are_cut_out_of_the_synchronous_ranges() {
        let bar_a = r(0x200_0000, 0x8000);
        let bar_b = r(0x200_8000, 0x8000);
        let rtc = r(0x2000, 0x1000);
        let bells = [0x200_b000, 0x200_3000];
        assert_eq!(
            without_bell_pages(&[rtc, bar_a, bar_b], &bells),
            [
                rtc,
                r(0x200_0000, 0x3000),
                r(0x200_4000, 0x4000),
                r(0x200_8000, 0x3000),
                r(0x200_c000, 0x4000),
            ]
        );
        // A bell page at either end of a range leaves one piece; two
        // pages next to each other, the same page twice, none at all.
        let at_start = r(0x200_3000, 0x2000);
        assert_eq!(
            without_bell_pages(&[at_start], &[0x200_3000]),
            [r(0x200_4000, 0x1000)]
        );
        let at_end = r(0x200_2000, 0x2000);
        assert_eq!(
            without_bell_pages(&[at_end], &[0x200_3000, 0x200_3000]),
            [r(0x200_2000, 0x1000)]
        );
        let two_pages = r(0x200_3000, 0x2000);
        assert_eq!(
            without_bell_pages(&[two_pages], &[0x200_4000, 0x200_3000]),
            []
        );
        assert_eq!(without_bell_pages(&[bar_a], &[]), [bar_a]);
    }

    #[test]
    fn a_bell_page_only_overlapping_a_range_stays_in_it() {
        // `trap_set` refuses such a range with the bell page excluded.
        let half = r(0x200_3800, 0x1000);
        assert_eq!(without_bell_pages(&[half], &[0x200_3000]), [half]);
    }

    // Bell pages that overlap (an unaligned one, which only a caller other
    // than bell_page could hand in), given in any order and repeated, are
    // all cut out: nothing of either page stays in a piece.
    #[test]
    fn overlapping_bell_pages_are_all_cut_out() {
        let range = r(0x200_0000, 0x8000);
        let aligned = 0x200_3000;
        let unaligned = aligned + 0x800;
        let expected = [r(0x200_0000, 0x3000), r(unaligned + BELL_PAGE, 0x3800)];
        for pages in [
            [aligned, unaligned, aligned],
            [unaligned, aligned, unaligned],
        ] {
            assert_eq!(without_bell_pages(&[range], &pages), expected);
        }
    }

    // A bell page as the excluded range trap_set is given.
    fn bell_page_range(page: u64) -> Range {
        r(page, BELL_PAGE)
    }

    // E6.4 (a), E9.6: a served range that ends at or past 2^64 keeps its
    // overflow, whatever bell page it holds, so that trap_set refuses it;
    // no piece wraps to a low address.
    #[test]
    fn e6_4_a_a_range_ending_at_or_past_2_64_keeps_its_overflow() {
        // Found by the traps fuzzer: the top page held whole, the range
        // running 0x3212 bytes past 2^64.
        let top_page = u64::MAX - 0xfff;
        let past_the_top = r(0xffff_ffff_ffff_b212, 0x8000);
        let sync_ranges = without_bell_pages(&[past_the_top], &[top_page]);
        for piece in &sync_ranges {
            assert!(piece.base >= past_the_top.base, "{piece:x?} wrapped");
        }
        assert_eq!(
            trap_set(&sync_ranges, &[bell_page_range(top_page)]),
            Err(TrapError::Overflow(past_the_top))
        );
        // E9.6 (Q10): an end of exactly 2^64 is an overflow too, so a
        // range ending there is passed on whole, the top page included.
        let up_to_the_top = r(top_page - BELL_PAGE, 2 * BELL_PAGE);
        let sync_ranges = without_bell_pages(&[up_to_the_top], &[top_page]);
        assert_eq!(sync_ranges, [up_to_the_top]);
        assert_eq!(
            trap_set(&sync_ranges, &[bell_page_range(top_page)]),
            Err(TrapError::Overflow(up_to_the_top))
        );
        let last_page = r(top_page, BELL_PAGE);
        assert_eq!(without_bell_pages(&[last_page], &[top_page]), [last_page]);
        // A bell page below the top: the range still overflows.
        let lower_page = top_page - BELL_PAGE;
        let sync_ranges = without_bell_pages(&[past_the_top], &[lower_page]);
        for piece in &sync_ranges {
            assert!(piece.base >= past_the_top.base, "{piece:x?} wrapped");
        }
        assert!(matches!(
            trap_set(&sync_ranges, &[bell_page_range(lower_page)]),
            Err(TrapError::Overflow(_))
        ));
    }

    // E6.4 (b), E9a.5: a bell page a served range overlaps only partly
    // stays in the range, so trap_set, given the page as excluded,
    // refuses it.
    #[test]
    fn e6_4_b_a_partly_overlapped_bell_page_is_refused_by_trap_set() {
        const BELL: u64 = 0x200_3000;
        let half_over_the_page = r(BELL + 0x800, 0x1000);
        let sync_ranges = without_bell_pages(&[half_over_the_page], &[BELL]);
        assert_eq!(sync_ranges, [half_over_the_page]);
        assert!(matches!(
            trap_set(&sync_ranges, &[bell_page_range(BELL)]),
            Err(TrapError::Overlaps { .. })
        ));
    }

    // E6.4 (c): a BAR 0 that is not page-aligned has no bell page, so its
    // notify registers are refused (fail-closed, D3/E6.10).
    #[test]
    fn e6_4_c_an_unaligned_bar0_has_no_bell_page() {
        for misalignment in [0x4, 0x800, 0xffc] {
            let unaligned_bar0 = r(0x200_0000 + misalignment, 0x8000);
            assert_eq!(bell_page(unaligned_bar0), None);
            let notify_register = unaligned_bar0.base + VIRTIO_PCI_NOTIFICATION_OFFSET;
            assert_eq!(
                registrable(
                    IoEventAddress::Mmio(notify_register),
                    Datamatch::AnyLength,
                    &[unaligned_bar0],
                    HSM_IOEVENTFD_LEN
                ),
                Err(IoeventError::NotANotifyRegister(notify_register))
            );
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    //! Kani proofs of the spec's E6.1-4 and E6.8 for `registrable`,
    //! `bell_page` and `without_bell_pages` (design/acrn-spec-draft.md),
    //! written by the prover.
    //! The expected answers are worked out here from the spec in u128,
    //! never with the module's constants or helpers: the notification
    //! page lies at BAR 0 + 0x3000 and is one 4 KiB page (E6.3,
    //! virtio_pci_device.rs:263-265), the HSM ioeventfd's len is the
    //! notify register's width, 4 (E6.2), and the notify multiplier must
    //! be non-zero (E6.8) and, so that a length-4 range [addr, addr + 3]
    //! stays off the next queue's register (E6.2), at least 4.
    //! A page that a served range holds whole is cut out of it; one it
    //! only overlaps stays, for `trap_set` to refuse (E6.4 b); a range
    //! ending at or past 2^64 is passed on whole, for `trap_set` to refuse
    //! as an overflow (E6.4 a, Q10).

    use super::bell_page;
    use super::registrable;
    use super::without_bell_pages;
    use super::Bell;
    use crate::acrn_core::traps::Range;
    use crate::Datamatch;
    use crate::IoEventAddress;

    // crosvm's notification region: BAR 0 + 0x3000 (E6.3).
    const NOTIFICATION_OFFSET: u128 = 0x3000;
    // A page, the granule of a bell trap.
    const PAGE_BYTES: u128 = 0x1000;
    const PAGE_OFFSET_MASK: u128 = PAGE_BYTES - 1;
    const ADDRESS_SPACE_END: u128 = 1 << 64;
    // The width of a queue notify register and of its HSM ioeventfd (E6.2).
    const NOTIFY_REGISTER_BYTES: u32 = 4;
    // The kinds of Datamatch any_datamatch picks from.
    const DATAMATCH_KINDS: u8 = 5;
    // The most pieces without_bell_pages' harnesses can get: each page cut
    // out of a range splits one piece of it into at most two, so one range
    // and two pages make at most three, two ranges and one page four.
    const MAX_PIECES: usize = 4;

    fn any_range() -> Range {
        Range {
            base: kani::any(),
            size: kani::any(),
        }
    }

    fn any_option<T: kani::Arbitrary>() -> Option<T> {
        if kani::any() {
            Some(kani::any())
        } else {
            None
        }
    }

    fn any_datamatch() -> Datamatch {
        match kani::any::<u8>() % DATAMATCH_KINDS {
            0 => Datamatch::AnyLength,
            1 => Datamatch::U8(any_option()),
            2 => Datamatch::U16(any_option()),
            3 => Datamatch::U32(any_option()),
            _ => Datamatch::U64(any_option()),
        }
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

    // Whether the page at `page` lies wholly inside `range`.
    fn holds_whole_page(range: &Range, page: u128) -> bool {
        let (start, end) = bounds(range);
        start <= page && page + PAGE_BYTES <= end
    }

    // E6.3: the notification page of a BAR 0, the page at BAR 0 + 0x3000,
    // if it is a page of the address space (page-aligned, ending at or
    // below 2^64) and BAR 0 holds all of it.
    fn spec_bell_page(bar0: &Range) -> Option<u64> {
        let page = bar0.base as u128 + NOTIFICATION_OFFSET;
        let aligned = page & PAGE_OFFSET_MASK == 0;
        let in_address_space = page + PAGE_BYTES <= ADDRESS_SPACE_END;
        let is_a_page = aligned && in_address_space;
        (is_a_page && holds_whole_page(bar0, page)).then_some(page as u64)
    }

    /// E6.1-3, E6.8: for any address (MMIO or port), datamatch, notify
    /// multiplier and two bus ranges, an ioevent is a doorbell exactly
    /// when it is MMIO with Datamatch::AnyLength, the multiplier is at
    /// least 4, and the address is a dword in the page at 0x3000 of a bus
    /// range that holds that whole page; the doorbell is then that page,
    /// that address and an HSM ioeventfd of length 4.
    #[kani::proof]
    #[kani::unwind(3)]
    fn proof_registrable_any_ioevent() {
        let address: u64 = kani::any();
        let mmio: bool = kani::any();
        let ioevent_address = if mmio {
            IoEventAddress::Mmio(address)
        } else {
            IoEventAddress::Pio(address)
        };
        let datamatch = any_datamatch();
        let multiplier: u32 = kani::any();
        let served = [any_range(), any_range()];
        let got = registrable(ioevent_address, datamatch, &served, multiplier);
        let any_length = matches!(datamatch, Datamatch::AnyLength);
        if !mmio || !any_length {
            assert!(got.is_err(), "E6.1");
        }
        if multiplier == 0 {
            assert!(got.is_err(), "E6.8");
        }
        let page = address as u128 & !PAGE_OFFSET_MASK;
        let on_a_bell_page = served.iter().any(|range| {
            range.base as u128 + NOTIFICATION_OFFSET == page && holds_whole_page(range, page)
        });
        let dword_aligned = address % NOTIFY_REGISTER_BYTES as u64 == 0;
        let wide_enough = multiplier >= NOTIFY_REGISTER_BYTES;
        if mmio && any_length && wide_enough && dword_aligned && on_a_bell_page {
            let bell = Bell {
                page: page as u64,
                addr: address,
                len: NOTIFY_REGISTER_BYTES,
            };
            assert!(
                got == Ok(bell),
                "E6.2, E6.3: the page, the address, length 4"
            );
        } else {
            assert!(got.is_err(), "E6.1-3, E6.8: anything else is refused");
        }
    }

    /// E6.3: for any BAR 0 (any base and size), the bell page is the page
    /// at BAR 0 + 0x3000 when that is a page-aligned page BAR 0 holds
    /// whole, and there is none otherwise (a page past 2^64 included).
    #[kani::proof]
    fn proof_bell_page_any_bar0() {
        let bar0 = any_range();
        let got = bell_page(bar0);
        match spec_bell_page(&bar0) {
            Some(page) => assert!(got == Some(page), "E6.3: the page at BAR 0 + 0x3000"),
            None => assert!(
                got.is_none(),
                "E6.3: none unless BAR 0 holds that whole page"
            ),
        }
    }

    // E6.4 a: a served range that ends at or past 2^64 is passed on whole.
    fn passed_whole(range: &Range) -> bool {
        let (_, end) = bounds(range);
        end >= ADDRESS_SPACE_END
    }

    // E6.4: whether `byte` stays trapped synchronously: it lies in a
    // served range that is passed on whole (a) or in no bell page that
    // range holds whole (b).
    fn stays_synchronous(served: &[Range], bell_pages: &[u64], byte: u128) -> bool {
        served.iter().any(|range| {
            let cut_out = bell_pages.iter().any(|&page| {
                let page = page as u128;
                holds_whole_page(range, page) && page <= byte && byte < page + PAGE_BYTES
            });
            holds_byte(range, byte) && (passed_whole(range) || !cut_out)
        })
    }

    fn inside_a_served_range(piece: &Range, served: &[Range]) -> bool {
        let (start, end) = bounds(piece);
        served.iter().any(|range| {
            let (range_start, range_end) = bounds(range);
            range_start <= start && end <= range_end
        })
    }

    // Asserts that piece `index` of `pieces`, if there is one, lies inside a
    // served range, and returns whether it holds `byte`. Called once per
    // index, not in a loop, so that the harness's own loops stay within a
    // small unwind bound.
    fn check_piece(pieces: &[Range], index: usize, served: &[Range], byte: u128) -> bool {
        let Some(piece) = pieces.get(index) else {
            return false;
        };
        assert!(
            inside_a_served_range(piece, served),
            "E6.4: a piece of a served range"
        );
        holds_byte(piece, byte)
    }

    // Whether piece `index` of `pieces` is `range` itself.
    fn piece_is(pieces: &[Range], index: usize, range: &Range) -> bool {
        pieces.get(index) == Some(range)
    }

    // E6.4 a: a range passed on whole is one of the pieces, unchanged, so
    // that trap_set still sees its overflow.
    fn check_kept_whole(pieces: &[Range], range: &Range) {
        if !passed_whole(range) {
            return;
        }
        // Indices 0 to MAX_PIECES - 1: every piece is looked at.
        let kept = piece_is(pieces, 0, range)
            || piece_is(pieces, 1, range)
            || piece_is(pieces, 2, range)
            || piece_is(pieces, 3, range);
        assert!(
            kept,
            "E6.4 a: a range ending at or past 2^64 is passed on whole"
        );
    }

    // E6.4 for any `RANGES` served ranges and any `PAGES` bell pages (any
    // addresses, in any order, equal, overlapping or not): the synchronous
    // ranges are pieces of the served ranges, at most `PAGES + 1` per
    // range; a range that ends at or past 2^64 is one of them unchanged
    // (a); and any byte lies in one of them exactly when it lies in a
    // served range that is passed on whole or in no bell page that range
    // holds whole. So a bell page a range holds whole is never trapped
    // synchronously from it, and one it only overlaps stays (b), for
    // `trap_set` to refuse.
    fn check_without_bell_pages<const RANGES: usize, const PAGES: usize>() {
        let served: [Range; RANGES] = [(); RANGES].map(|_| any_range());
        let bell_pages: [u64; PAGES] = kani::any();
        let pieces = without_bell_pages(&served, &bell_pages);
        let max_pieces = RANGES * (PAGES + 1);
        assert!(
            pieces.len() <= max_pieces,
            "E6.4: at most one piece more than pages a range"
        );
        for range in &served {
            check_kept_whole(&pieces, range);
        }
        let byte = kani::any::<u64>() as u128;
        // Indices 0 to MAX_PIECES - 1: every piece is checked.
        let in_a_piece = check_piece(&pieces, 0, &served, byte)
            | check_piece(&pieces, 1, &served, byte)
            | check_piece(&pieces, 2, &served, byte)
            | check_piece(&pieces, 3, &served, byte);
        let expected = stays_synchronous(&served, &bell_pages, byte);
        assert!(
            in_a_piece == expected,
            "E6.4: exactly the served bytes off the bell pages"
        );
    }

    // without_bell_pages' harnesses are split by shape: two served ranges
    // and two bell pages ran out of memory (46 GB after 6 minutes). One
    // range with two pages covers the walk over pages (order, repeats,
    // overlaps); two ranges with one page cover the walk over ranges.
    // They take about 4 and 10 minutes, and the two-range one peaks at
    // 20.4 GiB, so they are named full_size_* and run in the nightly set,
    // whose CI runner needs about 21 GiB of memory (README.otg.md). The
    // traps fuzzer covers longer lists.

    /// E6.4 (a, b) for one served range and two bell pages.
    #[kani::proof]
    #[kani::unwind(4)]
    fn full_size_without_bell_pages_one_range_two_pages() {
        check_without_bell_pages::<1, 2>();
    }

    /// E6.4 (a, b) for two served ranges and one bell page.
    #[kani::proof]
    #[kani::unwind(4)]
    fn full_size_without_bell_pages_two_ranges_one_page() {
        check_without_bell_pages::<2, 1>();
    }
}
