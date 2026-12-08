// SPDX-License-Identifier: BSD-3-Clause

// Copyright 2026 Open Trust Group. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! OTG: what an irqfd raises in a user VM, in the encoding nebula's
//! VhmDevice reads from the HSM (spec E14, C5): an `acrn_msi_entry` whose
//! `msi_data` is all-ones is a wired interrupt, INTID `msi_addr`
//! (`Interrupt(msi_addr)`); any other is an ITS event, device `msi_addr`,
//! event `msi_data` (`InjectMsi`).

use super::vgic::ITS_TRANSLATER_OFFSET;

/// The MSI data that marks a wired interrupt.
pub const MSI_DATA_WIRED: u64 = u64::MAX;
/// The GIC INTID of SPI 0.
pub const GIC_SPI_BASE: u64 = 32;
/// The last GICv3 SPI INTID (1020 to 1023 are special).
pub const GIC_SPI_LAST: u64 = 1019;

/// A GSI route's source, as acrn sees it (`hypervisor::IrqSource`
/// carries the requester ID only on aarch64).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Source {
    /// Pin `pin` of the GIC: SPI `pin`.
    Gic { pin: u32 },
    /// A pin of another interrupt controller.
    OtherChip,
    /// An MSI the guest programmed: its address and data, and the PCI
    /// requester ID (bus << 8 | dev << 3 | func) of the device.
    Msi {
        address: u64,
        data: u32,
        requester_id: u32,
    },
}

/// Why a route is refused.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum IrqError {
    /// SPI INTID past 1019 (or no INTID at all).
    SpiOutOfRange(u32),
    /// Not the GIC.
    NotGic,
    /// An MSI, but the VM has no ITS.
    NoIts,
    /// An MSI whose address is not the ITS doorbell (GITS_TRANSLATER).
    NotItsDoorbell(u64),
}

impl std::fmt::Display for IrqError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            IrqError::SpiOutOfRange(pin) => write!(f, "SPI {pin} is past INTID {GIC_SPI_LAST}"),
            IrqError::NotGic => write!(f, "only GIC routes are supported"),
            IrqError::NoIts => write!(
                f,
                "an MSI needs an ITS: --irqchip kernel[allow-vgic-its]"
            ),
            IrqError::NotItsDoorbell(a) => write!(f, "MSI address {a:#x} is not the ITS doorbell"),
        }
    }
}

/// The (msi_addr, msi_data) the HSM hands nebula for `source`, in a VM
/// whose ITS is at `its` (spec E14.1-5): a GIC pin as (INTID 32 + pin,
/// all-ones), refused past INTID 1019; an MSI as (requester ID, data),
/// refused without an ITS or when its address is not the ITS's
/// GITS_TRANSLATER, as KVM's vITS refuses one; any other source refused.
pub fn msi_entry(source: Source, its: Option<u64>) -> Result<(u64, u64), IrqError> {
    match source {
        Source::Gic { pin } => {
            let intid = GIC_SPI_BASE + pin as u64;
            if intid > GIC_SPI_LAST {
                return Err(IrqError::SpiOutOfRange(pin));
            }
            Ok((intid, MSI_DATA_WIRED))
        }
        Source::OtherChip => Err(IrqError::NotGic),
        Source::Msi {
            address,
            data,
            requester_id,
        } => {
            let its = its.ok_or(IrqError::NoIts)?;
            if its.checked_add(ITS_TRANSLATER_OFFSET) != Some(address) {
                return Err(IrqError::NotItsDoorbell(address));
            }
            Ok((requester_id as u64, data as u64))
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const ITS: u64 = 0x4000_0000;

    #[test]
    fn a_gic_pin_is_a_wired_spi() {
        assert_eq!(msi_entry(Source::Gic { pin: 0 }, None), Ok((32, u64::MAX)));
        assert_eq!(msi_entry(Source::Gic { pin: 987 }, Some(ITS)), Ok((1019, u64::MAX)));
        assert_eq!(
            msi_entry(Source::Gic { pin: 988 }, None),
            Err(IrqError::SpiOutOfRange(988))
        );
        // No overflow for any pin.
        assert_eq!(
            msi_entry(Source::Gic { pin: u32::MAX }, None),
            Err(IrqError::SpiOutOfRange(u32::MAX))
        );
        assert_eq!(msi_entry(Source::OtherChip, Some(ITS)), Err(IrqError::NotGic));
    }

    #[test]
    fn an_msi_at_the_its_doorbell_is_an_its_event() {
        let msi = |address, data| Source::Msi {
            address,
            data,
            requester_id: 0x10,
        };
        assert_eq!(msi_entry(msi(0x4001_0040, 3), Some(ITS)), Ok((0x10, 3)));
        // The data is never all-ones, so never taken for a wired INTID.
        assert_eq!(
            msi_entry(msi(0x4001_0040, u32::MAX), Some(ITS)),
            Ok((0x10, 0xffff_ffff))
        );
        assert_eq!(
            msi_entry(msi(0x4001_0044, 3), Some(ITS)),
            Err(IrqError::NotItsDoorbell(0x4001_0044))
        );
        assert_eq!(
            msi_entry(msi(0xfee0_0000, 3), Some(ITS)),
            Err(IrqError::NotItsDoorbell(0xfee0_0000))
        );
        assert_eq!(msi_entry(msi(0x4001_0040, 3), None), Err(IrqError::NoIts));
        assert_eq!(
            msi_entry(msi(0x1_0040, 3), Some(u64::MAX)),
            Err(IrqError::NotItsDoorbell(0x1_0040))
        );
    }
}

#[cfg(kani)]
mod kani_proofs {
    //! Kani proof of the spec's E14.1-4 for `msi_entry`
    //! (design/acrn-spec-draft.md), written by the prover. Expected values
    //! from the spec, in u128, not from the module's constants: a GIC pin
    //! is SPI INTID 32 + pin, which GICv3 allows up to 1019; nebula reads
    //! msi_data all-ones as a wired INTID; the ITS doorbell is
    //! GITS_TRANSLATER at ITS base + 0x1_0040 (GICv3 architecture spec,
    //! ITS register map: translation frame at 0x1_0000, GITS_TRANSLATER at
    //! offset 0x40 in it).

    use super::msi_entry;
    use super::Source;

    const SPI_BASE: u128 = 32;
    const SPI_INTID_MAX: u128 = 1019;
    // nebula's msi_data for a wired INTID: all ones.
    const MSI_DATA_WIRED: u64 = u64::MAX;
    const GITS_TRANSLATER_OFFSET: u128 = 0x1_0040;
    // The kinds of Source any_source picks from.
    const SOURCE_KINDS: u8 = 3;

    type Entry = Result<(u64, u64), super::IrqError>;

    fn any_source() -> Source {
        match kani::any::<u8>() % SOURCE_KINDS {
            0 => Source::Gic { pin: kani::any() },
            1 => Source::OtherChip,
            _ => Source::Msi {
                address: kani::any(),
                data: kani::any(),
                requester_id: kani::any(),
            },
        }
    }

    // E14.1: a GIC pin raises (32 + pin, all-ones) when 32 + pin is at
    // most 1019, and is refused otherwise.
    fn check_gic_pin(got: Entry, pin: u32) {
        let intid = SPI_BASE + pin as u128;
        if intid <= SPI_INTID_MAX {
            assert!(got == Ok((intid as u64, MSI_DATA_WIRED)), "E14.1");
        } else {
            assert!(got.is_err(), "E14.1: past INTID 1019");
        }
    }

    // E14.3-5: an MSI raises (requester ID, data), never all-ones, only
    // with an ITS and only at its GITS_TRANSLATER.
    fn check_msi(got: Entry, its: Option<u64>, address: u64, data: u32, requester_id: u32) {
        let Some(its_base) = its else {
            assert!(got.is_err(), "E14.5: no ITS");
            return;
        };
        if its_base as u128 + GITS_TRANSLATER_OFFSET != address as u128 {
            assert!(got.is_err(), "E14.4: not the ITS doorbell");
            return;
        }
        assert!(got == Ok((requester_id as u64, data as u64)), "E14.3");
        if let Ok((_, msi_data)) = got {
            assert!(msi_data != MSI_DATA_WIRED, "E14.3: never all-ones");
        }
    }

    /// E14.1-5: for any source and any ITS placement (or none), a GIC pin
    /// raises (32 + pin, all-ones) when 32 + pin is at most 1019 and is
    /// refused otherwise (no overflow for any pin); another chip is
    /// refused; an MSI raises (requester ID, data), whose data is never
    /// all-ones, only with an ITS and only when its address is that ITS's
    /// GITS_TRANSLATER.
    #[kani::proof]
    fn proof_msi_entry_any_source() {
        let source = any_source();
        let its: Option<u64> = if kani::any() { Some(kani::any()) } else { None };
        let got = msi_entry(source, its);
        match source {
            Source::Gic { pin } => check_gic_pin(got, pin),
            Source::OtherChip => assert!(got.is_err(), "E14.2"),
            Source::Msi {
                address,
                data,
                requester_id,
            } => check_msi(got, its, address, data, requester_id),
        }
    }
}
