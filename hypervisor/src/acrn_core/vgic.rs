// SPDX-License-Identifier: BSD-3-Clause

// Copyright 2026 Open Trust Group. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! OTG: where nebula emulates a user VM's GICv3 and ITS, and the ranges
//! that must never be trapped for the device model: memory, the vGIC
//! frames, what nebula's UOS vmm serves itself, and the addresses past the
//! VM's IPA size (spec E9a.5, E14.8; C6).

use super::fdt::Gic;
use super::traps::Range;

// Where arch::aarch64 describes the GIC to the guest (aarch64/src/lib.rs,
// AARCH64_GIC_*); the KVM and GenieZone irqchips repeat these constants
// in the same way.
/// The distributor's size.
pub const GICD_SIZE: u64 = 0x1_0000;
/// The distributor's base, right below 1 GiB.
pub const GICD_BASE: u64 = 0x4000_0000 - GICD_SIZE;
/// One vCPU's redistributor frames, below the distributor.
pub const GICR_STRIDE: u64 = 0x2_0000;
/// The ITS's base, at 1 GiB.
pub const ITS_BASE: u64 = 0x4000_0000;
/// The ITS's size.
pub const ITS_SIZE: u64 = 0x2_0000;
/// The ITS's doorbell, GITS_TRANSLATER, the address of every MSI the
/// guest may program for it.
pub const ITS_TRANSLATER_OFFSET: u64 = 0x1_0040;

/// The most vCPUs `place` lays redistributors out for: the HSM's
/// MAX_NUM_CPUS.
pub const MAX_GIC_VCPUS: usize = 14;

/// A `VgicSpec`: where nebula places the UOS's GICv3.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Vgic {
    pub gicd_paddr: u64,
    pub gicr_paddr: u64,
    /// Where nebula emulates a GICv3 ITS for the VM, if it should. MSIs
    /// then reach the VM as LPIs the guest maps through that ITS.
    pub its_paddr: Option<u64>,
}

impl Vgic {
    /// The distributor's range.
    pub fn gicd(&self) -> Range {
        Range {
            base: self.gicd_paddr,
            size: GICD_SIZE,
        }
    }

    /// The redistributors' range for `num_vcpus` vCPUs.
    pub fn gicr(&self, num_vcpus: usize) -> Range {
        Range {
            base: self.gicr_paddr,
            size: GICR_STRIDE * num_vcpus as u64,
        }
    }

    /// The ITS's range, if there is one.
    pub fn its(&self) -> Option<Range> {
        self.its_paddr.map(|base| Range {
            base,
            size: ITS_SIZE,
        })
    }
}

/// Why no vGIC could be placed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PlaceError(pub usize);

impl std::fmt::Display for PlaceError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "no vGIC for {} vCPUs: 1 to {MAX_GIC_VCPUS}", self.0)
    }
}

/// The vGIC for `num_vcpus` vCPUs (1 to 14), with an ITS if `its`, where
/// arch::aarch64 describes it: the distributor right below 1 GiB, a
/// redistributor frame per vCPU below it, the ITS at 1 GiB (spec E14.8).
pub fn place(num_vcpus: usize, its: bool) -> Result<Vgic, PlaceError> {
    if num_vcpus == 0 || num_vcpus > MAX_GIC_VCPUS {
        return Err(PlaceError(num_vcpus));
    }
    Ok(Vgic {
        gicd_paddr: GICD_BASE,
        gicr_paddr: GICD_BASE - GICR_STRIDE * num_vcpus as u64,
        its_paddr: its.then_some(ITS_BASE),
    })
}

/// How the device tree's GIC differs from the vGIC nebula is told to
/// emulate.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum GicError {
    /// Its `reg` is not [(gicd, 64 KiB), (gicr, 128 KiB per vCPU)].
    Reg(Vec<Range>),
    /// An ITS where the vGIC has none, or none where it has one: how many
    /// the tree has.
    ItsCount(usize),
    /// The ITS's `reg` is not [(its, 128 KiB)], or the controller does not
    /// map its children's addresses as they are (an empty `ranges`).
    ItsReg(Vec<Range>),
}

impl std::fmt::Display for GicError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            GicError::Reg(r) => write!(f, "the GIC's reg {r:x?} is not the vGIC nebula emulates"),
            GicError::ItsCount(n) => write!(f, "{n} ITS nodes; the vGIC does not match"),
            GicError::ItsReg(r) => write!(f, "the ITS's reg {r:x?} is not the vGIC's ITS"),
        }
    }
}

/// Checks that the device tree's GIC (`fdt::read_back`, which found it at
/// `/intc` as `arm,gic-v3`) is exactly the vGIC nebula is told to emulate
/// (spec E10.3-4): its `reg` is the distributor and the redistributors of
/// `num_vcpus` vCPUs and nothing more; it has an ITS (`/intc/msic`)
/// exactly when the vGIC has one, whose `reg` is the ITS, under an empty
/// `ranges`.
pub fn check(gic: &Gic, vgic: &Vgic, num_vcpus: usize) -> Result<(), GicError> {
    if gic.reg != [vgic.gicd(), vgic.gicr(num_vcpus)] {
        return Err(GicError::Reg(gic.reg.clone()));
    }
    match (vgic.its(), &gic.its) {
        (None, None) => Ok(()),
        (Some(range), Some(reg)) => {
            if gic.ranges_empty && *reg == [range] {
                Ok(())
            } else {
                Err(GicError::ItsReg(reg.clone()))
            }
        }
        (_, tree_its) => {
            let its_nodes_in_tree = if tree_its.is_some() { 1 } else { 0 };
            Err(GicError::ItsCount(its_nodes_in_tree))
        }
    }
}

/// What nebula's UOS vmm serves itself for a VM it boots from a
/// configuration (garnet/lib/machina), one page each at least. Every one
/// lies at or above 32 GiB, past the IPA size crosvm uses
/// (`ACRN_IPA_BITS`), so the IPA tail of `excluded` covers them too; they
/// are listed by name so that a trap on one is named in the error.
pub const NEBULA_SERVED: [(&str, u64); 11] = [
    // ipc_channel.cc kIpcChannelBase
    ("ipc channel", 0x8_0000_0000),
    // gpu_ping.cc kGpuPingFifoBase
    ("gpu ping", 0x8_8000_a000),
    // gpu_scheduler.cc kShareMemBase
    ("gpu scheduler", 0x8_8000_b000),
    // cross_vm_lock.cc kCrossVMLockMemBase
    ("cross-VM lock", 0x8_a000_a000),
    // mmio_bus.h kMmioPhysStart
    ("machina mmio bus", 0xa_0000_0000),
    // pv_block.h kPvBlockMmioBase
    ("pv-block", 0xa_1000_0000),
    // remoteproc.cc kRprocDeviceMmioBase
    ("rproc mmio", 0xb_0000_0000),
    // remoteproc.cc kRprocDeviceShmBase
    ("rproc shared memory", 0xc_0000_0000),
    // mem_controller_impl.cc kMemControllerMmioBase
    ("mem controller", 0xd_1000_0000),
    // address.h kPciMmioBarPhysBase (arm64)
    ("machina pci bars", 0xf_b000_0000),
    // address.h kPl011PhysBase
    ("pl011", 0xf_fff3_2000),
];

/// The IPA size of a crosvm VM under nebula, in bits: 32 GiB. crosvm's
/// MMIO pools end here, and everything nebula's UOS vmm serves itself
/// starts here (`NEBULA_SERVED`, the IPC channel at 0x8_0000_0000): the
/// margin is zero, and the IPA size must not grow (spec E9a.6).
pub const ACRN_IPA_BITS: u8 = 35;

/// The ranges no trap may cover (spec E9a.5): every RAM region, the vGIC
/// distributor, the redistributors of `num_vcpus` vCPUs, the ITS (if
/// any), what nebula serves itself and everything from 2^`ipa_bits` up.
pub fn excluded(ram: &[Range], vgic: &Vgic, num_vcpus: usize, ipa_bits: u8) -> Vec<Range> {
    let mut ranges: Vec<Range> = ram.to_vec();
    ranges.push(vgic.gicd());
    ranges.push(vgic.gicr(num_vcpus));
    ranges.extend(vgic.its());
    ranges.extend(NEBULA_SERVED.iter().map(|&(_, base)| Range {
        base,
        size: super::traps::PAGE,
    }));
    ranges.extend(past_ipa(ipa_bits));
    ranges
}

// The addresses from 2^`ipa_bits` to the end of the address space, if
// there are any.
fn past_ipa(ipa_bits: u8) -> Option<Range> {
    if u32::from(ipa_bits) >= u64::BITS {
        return None;
    }
    let ipa_end = 1u64 << ipa_bits;
    // 2^64 - ipa_end, which does not fit a u64 but wraps to it.
    let size_to_the_end = 0u64.wrapping_sub(ipa_end);
    Some(Range {
        base: ipa_end,
        size: size_to_the_end,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    // MAX_GIC_VCPUS is the HSM's MAX_NUM_CPUS (uapi/acrn.h, as bindgen
    // renders it).
    #[test]
    fn redistributors_are_laid_out_for_the_hsms_cpu_count() {
        assert_eq!(
            MAX_GIC_VCPUS,
            crate::acrn_core::bindings::MAX_NUM_CPUS as usize
        );
    }

    #[test]
    fn places_the_vgic_where_arch_describes_it() {
        assert_eq!(
            place(1, false),
            Ok(Vgic {
                gicd_paddr: 0x3fff_0000,
                gicr_paddr: 0x3ffd_0000,
                its_paddr: None
            })
        );
        assert_eq!(
            place(4, true),
            Ok(Vgic {
                gicd_paddr: 0x3fff_0000,
                gicr_paddr: 0x3ff7_0000,
                its_paddr: Some(0x4000_0000)
            })
        );
        assert_eq!(place(14, false).unwrap().gicr_paddr, 0x3fff_0000 - 14 * 0x2_0000);
        assert_eq!(place(0, false), Err(PlaceError(0)));
        assert_eq!(place(15, true), Err(PlaceError(15)));
    }

    #[test]
    fn excludes_ram_the_vgic_nebula_and_the_ipa_tail() {
        let vgic = place(2, true).unwrap();
        let ram = Range {
            base: 0x2_3800_0000,
            size: 0x2000_0000,
        };
        let ranges = excluded(&[ram], &vgic, 2, 35);
        assert_eq!(ranges[0], ram);
        assert_eq!(
            ranges[1],
            Range {
                base: 0x3fff_0000,
                size: 0x1_0000
            }
        );
        assert_eq!(
            ranges[2],
            Range {
                base: 0x3ffb_0000,
                size: 0x4_0000
            }
        );
        assert_eq!(
            ranges[3],
            Range {
                base: 0x4000_0000,
                size: 0x2_0000
            }
        );
        // The tail [2^35, 2^64), its size wrapping to the end.
        assert_eq!(
            ranges.last(),
            Some(&Range {
                base: 0x8_0000_0000,
                size: 0xffff_fff8_0000_0000
            })
        );
        assert_eq!(ranges.len(), 4 + NEBULA_SERVED.len() + 1);
    }

    // The IPA size is pinned: crosvm's pools end at 2^ACRN_IPA_BITS and
    // nebula's own devices start there (the IPC channel at 32 GiB,
    // garnet/lib/machina/ipc_channel.cc).
    #[test]
    fn the_ipa_size_ends_where_nebula_starts() {
        const { assert!(ACRN_IPA_BITS <= 35) };
        let lowest = NEBULA_SERVED.iter().map(|&(_, base)| base).min().unwrap();
        assert!(1u64 << ACRN_IPA_BITS <= lowest);
    }

    fn gic_info(reg: Vec<Range>, its: Option<Vec<Range>>, ranges_empty: bool) -> Gic {
        Gic {
            reg,
            ranges_empty,
            its,
        }
    }

    fn r(base: u64, size: u64) -> Range {
        Range { base, size }
    }

    // E10.3: /intc's reg is the vGIC's distributor and redistributors
    // and nothing more.
    #[test]
    fn e10_3_the_gic_reg_is_exactly_the_vgic() {
        let vgic = place(2, false).unwrap();
        let reg = vec![r(0x3fff_0000, 0x1_0000), r(0x3ffb_0000, 0x4_0000)];
        assert_eq!(check(&gic_info(reg.clone(), None, false), &vgic, 2), Ok(()));
        // The redistributors of another vCPU count.
        assert_eq!(
            check(&gic_info(reg.clone(), None, false), &vgic, 1),
            Err(GicError::Reg(reg.clone()))
        );
        // Anything more, less or reordered.
        let mut more = reg.clone();
        more.push(r(0x2c00_0000, 0x2000));
        assert!(matches!(
            check(&gic_info(more, None, false), &vgic, 2),
            Err(GicError::Reg(_))
        ));
        assert!(matches!(
            check(&gic_info(reg[..1].to_vec(), None, false), &vgic, 2),
            Err(GicError::Reg(_))
        ));
        assert!(matches!(
            check(&gic_info(vec![reg[1], reg[0]], None, false), &vgic, 2),
            Err(GicError::Reg(_))
        ));
        assert!(matches!(
            check(&gic_info(vec![], None, false), &vgic, 2),
            Err(GicError::Reg(_))
        ));
    }

    // E10.4: an ITS iff the vGIC has one, at the vGIC's ITS, under an
    // empty ranges.
    #[test]
    fn e10_4_an_its_iff_the_vgic_has_one() {
        let vgic = place(2, true).unwrap();
        let reg = vec![r(0x3fff_0000, 0x1_0000), r(0x3ffb_0000, 0x4_0000)];
        let its = vec![r(0x4000_0000, 0x2_0000)];
        assert_eq!(
            check(&gic_info(reg.clone(), Some(its.clone()), true), &vgic, 2),
            Ok(())
        );
        // The ITS elsewhere, more than the ITS, or not mapped as it is.
        let moved = vec![r(0x4002_0000, 0x2_0000)];
        assert_eq!(
            check(&gic_info(reg.clone(), Some(moved.clone()), true), &vgic, 2),
            Err(GicError::ItsReg(moved))
        );
        let mut two = its.clone();
        two.push(r(0x5000_0000, 0x2_0000));
        assert!(matches!(
            check(&gic_info(reg.clone(), Some(two), true), &vgic, 2),
            Err(GicError::ItsReg(_))
        ));
        assert_eq!(
            check(&gic_info(reg.clone(), Some(its.clone()), false), &vgic, 2),
            Err(GicError::ItsReg(its.clone()))
        );
        // Presence must match.
        assert_eq!(
            check(&gic_info(reg.clone(), None, true), &vgic, 2),
            Err(GicError::ItsCount(0))
        );
        let no_its = place(2, false).unwrap();
        assert_eq!(
            check(&gic_info(reg.clone(), None, false), &no_its, 2),
            Ok(())
        );
        assert_eq!(
            check(&gic_info(reg, Some(its), true), &no_its, 2),
            Err(GicError::ItsCount(1))
        );
    }

    // A tree laid out as arch::aarch64's create_fdt lays one out for a
    // user VM (aarch64/src/fdt.rs: the root's properties, create_gic_node,
    // the memory, cpus, timer, psci and pci nodes, __symbols__), written
    // with cros_fdt as arch writes it. Not arch's own output: the aarch64
    // crate builds on aarch64 only.
    fn arch_like_tree(num_vcpus: u64, its: bool) -> Vec<u8> {
        let mut fdt = cros_fdt::Fdt::new(&[]);
        let root = fdt.root_mut();
        root.set_prop("interrupt-parent", 1u32).unwrap();
        root.set_prop("compatible", "linux,dummy-virt").unwrap();
        root.set_prop("#address-cells", 2u32).unwrap();
        root.set_prop("#size-cells", 2u32).unwrap();
        let mem = root.subnode_mut("memory").unwrap();
        mem.set_prop("device_type", "memory").unwrap();
        mem.set_prop("reg", &[0x2_3800_0000u64, 0x2000_0000])
            .unwrap();
        let cpus = root.subnode_mut("cpus").unwrap();
        cpus.set_prop("#address-cells", 1u32).unwrap();
        cpus.set_prop("#size-cells", 0u32).unwrap();
        for i in 0..num_vcpus as u32 {
            let cpu = cpus.subnode_mut(&format!("cpu@{i:x}")).unwrap();
            cpu.set_prop("device_type", "cpu").unwrap();
            cpu.set_prop("compatible", "arm,armv8").unwrap();
            cpu.set_prop("reg", i).unwrap();
        }
        let intc = root.subnode_mut("intc").unwrap();
        intc.set_prop("compatible", "arm,gic-v3").unwrap();
        intc.set_prop("#interrupt-cells", 3u32).unwrap();
        intc.set_prop("interrupt-controller", ()).unwrap();
        intc.set_prop(
            "reg",
            &[
                GICD_BASE,
                GICD_SIZE,
                GICD_BASE - GICR_STRIDE * num_vcpus,
                GICR_STRIDE * num_vcpus,
            ],
        )
        .unwrap();
        intc.set_prop("phandle", 1u32).unwrap();
        intc.set_prop("#address-cells", 2u32).unwrap();
        intc.set_prop("#size-cells", 2u32).unwrap();
        if its {
            intc.set_prop("ranges", ()).unwrap();
            let msic = intc.subnode_mut("msic").unwrap();
            msic.set_prop("compatible", "arm,gic-v3-its").unwrap();
            msic.set_prop("msi-controller", ()).unwrap();
            msic.set_prop("phandle", 3u32).unwrap();
            msic.set_prop("reg", &[ITS_BASE, ITS_SIZE]).unwrap();
        }
        let timer = root.subnode_mut("timer").unwrap();
        timer.set_prop("compatible", "arm,armv8-timer").unwrap();
        timer.set_prop("always-on", ()).unwrap();
        let psci = root.subnode_mut("psci").unwrap();
        psci.set_prop("compatible", "arm,psci-0.2").unwrap();
        psci.set_prop("method", "smc").unwrap();
        let pci = root.subnode_mut("pci").unwrap();
        pci.set_prop("compatible", "pci-host-cam-generic").unwrap();
        pci.set_prop("device_type", "pci").unwrap();
        pci.set_prop("#address-cells", 3u32).unwrap();
        pci.set_prop("#size-cells", 2u32).unwrap();
        pci.set_prop("reg", &[0x1_0000u64, 0x100_0000]).unwrap();
        pci.set_prop("linux,pci-probe-only", 1u32).unwrap();
        root.subnode_mut("__symbols__")
            .unwrap()
            .set_prop("intc", "/intc")
            .unwrap();
        fdt.finish().unwrap()
    }

    // Arch's tree for `num_vcpus` vCPUs, with an ITS if `its`, describes the
    // vGIC `place` gives and no other.
    fn check_arch_tree(num_vcpus: usize, its: bool) {
        let blob = arch_like_tree(num_vcpus as u64, its);
        let gic = crate::acrn_core::fdt::read_back(&blob).unwrap();
        let vgic = place(num_vcpus, its).unwrap();
        assert_eq!(check(&gic, &vgic, num_vcpus), Ok(()), "{num_vcpus} {its}");
        let other_its = place(num_vcpus, !its).unwrap();
        assert!(check(&gic, &other_its, num_vcpus).is_err());
        if num_vcpus > 1 {
            let fewer_vcpus = place(num_vcpus - 1, its).unwrap();
            assert!(check(&gic, &fewer_vcpus, num_vcpus - 1).is_err());
        }
    }

    // E10.3-4 end to end: arch's tree, read back (spec E7), describes
    // exactly the vGIC `place` gives, for every vCPU count, with and
    // without an ITS; and no other vGIC.
    #[test]
    fn e10_3_4_arch_tree_matches_the_placed_vgic() {
        for num_vcpus in 1..=MAX_GIC_VCPUS {
            for its in [false, true] {
                check_arch_tree(num_vcpus, its);
            }
        }
    }
}

#[cfg(kani)]
mod kani_proofs {
    //! Kani proofs of the spec's E14.8 (`place`) and E9a.5 (`excluded`)
    //! (design/acrn-spec-draft.md), written by the prover. Expected
    //! addresses from the spec (E14.8, aarch64/src/lib.rs as the spec
    //! lists it: GICD 0x3fff_0000 + 64 KiB, GICR 128 KiB per vCPU below
    //! it, ITS 0x4000_0000 + 128 KiB), in u128, not from the module's
    //! constants.

    use super::excluded;
    use super::place;
    use super::Vgic;
    use crate::acrn_core::traps::Range;

    const GICD: u128 = 0x4000_0000 - 0x1_0000;
    const GICD_SIZE: u128 = 0x1_0000;
    const GICR_PER_VCPU: u128 = 0x2_0000;
    const ITS: u128 = 0x4000_0000;
    const ITS_SIZE: u128 = 0x2_0000;
    // E14.8: a vGIC is placed for 1 to 14 vCPUs.
    const MAX_VCPUS: usize = 14;
    const ADDRESS_SPACE_END: u128 = 1 << 64;

    // The redistributors' base for `num_vcpus` vCPUs: right below GICD.
    fn gicr_base(num_vcpus: usize) -> u128 {
        GICD - GICR_PER_VCPU * num_vcpus as u128
    }

    fn spec_vgic(num_vcpus: usize, its: bool) -> Vgic {
        Vgic {
            gicd_paddr: GICD as u64,
            gicr_paddr: gicr_base(num_vcpus) as u64,
            its_paddr: if its { Some(ITS as u64) } else { None },
        }
    }

    /// E14.8: for any vCPU count and ITS choice, a vGIC is placed exactly
    /// for 1 to 14 vCPUs, with the distributor at 1 GiB - 64 KiB, the
    /// redistributors 128 KiB per vCPU right below it and the ITS at 1 GiB
    /// exactly when asked for.
    #[kani::proof]
    fn proof_place_any_count() {
        let num_vcpus: usize = kani::any();
        let its: bool = kani::any();
        let got = place(num_vcpus, its);
        if (1..=MAX_VCPUS).contains(&num_vcpus) {
            assert!(got == Ok(spec_vgic(num_vcpus, its)), "E14.8");
        } else {
            assert!(got.is_err(), "E14.8: 1 to 14 vCPUs");
        }
    }

    // The ranges E9a.5 requires in `excluded`.
    #[derive(Clone, Copy)]
    enum Required {
        Ram,
        Gicd,
        Gicr,
        Its,
        IpaTail,
    }

    // [start, end) of the `required` range, in u128; empty for an ITS the
    // VM does not have and for an IPA tail past 2^64.
    fn required_bounds(
        required: Required,
        ram: &Range,
        num_vcpus: usize,
        its: bool,
        ipa_bits: u8,
    ) -> (u128, u128) {
        let ram_start = ram.base as u128;
        let gicr_start = gicr_base(num_vcpus);
        match required {
            Required::Ram => (ram_start, ram_start + ram.size as u128),
            Required::Gicd => (GICD, GICD + GICD_SIZE),
            Required::Gicr => (gicr_start, gicr_start + GICR_PER_VCPU * num_vcpus as u128),
            Required::Its if its => (ITS, ITS + ITS_SIZE),
            Required::IpaTail if u32::from(ipa_bits) < u64::BITS => {
                (1u128 << ipa_bits, ADDRESS_SPACE_END)
            }
            _ => (0, 0),
        }
    }

    // Whether any of `ranges` holds `byte`.
    fn held_by_any(ranges: &[Range], byte: u128) -> bool {
        let mut held = false;
        for i in 0..ranges.len() {
            let range = ranges[i];
            let start = range.base as u128;
            held |= start <= byte && byte < start + range.size as u128;
        }
        held
    }

    // The `required` range of E9a.5, for any RAM region, 1 to 14 vCPUs,
    // with and without an ITS and each IPA size in `ipa_sizes`: any byte
    // of it lies in some excluded range. A symbolic byte, so every byte is
    // covered; the union is what E9.7 needs (a trap covering that byte
    // covers part of the excluded range holding it). The ITS choice and
    // the IPA size are concrete iterations: they decide how many ranges
    // `excluded` returns, and a symbolic length ran out of memory at 35 GB
    // (all 256 IPA sizes were still in symbolic execution after 20
    // minutes).
    fn excluded_covers(required: Required, ipa_sizes: &[u8]) {
        let ram = Range {
            base: kani::any(),
            size: kani::any(),
        };
        let num_vcpus: usize = kani::any();
        kani::assume((1..=MAX_VCPUS).contains(&num_vcpus));
        let byte: u128 = kani::any::<u64>() as u128;
        for its in [false, true] {
            for &ipa_bits in ipa_sizes {
                check_byte_excluded(required, &ram, num_vcpus, its, ipa_bits, byte);
            }
        }
    }

    // E9a.5 for one ITS choice and IPA size: if `byte` lies in the
    // `required` range, an excluded range holds it.
    fn check_byte_excluded(
        required: Required,
        ram: &Range,
        num_vcpus: usize,
        its: bool,
        ipa_bits: u8,
        byte: u128,
    ) {
        let (start, end) = required_bounds(required, ram, num_vcpus, its, ipa_bits);
        let vgic = spec_vgic(num_vcpus, its);
        // Built for every case, not under the byte's guard: the same
        // check, but half the symbolic-execution time.
        let excluded_ranges = excluded(&[*ram], &vgic, num_vcpus, ipa_bits);
        let held = held_by_any(&excluded_ranges, byte);
        if start <= byte && byte < end {
            assert!(held, "E9a.5: RAM, GICD, GICR, the ITS and the IPA tail are excluded");
        }
    }

    // The IPA sizes the RAM and vGIC harnesses take: the domain ram_ok
    // lets through (32 to 36 bits, E12.6; crosvm passes 35), its
    // neighbours and the extremes, on both sides of 64 (where the tail
    // disappears).
    const IPA_SIZES: [u8; 11] = [0, 31, 32, 33, 34, 35, 36, 37, 63, 64, 255];
    // The IPA tail harness's sizes: those of IPA_SIZES below 64, and 1 and
    // 62 (all 64 sizes below 64 were still in symbolic execution after 20
    // minutes).
    const TAIL_SIZES: [u8; 11] = [0, 1, 31, 32, 33, 34, 35, 36, 37, 62, 63];

    // E9a.5 is proved by the five harnesses below, one per required range
    // (one harness over all five, with a symbolic ITS choice and IPA
    // size, ran out of memory at 35 GB). They are named full_size_*: about
    // a minute each, they run in the nightly set and on every change to
    // this file, not per change (README.otg.md). With E9.7
    // (full_size_trap_set_decides: a rounded bus range touching any of the
    // excluded ranges refuses the trap set, whichever of them it is), no
    // trap covers any of them. Not covered: the eleven nebula-served pages
    // are the code's list (all lie at or above 2^35, inside the IPA tail
    // for the 35 bits crosvm uses).

    /// E9a.5: every byte of RAM is excluded.
    #[kani::proof]
    #[kani::unwind(20)]
    fn full_size_excluded_covers_ram() {
        excluded_covers(Required::Ram, &IPA_SIZES);
    }

    /// E9a.5: every byte of the distributor is excluded.
    #[kani::proof]
    #[kani::unwind(20)]
    fn full_size_excluded_covers_gicd() {
        excluded_covers(Required::Gicd, &IPA_SIZES);
    }

    /// E9a.5: every byte of the redistributors of the VM's vCPUs is
    /// excluded.
    #[kani::proof]
    #[kani::unwind(20)]
    fn full_size_excluded_covers_gicr() {
        excluded_covers(Required::Gicr, &IPA_SIZES);
    }

    /// E9a.5: every byte of the ITS, if any, is excluded.
    #[kani::proof]
    #[kani::unwind(20)]
    fn full_size_excluded_covers_its() {
        excluded_covers(Required::Its, &IPA_SIZES);
    }

    /// E9a.5: every byte from 2^ipa_bits to 2^64 - 1 is excluded, for
    /// the IPA sizes in TAIL_SIZES (from 64 up there is no such byte).
    #[kani::proof]
    #[kani::unwind(20)]
    fn full_size_excluded_covers_ipa_tail() {
        excluded_covers(Required::IpaTail, &TAIL_SIZES);
    }
}
