// SPDX-License-Identifier: BSD-3-Clause

// Copyright 2026 Open Trust Group. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! OTG: whether the memory nebula's guest memory pool hands a VM can hold
//! arch::aarch64's layout (spec E12, C8). nebula maps a VM's memory at its
//! host-physical address, so the pool, not crosvm, chooses where RAM
//! starts; arch places its fixed devices relative to 0 and the rest of its
//! layout relative to that start. A start the layout cannot hold is
//! refused here, before the guest uses memory, rather than by a panic in
//! arch (get_system_allocator_config panics when RAM end + 1 GiB passes
//! the IPA size).

use super::traps::Range;
use super::vgic::Vgic;

/// The arm64 boot protocol puts the kernel image at a 2 MiB aligned base
/// (Documentation/arch/arm64/booting.rst), and arch puts it at RAM's start.
pub const RAM_ALIGN: u64 = 0x20_0000;
/// arch's platform MMIO pool, right past RAM (AARCH64_PLATFORM_MMIO_SIZE).
pub const PLATFORM_MMIO_SIZE: u64 = 0x4000_0000;
/// The smallest IPA size taken, in bits: KVM's floor for arm64
/// (ARM64_MIN_PARANGE_BITS, linux arch/arm64/include/asm/sysreg.h, which
/// arch/arm64/kvm/mmu.c kvm_init_stage2_mmu refuses below).
pub const IPA_BITS_MIN: u8 = 32;
/// The largest IPA size taken, in bits: what nebula's stage 2 maps
/// (MMU_GUEST_SIZE_SHIFT, zircon kernel/arch/arm64/include/arch/arm64/mmu.h,
/// in both zircons).
pub const IPA_BITS_MAX: u8 = 36;

// arch::aarch64's fixed regions (aarch64/src/lib.rs, arch/src/serial.rs),
// which RAM must not cover.
/// The PCI CAM's default (AARCH64_PCI_CAM_BASE_DEFAULT, _SIZE_DEFAULT).
pub const PCI_CAM_DEFAULT: Range = Range {
    base: 0x1_0000,
    size: 0x100_0000,
};
/// The 32-bit PCI window's default (AARCH64_PCI_MEM_BASE_DEFAULT, ...).
pub const PCI_MEM_DEFAULT: Range = Range {
    base: 0x200_0000,
    size: 0x200_0000,
};
/// The UARTs, the RTC, the watchdog, virt cpufreq and pvtime.
pub const FIXED_DEVICES: [(&str, Range); 8] = [
    ("serial 4", Range { base: 0x2e8, size: 8 }),
    ("serial 2", Range { base: 0x2f8, size: 8 }),
    ("serial 3", Range { base: 0x3e8, size: 8 }),
    ("serial 1", Range { base: 0x3f8, size: 8 }),
    ("rtc", Range { base: 0x2000, size: 0x1000 }),
    ("vmwdt", Range { base: 0x3000, size: 0x1000 }),
    ("virt cpufreq", Range { base: 0x104_0000, size: 0x1_0000 }),
    ("pvtime", Range { base: 0x1ff_0000, size: 0x1_0000 }),
];

/// Why the pool's memory cannot hold the layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LayoutError {
    /// The IPA size is outside IPA_BITS_MIN..=IPA_BITS_MAX.
    IpaBits(u8),
    /// The base is not 2 MiB aligned.
    Unaligned(u64),
    /// The pool gave less than asked for.
    PoolTooSmall { pool: u64, requested: u64 },
    /// RAM, or RAM plus arch's platform pool past it, runs past the IPA
    /// size.
    PastIpa { end: u128, ipa_end: u128 },
    /// The PCI CAM does not lie before RAM.
    CamNotBeforeRam { cam: Range, ram: u64 },
    /// RAM covers a fixed region of arch's layout.
    Overlaps { what: &'static str, region: Range },
}

impl std::fmt::Display for LayoutError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            LayoutError::IpaBits(b) => write!(
                f,
                "an IPA size of {b} bits is not {IPA_BITS_MIN} to {IPA_BITS_MAX}"
            ),
            LayoutError::Unaligned(b) => write!(f, "pool memory at {b:#x} is not 2 MiB aligned"),
            LayoutError::PoolTooSmall { pool, requested } => {
                write!(f, "the pool gave {pool:#x} bytes, not {requested:#x}")
            }
            LayoutError::PastIpa { end, ipa_end } => write!(
                f,
                "RAM and the platform MMIO pool end at {end:#x}, past {ipa_end:#x}"
            ),
            LayoutError::CamNotBeforeRam { cam, ram } => write!(
                f,
                "the PCI CAM {:#x}+{:#x} does not lie before RAM at {ram:#x}",
                cam.base, cam.size
            ),
            LayoutError::Overlaps { what, region } => write!(
                f,
                "RAM covers the {what} at {:#x}+{:#x}",
                region.base, region.size
            ),
        }
    }
}

/// arch::aarch64's fixed regions for a VM: the PCI CAM and 32-bit window
/// (as configured, or their defaults), the fixed devices and the vGIC of
/// `num_vcpus` vCPUs (with its ITS, if any).
pub fn fixed_regions(
    cam: Range,
    pci_mem: Range,
    vgic: &Vgic,
    num_vcpus: usize,
) -> Vec<(&'static str, Range)> {
    let mut out = vec![("pci cam", cam), ("pci window", pci_mem)];
    out.extend(FIXED_DEVICES);
    out.push(("gicd", vgic.gicd()));
    out.push(("gicr", vgic.gicr(num_vcpus)));
    if let Some(its) = vgic.its() {
        out.push(("its", its));
    }
    out
}

// Whether two non-empty ranges share a byte. Ends are u128: a range may
// end at 2^64.
fn overlaps(a: Range, b: Range) -> bool {
    let a_end = a.base as u128 + a.size as u128;
    let b_end = b.base as u128 + b.size as u128;
    a.size != 0 && b.size != 0 && (a.base as u128) < b_end && (b.base as u128) < a_end
}

/// Checks that RAM of `size` bytes at the start of the pool's memory
/// `pool` can hold arch::aarch64's layout (spec E12.3-6): an IPA size of
/// 32 to 36 bits, the base 2 MiB aligned, the pool at least `size` bytes,
/// RAM end + the 1 GiB platform pool within 2^`ipa_bits`, so below 2^64
/// (checked before arch computes it, which panics otherwise), the PCI CAM
/// before RAM's actual base (arch checks it against the default base only)
/// and RAM clear of every `fixed` region.
pub fn ram_ok(
    pool: Range,
    size: u64,
    ipa_bits: u8,
    cam: Range,
    fixed: &[(&'static str, Range)],
) -> Result<(), LayoutError> {
    // Below 32 bits KVM refuses the VM; past 36 nebula's stage 2 cannot
    // map it (and from 64 up arch's 1u64 << ipa_bits overflows).
    if !(IPA_BITS_MIN..=IPA_BITS_MAX).contains(&ipa_bits) {
        return Err(LayoutError::IpaBits(ipa_bits));
    }
    if !pool.base.is_multiple_of(RAM_ALIGN) {
        return Err(LayoutError::Unaligned(pool.base));
    }
    if pool.size < size {
        return Err(LayoutError::PoolTooSmall {
            pool: pool.size,
            requested: size,
        });
    }
    let end = pool.base as u128 + size as u128 + PLATFORM_MMIO_SIZE as u128;
    // At most 2^36, so arch's u64 sum of RAM's end and the platform pool
    // stays below 2^64 (spec E12.6).
    let ipa_end = 1u128 << ipa_bits;
    if end > ipa_end {
        return Err(LayoutError::PastIpa { end, ipa_end });
    }
    if cam.base as u128 + cam.size as u128 > pool.base as u128 {
        return Err(LayoutError::CamNotBeforeRam {
            cam,
            ram: pool.base,
        });
    }
    let ram = Range {
        base: pool.base,
        size,
    };
    for &(what, region) in fixed {
        if overlaps(ram, region) {
            return Err(LayoutError::Overlaps { what, region });
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::acrn_core::vgic::place;

    const MIB: u64 = 0x10_0000;

    fn fixed() -> Vec<(&'static str, Range)> {
        fixed_regions(PCI_CAM_DEFAULT, PCI_MEM_DEFAULT, &place(2, true).unwrap(), 2)
    }

    fn r(base: u64, size: u64) -> Range {
        Range { base, size }
    }

    #[test]
    fn takes_an_aligned_pool_that_fits() {
        // The pool base the venus-ci UOS gets, 512 MiB.
        assert_eq!(ram_ok(r(0x2_3800_0000, 512 * MIB), 512 * MIB, 35, PCI_CAM_DEFAULT, &fixed()), Ok(()));
        // A pool larger than asked for.
        assert_eq!(ram_ok(r(0x8000_0000, 1024 * MIB), 512 * MIB, 35, PCI_CAM_DEFAULT, &fixed()), Ok(()));
    }

    #[test]
    fn refuses_a_base_not_2mib_aligned() {
        assert_eq!(
            ram_ok(r(0x2_3810_0000, 512 * MIB), 512 * MIB, 35, PCI_CAM_DEFAULT, &fixed()),
            Err(LayoutError::Unaligned(0x2_3810_0000))
        );
    }

    #[test]
    fn refuses_a_pool_smaller_than_asked_for() {
        assert_eq!(
            ram_ok(r(0x8000_0000, 256 * MIB), 512 * MIB, 35, PCI_CAM_DEFAULT, &fixed()),
            Err(LayoutError::PoolTooSmall {
                pool: 256 * MIB,
                requested: 512 * MIB
            })
        );
    }

    // arch's get_system_allocator_config panics when RAM end + 1 GiB is
    // past 2^ipa_bits: such a base is refused before it is called.
    #[test]
    fn refuses_ram_whose_platform_pool_passes_the_ipa_size() {
        let base = 0x7_c000_0000;
        assert_eq!(
            ram_ok(r(base, 512 * MIB), 512 * MIB, 35, PCI_CAM_DEFAULT, &fixed()),
            Err(LayoutError::PastIpa {
                end: base as u128 + 512 * MIB as u128 + 0x4000_0000,
                ipa_end: 1 << 35
            })
        );
        // Exactly at the end is fine.
        let base = 0x8_0000_0000 - 0x4000_0000 - 512 * MIB;
        assert_eq!(ram_ok(r(base, 512 * MIB), 512 * MIB, 35, PCI_CAM_DEFAULT, &fixed()), Ok(()));
        // No overflow near 2^64.
        assert!(matches!(
            ram_ok(r(u64::MAX - 0x1f_ffff, u64::MAX), u64::MAX, 35, PCI_CAM_DEFAULT, &fixed()),
            Err(LayoutError::Unaligned(_)) | Err(LayoutError::PastIpa { .. })
        ));
        assert!(matches!(
            ram_ok(r(0xffff_ffff_ffe0_0000, 4 * MIB), 2 * MIB, 36, PCI_CAM_DEFAULT, &fixed()),
            Err(LayoutError::PastIpa { .. })
        ));
    }

    #[test]
    fn the_cam_must_lie_before_the_actual_base() {
        // RAM at 16 MiB + 64 KiB would start inside the default CAM.
        let cam = PCI_CAM_DEFAULT;
        assert_eq!(
            ram_ok(r(0x80_0000, 4 * MIB), 4 * MIB, 35, cam, &[]),
            Err(LayoutError::CamNotBeforeRam { cam, ram: 0x80_0000 })
        );
    }

    #[test]
    fn refuses_ram_on_a_fixed_region() {
        // RAM over the vGIC (a pool below 1 GiB).
        let base = 0x3fe0_0000;
        let err = ram_ok(r(base, 4 * MIB), 4 * MIB, 35, PCI_CAM_DEFAULT, &fixed()).unwrap_err();
        assert!(matches!(err, LayoutError::Overlaps { what: "gicd", .. }), "{err:?}");
        // RAM over the 32-bit PCI window.
        let err = ram_ok(r(0x200_0000, 2 * MIB), 2 * MIB, 35, r(0x1_0000, 0x1000), &fixed()).unwrap_err();
        assert!(matches!(err, LayoutError::Overlaps { what: "pci window", .. }), "{err:?}");
        // Right past the ITS is fine.
        assert_eq!(ram_ok(r(0x4020_0000, 2 * MIB), 2 * MIB, 35, PCI_CAM_DEFAULT, &fixed()), Ok(()));
    }

    // Prover finding F1: an IPA size of 128 bits or more overflowed the
    // shift and panicked. Every IPA size is answered, never by a panic.
    #[test]
    fn e12_6_ram_ok_any_ipa_bits_does_not_panic() {
        let fixed = fixed();
        let pool = r(0x8000_0000, 512 * MIB);
        for ipa_bits in 0..=u8::MAX {
            let _ = ram_ok(pool, 512 * MIB, ipa_bits, PCI_CAM_DEFAULT, &fixed);
        }
    }

    // Only 32 to 36 bits are taken: KVM's arm64 floor, nebula's stage-2
    // size. Anything else is refused first, whatever the pool.
    #[test]
    fn e12_6_ram_ok_takes_ipa_bits_32_to_36_only() {
        let fixed = fixed();
        // RAM + platform pool end at 0xe000_0000, below 2^32.
        let pool = r(0x8000_0000, 512 * MIB);
        for (ipa_bits, ok) in [
            (31u8, false),
            (32, true),
            (35, true),
            (36, true),
            (37, false),
            (64, false),
            (255, false),
        ] {
            let want = if ok {
                Ok(())
            } else {
                Err(LayoutError::IpaBits(ipa_bits))
            };
            assert_eq!(
                ram_ok(pool, 512 * MIB, ipa_bits, PCI_CAM_DEFAULT, &fixed),
                want,
                "ipa_bits {ipa_bits}"
            );
            // Refused for its IPA size even when the base is bad too.
            if !ok {
                assert_eq!(
                    ram_ok(
                        r(0x8010_0000, 512 * MIB),
                        512 * MIB,
                        ipa_bits,
                        PCI_CAM_DEFAULT,
                        &fixed
                    ),
                    want
                );
            }
        }
        // At 36 bits the end may reach 2^36 exactly, not past it.
        let base = (1u64 << 36) - PLATFORM_MMIO_SIZE - 2 * MIB;
        assert_eq!(
            ram_ok(r(base, 2 * MIB), 2 * MIB, 36, PCI_CAM_DEFAULT, &fixed),
            Ok(())
        );
        assert!(matches!(
            ram_ok(
                r(base + 2 * MIB, 2 * MIB),
                2 * MIB,
                36,
                PCI_CAM_DEFAULT,
                &fixed
            ),
            Err(LayoutError::PastIpa { .. })
        ));
    }
}

#[cfg(kani)]
mod kani_proofs {
    //! Kani proofs of the spec's E12.3-6 for `ram_ok`
    //! (design/acrn-spec-draft.md), written by the prover. Expected answer
    //! from the spec in u128, not from the module's constants: an IPA size
    //! of 32 to 36 bits (E12.6: KVM's arm64 floor, nebula's stage-2 size),
    //! the base 2 MiB aligned (E12.3, booting.rst), the pool at least the
    //! requested size (E12.4), RAM end + the 1 GiB platform pool within
    //! 2^ipa_bits (E12.6), the CAM ending at or before RAM's actual base
    //! and RAM clear of every fixed region (E12.5).

    use std::ops::RangeInclusive;

    use super::ram_ok;
    use crate::acrn_core::traps::Range;

    const IPA_BITS: RangeInclusive<u8> = 32..=36;
    const RAM_ALIGN_BYTES: u128 = 0x20_0000;
    const PLATFORM_POOL_BYTES: u128 = 0x4000_0000;
    const ADDRESS_SPACE_END: u128 = 1 << 64;

    fn any_range() -> Range {
        Range {
            base: kani::any(),
            size: kani::any(),
        }
    }

    fn overlaps(ram_base: u128, ram_size: u128, region: Range) -> bool {
        let region_start = region.base as u128;
        let region_end = region_start + region.size as u128;
        ram_size != 0
            && region.size != 0
            && ram_base < region_end
            && region_start < ram_base + ram_size
    }

    fn cam_end(cam: &Range) -> u128 {
        cam.base as u128 + cam.size as u128
    }

    // The spec's decision. The shift is taken only for 32..=36 bits.
    fn spec_ok(pool: Range, size: u64, ipa_bits: u8, cam: Range, fixed: &[Range]) -> bool {
        let base = pool.base as u128;
        let size = size as u128;
        IPA_BITS.contains(&ipa_bits)
            && base % RAM_ALIGN_BYTES == 0
            && pool.size as u128 >= size
            && base + size + PLATFORM_POOL_BYTES <= 1u128 << ipa_bits
            && cam_end(&cam) <= base
            && fixed.iter().all(|&region| !overlaps(base, size, region))
    }

    /// E12.3-6 and E12's "never by a panic": for any pool, requested size,
    /// IPA size (any u8), CAM and three fixed regions, `ram_ok` returns,
    /// and accepts RAM exactly when the spec's conditions all hold.
    #[kani::proof]
    #[kani::unwind(4)]
    fn proof_ram_ok_decides() {
        let pool = any_range();
        let size: u64 = kani::any();
        let ipa_bits: u8 = kani::any();
        let cam = any_range();
        let fixed = [any_range(), any_range(), any_range()];
        let named = [("a", fixed[0]), ("b", fixed[1]), ("c", fixed[2])];
        let got = ram_ok(pool, size, ipa_bits, cam, &named);
        let expected = spec_ok(pool, size, ipa_bits, cam, &fixed);
        let ram_base = pool.base as u128;
        let ram_size = size as u128;
        if !IPA_BITS.contains(&ipa_bits) {
            assert!(got.is_err(), "E12.6: 32 to 36 IPA bits only");
        }
        if ram_base % RAM_ALIGN_BYTES != 0 {
            assert!(got.is_err(), "E12.3: 2 MiB aligned");
        }
        if pool.size < size {
            assert!(got.is_err(), "E12.4: pool too small");
        }
        if ram_base + ram_size > ADDRESS_SPACE_END {
            assert!(got.is_err(), "E12.4: base + size overflows");
        }
        if fixed
            .iter()
            .any(|&region| overlaps(ram_base, ram_size, region))
        {
            assert!(got.is_err(), "E12.5: RAM covers a fixed region");
        }
        if cam_end(&cam) > ram_base {
            assert!(
                got.is_err(),
                "E12.5: the CAM must lie before RAM's actual base"
            );
        }
        assert!(got.is_ok() == expected, "E12.3-6");
    }
}
