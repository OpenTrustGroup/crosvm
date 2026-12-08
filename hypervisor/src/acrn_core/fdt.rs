// SPDX-License-Identifier: BSD-3-Clause

// Copyright 2026 Open Trust Group. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! OTG: the device tree arch::aarch64 wrote, read back for what `init_arch`
//! checks against the vGIC (spec E7, E10.3-4).
//!
//! acrn keeps no device tree reader of its own: the blob is parsed by
//! upstream's `cros_fdt::Fdt::from_blob`, whose header and structure checks
//! acrn inherits as they are (spec E7-A). What is left here is the
//! extraction (E7-B): the header words cros_fdt does not check, the root's
//! cell counts, the GIC at `/intc` and its ITS at `/intc/msic`, and their
//! `reg` decoded with those cells. The decisions on values
//! (`check_header`, `cell_count`, `cells_value`, `decode_reg`) are pure
//! functions over bytes cros_fdt has already cut out; only `extract`
//! needs a tree, and it only looks nodes and properties up.
//!
//! Checked by the unit tests below, the Kani proofs and
//! fuzz/fuzz_targets/acrn_fdt_fuzzer.rs, which checks `read_back` on
//! trees from cros_fdt's writer against what was written, and on mutated
//! and raw blobs against a reference reader of its own (E7-A, E7-B).

use cros_fdt::Fdt;
use cros_fdt::FdtNode;

use super::traps::header_word;
use super::traps::Range;
use super::traps::FDT_HEADER_SIZE;
use super::traps::FDT_SIZE_MAX;
use super::traps::FDT_TOTALSIZE_OFFSET;

/// Where arch::aarch64 writes the GIC: a root node named `intc`
/// (aarch64/src/fdt.rs, create_gic_node). The name is repeated here, not
/// shared: the hypervisor crate cannot use the aarch64 crate, which
/// depends on it.
pub const GIC_PATH: &str = "/intc";
/// Where arch::aarch64 writes the GIC's ITS, when the vGIC has one: a
/// child of the GIC named `msic` (aarch64/src/fdt.rs, create_gic_node).
pub const ITS_PATH: &str = "/intc/msic";

/// The GIC's `compatible` (Linux's arm,gic-v3 binding).
const GIC_V3_COMPATIBLE: &str = "arm,gic-v3";
/// The ITS's `compatible`.
const GIC_V3_ITS_COMPATIBLE: &str = "arm,gic-v3-its";

/// `#address-cells` where a node has none (Devicetree Specification v0.4,
/// 2.3.5).
pub const DEFAULT_ADDRESS_CELLS: u32 = 2;
/// `#size-cells` where a node has none (ibid.).
pub const DEFAULT_SIZE_CELLS: u32 = 1;

/// The highest `last_comp_version` this read-back accepts: the
/// version-17 layout cros_fdt reads (Q15). cros_fdt itself does not check
/// it.
pub const FDT_LAST_COMP_VERSION_MAX: u32 = 17;
// Where a device tree header holds its last_comp_version (Devicetree
// Specification v0.4, 5.2).
const FDT_LAST_COMP_VERSION_OFFSET: usize = 24;

// Bytes in a device tree cell, a big-endian u32.
const CELL_BYTES: usize = 4;
// The cells a 64-bit address or size fills.
const CELLS_IN_U64: usize = 2;

/// Why the device tree read back cannot be used.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum FdtError {
    /// Shorter than a device tree header.
    Short,
    /// The header's totalsize leaves nebula less than its patch room
    /// (spec E7-B1, E10.2).
    TooBig { size: u32, max: u32 },
    /// The header's last_comp_version is above 17 (spec E7-B1).
    LastCompVersion(u32),
    /// cros_fdt refused the blob (spec E7-A): its message.
    Parse(String),
    /// No GIC at `/intc`, or not one (spec E7-B6): why.
    NoGic(&'static str),
    /// `/intc/msic` is not `arm,gic-v3-its` (spec E7-B7).
    NotIts,
    /// The node at this path has no `reg`.
    NoReg(&'static str),
    /// A cell count that is not one u32, or 0 where a `reg` is decoded; a
    /// `reg` that is not a whole number of entries; an address or size
    /// that does not fit 64 bits (spec E7-B2-B5).
    BadCells,
}

impl std::fmt::Display for FdtError {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        match self {
            FdtError::Short => write!(f, "device tree shorter than its header"),
            FdtError::TooBig { size, max } => {
                write!(
                    f,
                    "the devicetree is {size:#x} bytes; nebula leaves it {max:#x}"
                )
            }
            FdtError::LastCompVersion(v) => {
                write!(
                    f,
                    "device tree last_comp_version {v} is above {FDT_LAST_COMP_VERSION_MAX}"
                )
            }
            FdtError::Parse(e) => write!(f, "device tree: {e}"),
            FdtError::NoGic(why) => write!(f, "no GICv3 at {GIC_PATH}: {why}"),
            FdtError::NotIts => write!(f, "{ITS_PATH} is not {GIC_V3_ITS_COMPATIBLE}"),
            FdtError::NoReg(path) => write!(f, "{path} has no reg"),
            FdtError::BadCells => write!(f, "device tree reg does not fit its cells"),
        }
    }
}

/// The GIC as the device tree describes it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Gic {
    /// `/intc`'s `reg`, in the root's address space.
    pub reg: Vec<Range>,
    /// `/intc` has an empty `ranges`: its children's addresses are the
    /// root's (Devicetree Specification v0.4, 2.3.8).
    pub ranges_empty: bool,
    /// `/intc/msic`'s `reg`, in `/intc`'s address space, if the node
    /// exists.
    pub its: Option<Vec<Range>>,
}

/// Checks what cros_fdt does not on the raw header (spec E7-B1): the
/// tree's totalsize leaves nebula its patch room in the two-page window
/// (E10.2), and its last_comp_version is at most 17 (Q15).
pub fn check_header(header: &[u8; FDT_HEADER_SIZE]) -> Result<(), FdtError> {
    let size = header_word(header, FDT_TOTALSIZE_OFFSET);
    let max = FDT_SIZE_MAX as u32;
    if size > max {
        return Err(FdtError::TooBig { size, max });
    }
    let last_comp = header_word(header, FDT_LAST_COMP_VERSION_OFFSET);
    if last_comp > FDT_LAST_COMP_VERSION_MAX {
        return Err(FdtError::LastCompVersion(last_comp));
    }
    Ok(())
}

/// A `#address-cells` or `#size-cells` property's value (spec E7-B2):
/// `default` if the property is absent, its u32 if it is exactly 4 bytes,
/// BadCells otherwise.
pub fn cell_count(value: Option<&[u8]>, default: u32) -> Result<u32, FdtError> {
    match value {
        None => Ok(default),
        Some(&[a, b, c, d]) => Ok(u32::from_be_bytes([a, b, c, d])),
        Some(_) => Err(FdtError::BadCells),
    }
}

/// The number the big-endian u32 cells in `cells` make (spec E7-B3): any
/// count is accepted as long as every cell above the low two is 0, so that
/// the number fits 64 bits; BadCells otherwise. Bytes past the last whole
/// cell are ignored (`decode_reg` passes whole cells only).
pub fn cells_value(cells: &[u8]) -> Result<u64, FdtError> {
    let total_cells = cells.len() / CELL_BYTES;
    let mut value = 0u64;
    for (index, cell_bytes) in cells.chunks_exact(CELL_BYTES).enumerate() {
        let cell = big_endian_cell(cell_bytes);
        let above_the_low_two = total_cells - index > CELLS_IN_U64;
        if !above_the_low_two {
            value = (value << u32::BITS) | cell as u64;
        } else if cell != 0 {
            return Err(FdtError::BadCells);
        }
    }
    Ok(value)
}

// The value of a cell: its four bytes, big-endian.
fn big_endian_cell(cell_bytes: &[u8]) -> u32 {
    let mut cell = [0u8; CELL_BYTES];
    cell.copy_from_slice(cell_bytes);
    u32::from_be_bytes(cell)
}

/// A `reg` value as (address, size) entries of `address_cells` and
/// `size_cells` cells each (spec E7-B4-B5): BadCells if either count is 0,
/// if the value is not a whole number of entries, or if an address or
/// size does not fit 64 bits (`cells_value`). Never overflows, for any
/// count.
pub fn decode_reg(
    value: &[u8],
    address_cells: u32,
    size_cells: u32,
) -> Result<Vec<Range>, FdtError> {
    if address_cells == 0 || size_cells == 0 {
        return Err(FdtError::BadCells);
    }
    // At most 2^35 bytes: no overflow in u64.
    let entry_bytes = (address_cells as u64 + size_cells as u64) * CELL_BYTES as u64;
    if !(value.len() as u64).is_multiple_of(entry_bytes) {
        return Err(FdtError::BadCells);
    }
    if value.is_empty() {
        return Ok(Vec::new());
    }
    // Now entry_bytes <= value.len(), so both fit a usize.
    let entry_bytes = entry_bytes as usize;
    let address_bytes = address_cells as usize * CELL_BYTES;
    value
        .chunks_exact(entry_bytes)
        .map(|entry| {
            let (address, size) = entry.split_at(address_bytes);
            Ok(Range {
                base: cells_value(address)?,
                size: cells_value(size)?,
            })
        })
        .collect()
}

// A property's raw value, if the node has it.
fn raw(node: &FdtNode, name: &str) -> Option<Vec<u8>> {
    node.get_prop::<Vec<u8>>(name)
}

// `node`'s `compatible` lists `want`, as cros_fdt reads a string list.
fn compatible(node: &FdtNode, want: &str) -> bool {
    node.get_prop::<Vec<String>>("compatible")
        .is_some_and(|c| c.iter().any(|s| s == want))
}

// `node`'s (`#address-cells`, `#size-cells`), defaults 2 and 1.
fn cells_of(node: &FdtNode) -> Result<(u32, u32), FdtError> {
    let address_cells = raw(node, "#address-cells");
    let size_cells = raw(node, "#size-cells");
    Ok((
        cell_count(address_cells.as_deref(), DEFAULT_ADDRESS_CELLS)?,
        cell_count(size_cells.as_deref(), DEFAULT_SIZE_CELLS)?,
    ))
}

/// The GIC of a parsed tree (spec E7-B2, B6, B7): `/intc` must have
/// `interrupt-controller` and list `arm,gic-v3`; its `reg` is decoded
/// with the root's cells. `/intc/msic`, if it exists, must list
/// `arm,gic-v3-its`; its `reg` is decoded with `/intc`'s cells, which are
/// read only then. No other node is looked at: nothing checks that `/intc`
/// is the only interrupt controller (Q-F4).
pub fn extract(fdt: &Fdt) -> Result<Gic, FdtError> {
    let root = fdt.get_node("/").ok_or(FdtError::Parse("no root".into()))?;
    let (address_cells, size_cells) = cells_of(root)?;
    let intc = gic_node(fdt)?;
    let gic_reg = raw(intc, "reg").ok_or(FdtError::NoReg(GIC_PATH))?;
    let reg = decode_reg(&gic_reg, address_cells, size_cells)?;
    let ranges_empty = raw(intc, "ranges").is_some_and(|r| r.is_empty());
    let its = match fdt.get_node(ITS_PATH) {
        None => None,
        Some(its) => Some(its_reg(its, intc)?),
    };
    Ok(Gic {
        reg,
        ranges_empty,
        its,
    })
}

// `/intc`, if it is a GICv3: an empty `interrupt-controller` and
// `arm,gic-v3` among its `compatible`.
fn gic_node(fdt: &Fdt) -> Result<&FdtNode, FdtError> {
    let intc = fdt
        .get_node(GIC_PATH)
        .ok_or(FdtError::NoGic("no such node"))?;
    if intc.get_prop::<()>("interrupt-controller").is_none() {
        return Err(FdtError::NoGic("no empty interrupt-controller"));
    }
    if !compatible(intc, GIC_V3_COMPATIBLE) {
        return Err(FdtError::NoGic("not arm,gic-v3"));
    }
    Ok(intc)
}

// The `reg` of the ITS node `its`, if it is a GICv3 ITS, decoded with the
// cells of its parent `intc`, which are read only here.
fn its_reg(its: &FdtNode, intc: &FdtNode) -> Result<Vec<Range>, FdtError> {
    if !compatible(its, GIC_V3_ITS_COMPATIBLE) {
        return Err(FdtError::NotIts);
    }
    let (intc_address_cells, intc_size_cells) = cells_of(intc)?;
    let reg = raw(its, "reg").ok_or(FdtError::NoReg(ITS_PATH))?;
    decode_reg(&reg, intc_address_cells, intc_size_cells)
}

/// Reads back the device tree `blob`, copied from guest memory with the
/// length `traps::fdt_extent` gave (spec E7, E10.2a): checks its header
/// (`check_header`), parses it with cros_fdt, which also checks that the
/// copy's own totalsize is within the copy, and extracts the GIC.
pub fn read_back(blob: &[u8]) -> Result<Gic, FdtError> {
    let header: &[u8; FDT_HEADER_SIZE] = blob
        .get(..FDT_HEADER_SIZE)
        .and_then(|h| h.try_into().ok())
        .ok_or(FdtError::Short)?;
    check_header(header)?;
    let fdt = Fdt::from_blob(blob).map_err(|e| FdtError::Parse(e.to_string()))?;
    extract(&fdt)
}

#[cfg(test)]
mod tests {
    use cros_fdt::Fdt;
    use cros_fdt::FdtNode;

    use super::*;
    use crate::acrn_core::traps::NEBULA_FDT_HEADROOM;

    // A device tree header's words, by index (Devicetree Specification
    // v0.4, 5.2), and the structure block's tokens (5.4.1).
    const MAGIC_WORD: usize = 0;
    const TOTALSIZE_WORD: usize = 1;
    const OFF_DT_STRUCT_WORD: usize = 2;
    const OFF_DT_STRINGS_WORD: usize = 3;
    const OFF_MEM_RSVMAP_WORD: usize = 4;
    const VERSION_WORD: usize = 5;
    const LAST_COMP_VERSION_WORD: usize = 6;
    const SIZE_DT_STRINGS_WORD: usize = 8;
    const SIZE_DT_STRUCT_WORD: usize = 9;
    const FDT_BEGIN_NODE: u32 = 1;
    const FDT_END_NODE: u32 = 2;
    const FDT_END: u32 = 9;
    // The room nebula leaves the tree: its 8 KiB window less the headroom.
    const MAX_SIZE: u32 = (0x2000 - NEBULA_FDT_HEADROOM) as u32;

    fn r(base: u64, size: u64) -> Range {
        Range { base, size }
    }

    // A tree written with cros_fdt's writer: `build` fills the root.
    fn written(build: impl FnOnce(&mut FdtNode)) -> Vec<u8> {
        let mut fdt = Fdt::new(&[]);
        build(fdt.root_mut());
        fdt.finish().unwrap()
    }

    // `value` as `count` big-endian cells, the cells above the low two 0
    // (written here, not with the code under test).
    fn cells(value: u64, count: u32) -> Vec<u32> {
        let count = count as usize;
        let mut cells = vec![0u32; count];
        if count >= 1 {
            cells[count - 1] = value as u32;
        }
        if count >= 2 {
            cells[count - 2] = (value >> 32) as u32;
        }
        cells
    }

    // A `reg` of `entries` in (`address_cells`, `size_cells`) cells.
    fn reg(entries: &[Range], address_cells: u32, size_cells: u32) -> Vec<u32> {
        entries
            .iter()
            .flat_map(|entry| {
                [
                    cells(entry.base, address_cells),
                    cells(entry.size, size_cells),
                ]
                .concat()
            })
            .collect()
    }

    // A GIC at /intc with `gic_reg` (written in the root's cells).
    fn gic(root: &mut FdtNode, gic_reg: Vec<u32>) -> &mut FdtNode {
        let intc = root.subnode_mut("intc").unwrap();
        intc.set_prop("compatible", "arm,gic-v3").unwrap();
        intc.set_prop("interrupt-controller", ()).unwrap();
        intc.set_prop("reg", gic_reg).unwrap();
        intc
    }

    // The smallest tree with a GIC: the root's cells, one reg entry, no
    // ITS.
    fn small(address_cells: u32, size_cells: u32, gic_reg: Vec<u32>) -> Vec<u8> {
        written(|root| {
            root.set_prop("#address-cells", address_cells).unwrap();
            root.set_prop("#size-cells", size_cells).unwrap();
            gic(root, gic_reg);
        })
    }

    fn set_word(blob: &mut [u8], index: usize, value: u32) {
        blob[4 * index..4 * index + 4].copy_from_slice(&value.to_be_bytes());
    }

    fn word(blob: &[u8], index: usize) -> u32 {
        u32::from_be_bytes(blob[4 * index..4 * index + 4].try_into().unwrap())
    }

    fn header(blob: &[u8]) -> [u8; FDT_HEADER_SIZE] {
        blob[..FDT_HEADER_SIZE].try_into().unwrap()
    }

    // E7-B1: totalsize at most 8192 - H, last_comp_version at most 17,
    // checked on the raw header before cros_fdt.
    #[test]
    fn e7_b1_header_size_and_last_comp_version() {
        let blob = small(2, 1, reg(&[r(0x1000, 0x10)], 2, 1));
        let h = header(&blob);
        assert_eq!(check_header(&h), Ok(()));
        let mut big = h;
        set_word(&mut big, TOTALSIZE_WORD, MAX_SIZE);
        assert_eq!(check_header(&big), Ok(()));
        set_word(&mut big, TOTALSIZE_WORD, MAX_SIZE + 1);
        assert_eq!(
            check_header(&big),
            Err(FdtError::TooBig {
                size: MAX_SIZE + 1,
                max: MAX_SIZE
            })
        );
        set_word(&mut big, TOTALSIZE_WORD, u32::MAX);
        assert_eq!(
            check_header(&big),
            Err(FdtError::TooBig {
                size: u32::MAX,
                max: MAX_SIZE
            })
        );
        for (last_comp, ok) in [
            (0, true),
            (16, true),
            (17, true),
            (18, false),
            (u32::MAX, false),
        ] {
            let mut b = blob.clone();
            set_word(&mut b, LAST_COMP_VERSION_WORD, last_comp);
            let want = if ok {
                Ok(())
            } else {
                Err(FdtError::LastCompVersion(last_comp))
            };
            assert_eq!(
                check_header(&header(&b)),
                want,
                "last_comp_version {last_comp}"
            );
            // read_back applies it: cros_fdt alone would accept 18.
            assert_eq!(read_back(&b).map(|_| ()), want);
        }
        // A tree nebula's room cannot take, though cros_fdt would read it.
        let mut padded = written(|root| {
            gic(root, reg(&[r(0x1000, 0x10)], 2, 1));
            root.set_prop("pad", vec![0u8; MAX_SIZE as usize]).unwrap();
        });
        let size = padded.len() as u32;
        assert!(size > MAX_SIZE);
        assert!(Fdt::from_blob(&padded).is_ok());
        assert_eq!(
            read_back(&padded),
            Err(FdtError::TooBig {
                size,
                max: MAX_SIZE
            })
        );
        padded.truncate(FDT_HEADER_SIZE - 1);
        assert_eq!(read_back(&padded), Err(FdtError::Short));
        assert_eq!(read_back(&[]), Err(FdtError::Short));
    }

    // E7-B2: the root's cells; missing -> 2 and 1, present but not 4
    // bytes -> BadCells; nodes the extraction does not read are not seen.
    #[test]
    fn e7_b2_root_cell_counts() {
        assert_eq!(cell_count(None, 2), Ok(2));
        assert_eq!(cell_count(None, 1), Ok(1));
        assert_eq!(cell_count(Some(&[0, 0, 0, 3]), 2), Ok(3));
        assert_eq!(cell_count(Some(&[0xff; 4]), 2), Ok(u32::MAX));
        for bad in [&[][..], &[0, 0, 2], &[0, 0, 0, 0, 0, 2]] {
            assert_eq!(cell_count(Some(bad), 2), Err(FdtError::BadCells));
        }

        // Both missing: an entry is 2 + 1 cells.
        let blob = written(|root| {
            gic(root, vec![0, 0x1000, 0x10]);
        });
        assert_eq!(read_back(&blob).unwrap().reg, vec![r(0x1000, 0x10)]);
        // One missing, the other given.
        let blob = written(|root| {
            root.set_prop("#size-cells", 2u32).unwrap();
            gic(root, vec![0, 0x1000, 0, 0x10]);
        });
        assert_eq!(read_back(&blob).unwrap().reg, vec![r(0x1000, 0x10)]);
        let blob = written(|root| {
            root.set_prop("#address-cells", 1u32).unwrap();
            gic(root, vec![0x1000, 0x10]);
        });
        assert_eq!(read_back(&blob).unwrap().reg, vec![r(0x1000, 0x10)]);

        // Not one u32, on either root property.
        for (name, value) in [
            ("#address-cells", vec![0u8, 0, 0, 0, 0, 0, 0, 2]),
            ("#size-cells", vec![0u8, 1]),
            ("#size-cells", vec![]),
        ] {
            let blob = written(|root| {
                root.set_prop(name, value).unwrap();
                gic(root, vec![0, 0x1000, 0x10]);
            });
            assert_eq!(read_back(&blob), Err(FdtError::BadCells), "{name}");
        }

        // A bad cell count on a node the extraction does not read (Q-F5).
        let blob = written(|root| {
            gic(root, vec![0, 0x1000, 0x10]);
            let pci = root.subnode_mut("pci").unwrap();
            pci.set_prop("#address-cells", vec![0u8; 8]).unwrap();
            pci.set_prop("#size-cells", 0u32).unwrap();
        });
        assert!(read_back(&blob).is_ok());
    }

    // E7-B3: a count above 2 is accepted when the cells above the low two
    // are 0.
    #[test]
    fn e7_b3_more_than_two_cells() {
        let be = |c: &[u32]| -> Vec<u8> { c.iter().flat_map(|v| v.to_be_bytes()).collect() };
        assert_eq!(cells_value(&be(&[])), Ok(0));
        assert_eq!(cells_value(&be(&[7])), Ok(7));
        assert_eq!(cells_value(&be(&[1, 2])), Ok(0x1_0000_0002));
        assert_eq!(cells_value(&be(&[0, 1, 2])), Ok(0x1_0000_0002));
        assert_eq!(
            cells_value(&be(&[0, 0, 0, u32::MAX, u32::MAX])),
            Ok(u64::MAX)
        );
        assert_eq!(cells_value(&be(&[1, 0, 0])), Err(FdtError::BadCells));
        assert_eq!(
            cells_value(&be(&[0, 0x8000_0000, 0, 0])),
            Err(FdtError::BadCells)
        );

        let blob = small(3, 1, vec![0, 1, 2, 0x30]);
        assert_eq!(read_back(&blob).unwrap().reg, vec![r(0x1_0000_0002, 0x30)]);
        let blob = small(3, 1, vec![1, 1, 2, 0x30]);
        assert_eq!(read_back(&blob), Err(FdtError::BadCells));
        // In the size too.
        let blob = small(1, 4, vec![0x1000, 0, 0, 0, 0x30]);
        assert_eq!(read_back(&blob).unwrap().reg, vec![r(0x1000, 0x30)]);
        let blob = small(1, 4, vec![0x1000, 0, 9, 0, 0x30]);
        assert_eq!(read_back(&blob), Err(FdtError::BadCells));
    }

    // E7-B4: a cell count of 0 where a reg must be decoded is BadCells,
    // whatever the other count (auditor's A-F7d: zero address cells with
    // 4 or 5 size cells).
    #[test]
    fn e7_b4_a_zero_count_is_bad_whatever_the_other_count() {
        // Any other count, any value length: BadCells, before anything else.
        for other in 0..=8u32 {
            for words in 0..=12usize {
                let value = vec![0u8; 4 * words];
                assert_eq!(
                    decode_reg(&value, 0, other),
                    Err(FdtError::BadCells),
                    "address cells 0, size cells {other}, {words} words"
                );
                assert_eq!(
                    decode_reg(&value, other, 0),
                    Err(FdtError::BadCells),
                    "address cells {other}, size cells 0, {words} words"
                );
            }
        }
        // Through read_back too: the root's zero address cells with 4 or 5
        // size cells and a reg of exactly one such entry, its upper cells 0
        // (so that B3 lets it through and only B4 refuses it).
        for size_cells in [4u32, 5] {
            let mut reg = vec![0u32; size_cells as usize];
            reg[size_cells as usize - 1] = 0x10;
            assert_eq!(
                read_back(&small(0, size_cells, reg)),
                Err(FdtError::BadCells),
                "size cells {size_cells}"
            );
        }
    }

    // E7-B4: a cell count of 0 where a reg is decoded.
    #[test]
    fn e7_b4_zero_cells_where_reg_is_decoded() {
        assert_eq!(decode_reg(&[], 0, 1), Err(FdtError::BadCells));
        assert_eq!(decode_reg(&[0; 4], 1, 0), Err(FdtError::BadCells));
        assert_eq!(read_back(&small(0, 1, vec![0x10])), Err(FdtError::BadCells));
        assert_eq!(
            read_back(&small(2, 0, vec![0, 0x1000])),
            Err(FdtError::BadCells)
        );
        // /intc's cells, for its ITS's reg.
        let its_tree = |address_cells: u32, size_cells: u32, its_reg: Vec<u32>| {
            written(|root| {
                let intc = gic(root, vec![0, 0x1000, 0x10]);
                intc.set_prop("#address-cells", address_cells).unwrap();
                intc.set_prop("#size-cells", size_cells).unwrap();
                let its = intc.subnode_mut("msic").unwrap();
                its.set_prop("compatible", "arm,gic-v3-its").unwrap();
                its.set_prop("reg", its_reg).unwrap();
            })
        };
        assert_eq!(
            read_back(&its_tree(1, 0, vec![0x2000])),
            Err(FdtError::BadCells)
        );
        assert_eq!(
            read_back(&its_tree(0, 1, vec![0x20])),
            Err(FdtError::BadCells)
        );
        assert_eq!(
            read_back(&its_tree(1, 1, vec![0x2000, 0x20])).unwrap().its,
            Some(vec![r(0x2000, 0x20)])
        );
        // Without an ITS, /intc's cells decode nothing and are not read.
        let blob = written(|root| {
            let intc = gic(root, vec![0, 0x1000, 0x10]);
            intc.set_prop("#address-cells", 0u32).unwrap();
            intc.set_prop("#size-cells", vec![0u8; 2]).unwrap();
        });
        assert_eq!(read_back(&blob).unwrap().its, None);
    }

    // E7-B5: reg is whole entries, big-endian, with no overflow for any
    // count.
    #[test]
    fn e7_b5_reg_decoding() {
        let be = |c: &[u32]| -> Vec<u8> { c.iter().flat_map(|v| v.to_be_bytes()).collect() };
        assert_eq!(decode_reg(&[], 2, 1), Ok(vec![]));
        assert_eq!(
            decode_reg(&be(&[0x1, 0x2, 0x3, 0x4, 0x5, 0x6]), 1, 2),
            Ok(vec![r(1, 0x2_0000_0003), r(4, 0x5_0000_0006)])
        );
        assert_eq!(decode_reg(&be(&[1, 2, 3]), 1, 1), Err(FdtError::BadCells));
        assert_eq!(decode_reg(&[0; 5], 1, 1), Err(FdtError::BadCells));
        // Any count, no overflow.
        assert_eq!(decode_reg(&[], u32::MAX, u32::MAX), Ok(vec![]));
        assert_eq!(
            decode_reg(&[0; 8], u32::MAX, u32::MAX),
            Err(FdtError::BadCells)
        );
        assert_eq!(decode_reg(&[0; 8], u32::MAX, 1), Err(FdtError::BadCells));
        // Through the tree: a length that is not a whole number of entries.
        assert_eq!(
            read_back(&small(2, 2, vec![0, 1, 0])),
            Err(FdtError::BadCells)
        );
        assert_eq!(
            read_back(&small(2, 2, vec![0x1, 0x2, 0x3, 0x4]))
                .unwrap()
                .reg,
            vec![r(0x1_0000_0002, 0x3_0000_0004)]
        );
    }

    // E7-B6: the GIC is /intc, with an empty interrupt-controller and
    // arm,gic-v3; no "exactly one interrupt controller" check (Q-F4).
    #[test]
    fn e7_b6_the_gic_is_intc() {
        let gic_reg = vec![0, 0x1000, 0x10];
        assert_eq!(
            read_back(&written(|_| {})),
            Err(FdtError::NoGic("no such node"))
        );
        let blob = written(|root| {
            let intc = root.subnode_mut("intc").unwrap();
            intc.set_prop("compatible", "arm,gic-v3").unwrap();
            intc.set_prop("reg", gic_reg.clone()).unwrap();
        });
        assert_eq!(
            read_back(&blob),
            Err(FdtError::NoGic("no empty interrupt-controller"))
        );
        // interrupt-controller with a value (get_prop::<()>).
        let blob = written(|root| {
            gic(root, gic_reg.clone())
                .set_prop("interrupt-controller", 1u32)
                .unwrap();
        });
        assert_eq!(
            read_back(&blob),
            Err(FdtError::NoGic("no empty interrupt-controller"))
        );
        for compatible in [&["arm,cortex-a15-gic"][..], &[], &["arm,gic-v3-its"]] {
            let blob = written(|root| {
                gic(root, gic_reg.clone())
                    .set_prop("compatible", compatible)
                    .unwrap();
            });
            assert_eq!(
                read_back(&blob),
                Err(FdtError::NoGic("not arm,gic-v3")),
                "{compatible:?}"
            );
        }
        let blob = written(|root| {
            gic(root, gic_reg.clone())
                .set_prop("compatible", &["qcom,x", "arm,gic-v3"])
                .unwrap();
        });
        assert_eq!(read_back(&blob).unwrap().reg, vec![r(0x1000, 0x10)]);
        // No reg.
        let blob = written(|root| {
            let intc = root.subnode_mut("intc").unwrap();
            intc.set_prop("compatible", "arm,gic-v3").unwrap();
            intc.set_prop("interrupt-controller", ()).unwrap();
        });
        assert_eq!(read_back(&blob), Err(FdtError::NoReg(GIC_PATH)));
        // A GIC by another name is not found (the MTK tree's shape; the
        // spec's future-work note), nor one deeper.
        for path in [&["interrupt-controller@c400000"][..], &["soc", "intc"]] {
            let blob = written(|root| {
                let mut node = root;
                for name in path {
                    node = node.subnode_mut(name).unwrap();
                }
                gic(node, gic_reg.clone());
            });
            assert_eq!(
                read_back(&blob),
                Err(FdtError::NoGic("no such node")),
                "{path:?}"
            );
        }
        // Other interrupt controllers next to /intc are not looked at.
        let blob = written(|root| {
            gic(root, gic_reg.clone());
            let other = root.subnode_mut("intc2").unwrap();
            other.set_prop("compatible", "arm,gic-v3").unwrap();
            other.set_prop("interrupt-controller", ()).unwrap();
            other.set_prop("reg", vec![1u32]).unwrap();
        });
        assert_eq!(read_back(&blob).unwrap().reg, vec![r(0x1000, 0x10)]);
    }

    // E7-B7: the ITS is /intc/msic, arm,gic-v3-its, its reg in /intc's
    // cells (missing -> 2 and 1).
    #[test]
    fn e7_b7_the_its_is_intc_msic() {
        let with_its =
            |intc_cells: Option<(u32, u32)>, compatible: &str, its_reg: Option<Vec<u32>>| {
                written(|root| {
                    root.set_prop("#address-cells", 1u32).unwrap();
                    root.set_prop("#size-cells", 1u32).unwrap();
                    let intc = gic(root, vec![0x1000, 0x10]);
                    intc.set_prop("ranges", ()).unwrap();
                    if let Some((address_cells, size_cells)) = intc_cells {
                        intc.set_prop("#address-cells", address_cells).unwrap();
                        intc.set_prop("#size-cells", size_cells).unwrap();
                    }
                    let its = intc.subnode_mut("msic").unwrap();
                    its.set_prop("compatible", compatible).unwrap();
                    if let Some(reg) = its_reg {
                        its.set_prop("reg", reg).unwrap();
                    }
                })
            };
        let its = r(0x4000_0000, 0x2_0000);
        // /intc's own cells, not the root's.
        assert_eq!(
            read_back(&with_its(
                Some((2, 2)),
                "arm,gic-v3-its",
                Some(reg(&[its], 2, 2))
            )),
            Ok(Gic {
                reg: vec![r(0x1000, 0x10)],
                ranges_empty: true,
                its: Some(vec![its]),
            })
        );
        assert_eq!(
            read_back(&with_its(None, "arm,gic-v3-its", Some(reg(&[its], 2, 1))))
                .unwrap()
                .its,
            Some(vec![its])
        );
        assert_eq!(
            read_back(&with_its(None, "arm,gic-v3-its", Some(reg(&[its], 1, 1)))),
            Err(FdtError::BadCells)
        );
        assert_eq!(
            read_back(&with_its(
                Some((2, 2)),
                "arm,gic-v3",
                Some(reg(&[its], 2, 2))
            )),
            Err(FdtError::NotIts)
        );
        assert_eq!(
            read_back(&with_its(Some((2, 2)), "arm,gic-v3-its", None)),
            Err(FdtError::NoReg(ITS_PATH))
        );
        // /intc's cell counts: one given, the other defaulted.
        let one_given = |name: &str, value: u32, its_reg: Vec<u32>| {
            written(|root| {
                let intc = gic(root, vec![0, 0x1000, 0x10]);
                intc.set_prop(name, value).unwrap();
                let msic = intc.subnode_mut("msic").unwrap();
                msic.set_prop("compatible", "arm,gic-v3-its").unwrap();
                msic.set_prop("reg", its_reg).unwrap();
            })
        };
        assert_eq!(
            read_back(&one_given("#address-cells", 1, reg(&[its], 1, 1)))
                .unwrap()
                .its,
            Some(vec![its])
        );
        assert_eq!(
            read_back(&one_given("#size-cells", 2, reg(&[its], 2, 2)))
                .unwrap()
                .its,
            Some(vec![its])
        );
        // /intc's cell counts not one u32, with an ITS to decode.
        for (name, value) in [
            ("#address-cells", vec![0u8, 0, 0, 0, 0, 0, 0, 2]),
            ("#size-cells", vec![0u8, 1]),
            ("#size-cells", vec![]),
        ] {
            let blob = written(|root| {
                let intc = gic(root, vec![0, 0x1000, 0x10]);
                intc.set_prop(name, value).unwrap();
                let msic = intc.subnode_mut("msic").unwrap();
                msic.set_prop("compatible", "arm,gic-v3-its").unwrap();
                msic.set_prop("reg", reg(&[its], 2, 1)).unwrap();
            });
            assert_eq!(read_back(&blob), Err(FdtError::BadCells), "{name}");
        }
        // No ITS node: none, whatever other children /intc has.
        let blob = written(|root| {
            let intc = gic(root, vec![0, 0x1000, 0x10]);
            let other = intc.subnode_mut("its@40000000").unwrap();
            other.set_prop("compatible", "arm,gic-v3-its").unwrap();
            other.set_prop("reg", vec![1u32]).unwrap();
        });
        assert_eq!(
            read_back(&blob),
            Ok(Gic {
                reg: vec![r(0x1000, 0x10)],
                ranges_empty: false,
                its: None,
            })
        );
        // ranges_empty is set only by an empty ranges.
        let blob = written(|root| {
            gic(root, vec![0, 0x1000, 0x10])
                .set_prop("ranges", vec![0u32; 5])
                .unwrap();
        });
        assert!(!read_back(&blob).unwrap().ranges_empty);
    }

    // E7-B8: a defective blob is never Ok; which error comes first is
    // unspecified, so only Err is asserted where defects combine.
    #[test]
    fn e7_b8_defects_never_ok() {
        let good = small(2, 1, reg(&[r(0x1000, 0x10)], 2, 1));
        assert!(read_back(&good).is_ok());
        let mut defective = Vec::new();
        // B1 and A1 at once: last_comp_version 18 and a bad magic.
        let mut b = good.clone();
        set_word(&mut b, LAST_COMP_VERSION_WORD, 18);
        b[0] = 0;
        defective.push(b);
        // B1 and B5: too big, and a reg that is not whole entries.
        let mut b = small(2, 1, vec![0, 1]);
        set_word(&mut b, TOTALSIZE_WORD, MAX_SIZE + 1);
        defective.push(b);
        // B2 and B6: a bad root cell count and no GIC.
        defective.push(written(|root| {
            root.set_prop("#address-cells", vec![0u8; 3]).unwrap();
        }));
        // B6 and B7.
        defective.push(written(|root| {
            let intc = root.subnode_mut("intc").unwrap();
            intc.subnode_mut("msic").unwrap();
        }));
        for b in defective {
            assert!(read_back(&b).is_err());
        }
    }

    // E7-B9: trees written with cros_fdt's writer read back to the values
    // written: root and /intc cell counts 1-4 or missing, 1-3 GIC entries,
    // an ITS or none, values filling the cells.
    #[test]
    fn e7_b9_round_trip_cros_fdt_writer() {
        let mut values = Xorshift64(0x9e37_79b9_7f4a_7c15);
        let mut cases = 0;
        for root_cells in every_cell_counts() {
            for intc_cells in every_cell_counts() {
                cases += check_round_trips(&mut values, root_cells, intc_cells);
            }
        }
        assert_eq!(cases, 5 * 5 * 5 * 5 * 3);
    }

    // xorshift64: values that change from case to case, the same each run.
    struct Xorshift64(u64);

    impl Xorshift64 {
        fn next(&mut self) -> u64 {
            self.0 ^= self.0 << 13;
            self.0 ^= self.0 >> 7;
            self.0 ^= self.0 << 17;
            self.0
        }

        // A value that fits `cells` cells (64 bits at most).
        fn fitting(&mut self, cells: u32) -> u64 {
            let value = self.next();
            if cells == 1 {
                value & 0xffff_ffff
            } else {
                value
            }
        }
    }

    // A node's (`#address-cells`, `#size-cells`) as a tree is written with
    // them: each 1 to 4, or absent.
    type CellCounts = (Option<u32>, Option<u32>);

    fn every_cell_counts() -> Vec<CellCounts> {
        let choices = [None, Some(1u32), Some(2), Some(3), Some(4)];
        let mut all = Vec::new();
        for address_cells in choices {
            for size_cells in choices {
                all.push((address_cells, size_cells));
            }
        }
        all
    }

    fn set_cell_counts(node: &mut FdtNode, (address_cells, size_cells): CellCounts) {
        if let Some(count) = address_cells {
            node.set_prop("#address-cells", count).unwrap();
        }
        if let Some(count) = size_cells {
            node.set_prop("#size-cells", count).unwrap();
        }
    }

    // The counts a reader takes: the ones given, else 2 and 1.
    fn counts_read((address_cells, size_cells): CellCounts) -> (u32, u32) {
        (address_cells.unwrap_or(2), size_cells.unwrap_or(1))
    }

    // Round trips of 1 to 3 GIC entries with these cell counts; returns
    // how many.
    fn check_round_trips(
        values: &mut Xorshift64,
        root_cells: CellCounts,
        intc_cells: CellCounts,
    ) -> usize {
        let gic_entry_counts = 1..=3usize;
        let cases = gic_entry_counts.clone().count();
        for gic_entries in gic_entry_counts {
            check_round_trip(values, root_cells, intc_cells, gic_entries);
        }
        cases
    }

    fn check_round_trip(
        values: &mut Xorshift64,
        root_cells: CellCounts,
        intc_cells: CellCounts,
        gic_entries: usize,
    ) {
        let (address_cells, size_cells) = counts_read(root_cells);
        let (its_address_cells, its_size_cells) = counts_read(intc_cells);
        let gic_reg: Vec<Range> = (0..gic_entries)
            .map(|_| r(values.fitting(address_cells), values.fitting(size_cells)))
            .collect();
        let has_its = values.next().is_multiple_of(2);
        let its_reg = vec![r(
            values.fitting(its_address_cells),
            values.fitting(its_size_cells),
        )];
        let blob = written(|root| {
            set_cell_counts(root, root_cells);
            let intc = gic(root, reg(&gic_reg, address_cells, size_cells));
            set_cell_counts(intc, intc_cells);
            if has_its {
                intc.set_prop("ranges", ()).unwrap();
                let its = intc.subnode_mut("msic").unwrap();
                its.set_prop("compatible", "arm,gic-v3-its").unwrap();
                its.set_prop("reg", reg(&its_reg, its_address_cells, its_size_cells))
                    .unwrap();
            }
        });
        assert_eq!(
            read_back(&blob),
            Ok(Gic {
                reg: gic_reg,
                ranges_empty: has_its,
                its: has_its.then_some(its_reg),
            }),
            "root {root_cells:?} intc {intc_cells:?} gic entries {gic_entries}"
        );
    }

    // E7-A3 (inherited, follow cros_fdt): UTF-8 is checked only for the
    // strings up to the first empty string, not for the whole block.
    #[test]
    fn e7_a3_strings_utf8_only_up_to_the_first_empty_string() {
        let good = small(1, 1, vec![0x1000, 0x10]);
        // Bytes appended to the strings block, which ends the blob; the
        // block already ends in NUL.
        let with_tail = |tail: &[u8]| {
            let total = word(&good, TOTALSIZE_WORD);
            let strings_offset = word(&good, OFF_DT_STRINGS_WORD);
            let strings_size = word(&good, SIZE_DT_STRINGS_WORD);
            assert_eq!(
                strings_offset + strings_size,
                total,
                "the strings block ends the blob"
            );
            let mut b = good.clone();
            b.extend_from_slice(tail);
            set_word(&mut b, TOTALSIZE_WORD, total + tail.len() as u32);
            set_word(
                &mut b,
                SIZE_DT_STRINGS_WORD,
                strings_size + tail.len() as u32,
            );
            b
        };
        // Not UTF-8, past an empty string: not checked.
        assert!(read_back(&with_tail(b"\0\xff\xfe\0")).is_ok());
        // Not UTF-8, before the first empty string: refused.
        assert!(matches!(
            read_back(&with_tail(b"\xff\xfe\0")),
            Err(FdtError::Parse(_))
        ));
    }

    // E7-A1 (inherited): cros_fdt's header checks reach the caller as
    // Parse; it does not check the structure block's alignment (Q-F3).
    #[test]
    fn e7_a1_cros_fdt_header_checks() {
        let good = small(2, 1, reg(&[r(0x1000, 0x10)], 2, 1));
        let parse = |b: &[u8]| matches!(read_back(b), Err(FdtError::Parse(_)));
        let mut b = good.clone();
        b[0] = 0;
        assert!(parse(&b));
        let mut b = good.clone();
        set_word(&mut b, VERSION_WORD, 16);
        assert!(parse(&b));
        // The structure block 2 bytes off alignment: accepted.
        let off_struct = word(&good, OFF_DT_STRUCT_WORD) as usize;
        let mut b = good[..off_struct].to_vec();
        b.extend_from_slice(&[0, 0]);
        b.extend_from_slice(&good[off_struct..]);
        for moved in [TOTALSIZE_WORD, OFF_DT_STRUCT_WORD, OFF_DT_STRINGS_WORD] {
            let shifted = word(&b, moved) + 2;
            set_word(&mut b, moved, shifted);
        }
        assert_eq!(
            read_back(&b),
            Ok(Gic {
                reg: vec![r(0x1000, 0x10)],
                ranges_empty: false,
                its: None,
            })
        );
    }

    // E7-A2 (inherited, decided Q-F1): a property given twice keeps the
    // last value, as cros_fdt reads it.
    #[test]
    fn e7_a2_duplicate_property_last_wins() {
        // Write `reh` after `reg`, then rename it in the strings block.
        let mut b = written(|root| {
            root.set_prop("#address-cells", 1u32).unwrap();
            root.set_prop("#size-cells", 1u32).unwrap();
            let intc = gic(root, vec![0x1000, 0x10]);
            intc.set_prop("reh", vec![0x2000u32, 0x20]).unwrap();
        });
        let off_strings = word(&b, OFF_DT_STRINGS_WORD) as usize;
        let at = off_strings
            + b[off_strings..]
                .windows(4)
                .position(|w| w == b"reh\0")
                .unwrap();
        b[at + 2] = b'g';
        assert_eq!(read_back(&b).unwrap().reg, vec![r(0x2000, 0x20)]);
    }

    // E7-A4 (inherited): cros_fdt's string list drops pieces that are not
    // UTF-8 and stops at an empty one; B6 sees what it returns.
    #[test]
    fn e7_a4_compatible_as_cros_fdt_reads_it() {
        let with = |compatible: &[u8]| {
            written(|root| {
                gic(root, vec![0, 0x1000, 0x10])
                    .set_prop("compatible", compatible)
                    .unwrap();
            })
        };
        assert!(read_back(&with(b"\xff\0arm,gic-v3\0")).is_ok());
        assert_eq!(
            read_back(&with(b"x\0\0arm,gic-v3\0")),
            Err(FdtError::NoGic("not arm,gic-v3"))
        );
        // Not NUL-terminated: no list at all.
        assert_eq!(
            read_back(&with(b"arm,gic-v3")),
            Err(FdtError::NoGic("not arm,gic-v3"))
        );
    }

    // E7-A5: the deepest tree B1 lets through (empty names, 8 bytes per
    // level) parses without exhausting the stack.
    #[test]
    fn e7_a5_deepest_tree_within_the_size_limit() {
        // An empty memory reservation map is its 16-byte terminator; a
        // node with an empty name is its BEGIN_NODE token, the name padded
        // to 4 bytes and its END_NODE token.
        // The devicetree spec's 40-byte header, written out rather than
        // taken from the code under test.
        let header_bytes = 40;
        let rsvmap_bytes = 16;
        let bytes_per_node = 12;
        let end_token_bytes = 4;
        let root_and_end_bytes = bytes_per_node + end_token_bytes;
        let fixed = header_bytes + rsvmap_bytes + root_and_end_bytes;
        let depth = (MAX_SIZE as usize - fixed) / bytes_per_node;
        let mut structs = Vec::new();
        for _ in 0..=depth {
            structs.extend_from_slice(&FDT_BEGIN_NODE.to_be_bytes());
            structs.extend_from_slice(&[0; 4]);
        }
        for _ in 0..=depth {
            structs.extend_from_slice(&FDT_END_NODE.to_be_bytes());
        }
        structs.extend_from_slice(&FDT_END.to_be_bytes());
        let off_struct = (header_bytes + rsvmap_bytes) as u32;
        let total = off_struct + structs.len() as u32;
        assert!(total <= MAX_SIZE);
        // The words not set (boot_cpuid_phys, size_dt_strings) are 0.
        let mut b = vec![0u8; off_struct as usize];
        set_word(&mut b, MAGIC_WORD, 0xd00d_feed);
        set_word(&mut b, TOTALSIZE_WORD, total);
        set_word(&mut b, OFF_DT_STRUCT_WORD, off_struct);
        // An empty strings block at the end.
        set_word(&mut b, OFF_DT_STRINGS_WORD, total);
        set_word(&mut b, OFF_MEM_RSVMAP_WORD, header_bytes as u32);
        set_word(&mut b, VERSION_WORD, 17);
        set_word(&mut b, LAST_COMP_VERSION_WORD, 16);
        set_word(&mut b, SIZE_DT_STRUCT_WORD, structs.len() as u32);
        b.extend_from_slice(&structs);
        assert_eq!(read_back(&b), Err(FdtError::NoGic("no such node")));
    }

    // E10.2a: the copy's own totalsize is checked by cros_fdt against the
    // copy (not past it); bytes past it are ignored.
    #[test]
    fn e10_2a_copy_totalsize_within_the_copy() {
        let good = small(2, 1, reg(&[r(0x1000, 0x10)], 2, 1));
        let want = read_back(&good);
        assert!(want.is_ok());
        let mut longer = good.clone();
        longer.extend_from_slice(&[0xff; 16]);
        assert_eq!(read_back(&longer), want);
        assert!(matches!(
            read_back(&good[..good.len() - 1]),
            Err(FdtError::Parse(_))
        ));
    }
}

#[cfg(kani)]
mod kani_proofs {
    //! Kani proofs of the spec's E7-B1-B5 for the extraction's pure
    //! functions (design/acrn-spec-draft.md), written by the prover.
    //! Expected values from the spec and the Devicetree Specification v0.4
    //! (5.2: the header is big-endian u32 words, totalsize at offset 4,
    //! last_comp_version at 24; 2.3.5: cell counts are one `<u32>`,
    //! defaults 2 and 1; 2.3.6: `reg` is (address, length) pairs of
    //! big-endian cells), worked out here in u128, never with
    //! check_header, cell_count, cells_value or decode_reg themselves.
    //! Only H, nebula's patch room, comes from the code
    //! (NEBULA_FDT_HEADROOM): the spec leaves it to measurement (E10.2,
    //! Q11).

    use super::cell_count;
    use super::cells_value;
    use super::check_header;
    use super::decode_reg;
    use super::FdtError;
    use super::DEFAULT_ADDRESS_CELLS;
    use super::DEFAULT_SIZE_CELLS;
    use crate::acrn_core::traps::NEBULA_FDT_HEADROOM;

    // The device tree header (DT spec 5.2).
    const HEADER_BYTES: usize = 40;
    const TOTALSIZE_OFFSET: usize = 4;
    const LAST_COMP_VERSION_OFFSET: usize = 24;
    // E7-B1, Q15: the highest last_comp_version accepted.
    const LAST_COMP_VERSION_MAX: u128 = 17;
    // E10.2: nebula's two-page window for the tree.
    const WINDOW_BYTES: u128 = 0x2000;
    // A cell is a big-endian u32 (DT spec 2.2.4).
    const CELL_BYTES: usize = 4;
    // Two cells make 64 bits, four 128 bits, all `cells_number` keeps.
    const CELLS_IN_U64: usize = 2;
    const CELLS_IN_U128: usize = 4;
    // The bound on property values here: 24 bytes, six cells.
    const VALUE_BYTES: usize = 24;
    const MAX_CELLS: usize = VALUE_BYTES / CELL_BYTES;
    // Up to three (1, 1) entries fit VALUE_BYTES.
    const MAX_ENTRIES: usize = 3;
    // E7-B2: a cell count property of up to 8 bytes here.
    const MAX_COUNT_PROPERTY_BYTES: usize = 8;

    type Value = [u8; VALUE_BYTES];

    // The big-endian u32 at byte `offset`, widened.
    fn be_u32(bytes: &[u8], offset: usize) -> u128 {
        (bytes[offset] as u128) << 24
            | (bytes[offset + 1] as u128) << 16
            | (bytes[offset + 2] as u128) << 8
            | bytes[offset + 3] as u128
    }

    // The number `cells` big-endian cells at byte `offset` make, if
    // it fits 64 bits, in u128: the cells above the low four must be 0 and
    // the low four (at most 128 bits) at most 2^64 - 1. (Not "the cells
    // above the low two are 0", as the code has it: the same number,
    // computed differently.)
    fn cells_number(bytes: &[u8], offset: usize, cells: usize) -> Option<u64> {
        let mut number = 0u128;
        let mut i = 0;
        while i < cells {
            let cell = be_u32(bytes, offset + CELL_BYTES * i);
            let above_the_low_four = cells - i > CELLS_IN_U128;
            if !above_the_low_four {
                number = number << u32::BITS | cell;
            } else if cell != 0 {
                return None;
            }
            i += 1;
        }
        u64::try_from(number).ok()
    }

    /// E7-B1: any 40-byte header passes exactly when its totalsize is at
    /// most 8192 - H (nebula's two-page window less its patch room, E10.2)
    /// and its last_comp_version is at most 17 (Q15); nothing else in it
    /// matters. Which error a header with both defects gets is
    /// unspecified (B8).
    #[kani::proof]
    fn proof_check_header_any_header() {
        let header: [u8; HEADER_BYTES] = kani::any();
        let got = check_header(&header);
        let totalsize = be_u32(&header, TOTALSIZE_OFFSET);
        let last_comp_version = be_u32(&header, LAST_COMP_VERSION_OFFSET);
        let room = WINDOW_BYTES - NEBULA_FDT_HEADROOM as u128;
        // H leaves room for at least a header.
        assert!(room >= HEADER_BYTES as u128 && room <= WINDOW_BYTES, "H");
        let size_ok = totalsize <= room;
        let version_ok = last_comp_version <= LAST_COMP_VERSION_MAX;
        assert!(got.is_ok() == (size_ok && version_ok), "E7-B1");
        if !size_ok {
            assert!(got.is_err(), "E7-B1: totalsize");
        }
        if !version_ok {
            assert!(got.is_err(), "E7-B1: last_comp_version");
        }
    }

    /// E7-B2: a cell count property read as raw bytes: absent gives the
    /// default (2 for `#address-cells`, 1 for `#size-cells`), exactly 4
    /// bytes give their big-endian u32 (any value; 0 is refused later, B4),
    /// any other length (0 to 8 bytes here) is BadCells.
    #[kani::proof]
    fn proof_cell_count_any_value() {
        assert!(
            DEFAULT_ADDRESS_CELLS == 2 && DEFAULT_SIZE_CELLS == 1,
            "E7-B2: DT spec 2.3.5 defaults"
        );
        let bytes: [u8; MAX_COUNT_PROPERTY_BYTES] = kani::any();
        let len: usize = kani::any();
        kani::assume(len <= MAX_COUNT_PROPERTY_BYTES);
        let default: u32 = kani::any();
        let present: bool = kani::any();
        let property = if present { Some(&bytes[..len]) } else { None };
        let got = cell_count(property, default);
        if !present {
            assert!(got == Ok(default), "E7-B2: missing -> default");
        } else if len == CELL_BYTES {
            assert!(
                got == Ok(be_u32(&bytes, 0) as u32),
                "E7-B2: one big-endian u32"
            );
        } else {
            assert!(matches!(got, Err(FdtError::BadCells)), "E7-B2: not 4 bytes");
        }
    }

    /// E7-B3: any 0 to 6 big-endian cells make a number exactly when it
    /// fits 64 bits (every cell above the low two 0), and then that
    /// number; BadCells otherwise. No overflow or panic for any count.
    /// (Each count is a concrete iteration: a symbolic length keeps Kani
    /// in symbolic execution for long.)
    #[kani::proof]
    #[kani::unwind(8)]
    fn proof_cells_value_any_cells() {
        let bytes: Value = kani::any();
        for cells in 0..=MAX_CELLS {
            let got = cells_value(&bytes[..CELL_BYTES * cells]);
            match cells_number(&bytes, 0, cells) {
                Some(number) => assert!(got == Ok(number), "E7-B3: the number"),
                None => assert!(got == Err(FdtError::BadCells), "E7-B3: past 64 bits"),
            }
            kani::cover!(
                cells == MAX_CELLS && got.is_ok(),
                "six cells, four of them 0"
            );
            kani::cover!(
                cells == CELLS_IN_U64 + 1 && got.is_err(),
                "a non-zero third cell"
            );
        }
    }

    // E7-B4: decoding `value` with a count of 0 on either side, and
    // `other_count` on the other, is BadCells both ways.
    fn check_zero_count_refused(value: &[u8], other_count: u32) {
        let zero_address_cells = decode_reg(value, 0, other_count);
        assert!(
            matches!(zero_address_cells, Err(FdtError::BadCells)),
            "E7-B4"
        );
        let zero_size_cells = decode_reg(value, other_count, 0);
        assert!(matches!(zero_size_cells, Err(FdtError::BadCells)), "E7-B4");
    }

    /// E7-B4: a cell count of 0 is BadCells, whatever the other count
    /// (any u32) and whatever the value (0 to 24 bytes, each length a
    /// concrete iteration). This is the proof for every count, on the code
    /// as it is (a zero count is refused before the count is used, so it
    /// takes seconds). It is not the harness that shows the check can
    /// fail: on a decoder that goes on with a zero count, the symbolic
    /// count reaches the entry division and Kani does not finish (mutants
    /// F7 and A-F7d: over 90 minutes and 8.5 hours). The two concrete
    /// harnesses below are.
    #[kani::proof]
    #[kani::unwind(26)]
    fn proof_decode_reg_zero_counts() {
        let bytes: Value = kani::any();
        let other_count: u32 = kani::any();
        for len in 0..=VALUE_BYTES {
            check_zero_count_refused(&bytes[..len], other_count);
        }
    }

    // E7-B4 for the concrete other counts `other_counts`: with a count of
    // 0 on either side, every value of 0 to 24 bytes is BadCells.
    fn zero_count_with(other_counts: &[u32]) {
        let bytes: Value = kani::any();
        for &other_count in other_counts {
            for len in 0..=VALUE_BYTES {
                check_zero_count_refused(&bytes[..len], other_count);
            }
        }
    }

    /// E7-B4 for every other count 0 to 7: 1 to 6 are all the counts whose
    /// entry, (0 + n) * 4 bytes, divides a non-empty value of up to 24
    /// bytes, so they are where a decoder that took a zero count could
    /// return Ok for a non-empty `reg`; 0 is both counts zero (an entry of
    /// 0 bytes); 7 is the first whose entry no such value holds. (The
    /// earlier example list 1, 2, 3, 6, 7, u32::MAX left out 4 and 5, and
    /// the audit's mutant A-F7d, zero address cells taken with 4 or 5 size
    /// cells, passed it.)
    #[kani::proof]
    #[kani::unwind(26)]
    fn proof_decode_reg_zero_count_small() {
        zero_count_with(&[0, 1, 2, 3, 4, 5, 6, 7]);
    }

    /// E7-B4 for the large other counts of proof_decode_reg_large_counts'
    /// sample: u32::MAX, 2^31, and the counts whose entry size wraps a u32
    /// to 0, 4 or 8 (2^30, 2^30 + 1, 2^30 + 2), which a u32 computation
    /// would take for an entry that fits.
    #[kani::proof]
    #[kani::unwind(26)]
    fn proof_decode_reg_zero_count_large() {
        zero_count_with(&[u32::MAX, 0x8000_0000, 0x4000_0000, 0x4000_0001, 0x4000_0002]);
    }

    /// E7-B5 for non-zero cell counts no 24-byte `reg` can hold an entry
    /// of (address + size cells above 6): an empty value is no entries,
    /// any other value of 1 to 24 bytes is not a whole number of entries
    /// (4 * (address cells + size cells) > 24 bytes, in u128), so
    /// BadCells, with no overflow. The counts are a fixed sample: just
    /// past 6, large, and pairs whose entry size wraps a u32 to 4 or 8
    /// (0x4000_0000 + 1 or + 2 cells), which a u32 computation would take
    /// for a whole entry. Symbolic counts with any value kept Kani busy
    /// for over 35 minutes (the decoder divides by them and sizes its
    /// output by them), even for an empty value.
    #[kani::proof]
    #[kani::unwind(26)]
    fn proof_decode_reg_large_counts() {
        const COUNT_PAIRS: [(u32, u32); 11] = [
            (1, 6),
            (6, 1),
            (3, 4),
            (7, 7),
            (1, u32::MAX),
            (u32::MAX, 1),
            (u32::MAX, u32::MAX),
            (0x8000_0000, 0x8000_0000),
            (0x4000_0000, 1),
            (1, 0x4000_0000),
            (0x4000_0000, 2),
        ];
        let bytes: Value = kani::any();
        for (address_cells, size_cells) in COUNT_PAIRS {
            let empty = decode_reg(&[], address_cells, size_cells);
            assert!(
                matches!(empty, Ok(reg) if reg.is_empty()),
                "E7-B5: no entries"
            );
            let entry_bytes = CELL_BYTES as u128 * (address_cells as u128 + size_cells as u128);
            for len in 1..=VALUE_BYTES {
                assert!(entry_bytes > len as u128);
                let got = decode_reg(&bytes[..len], address_cells, size_cells);
                assert!(
                    matches!(got, Err(FdtError::BadCells)),
                    "E7-B5: whole entries"
                );
            }
        }
    }

    // (The fdt harnesses compare results with matches!, not ==: the
    // derived PartialEq of Result<Vec<Range>, FdtError> walks a Vec and a
    // String in symbolic execution at every call; the property is the
    // same.)

    // The (address, size) of each of the first `entry_count` entries of
    // `ADDRESS_CELLS` + `SIZE_CELLS` cells in `bytes`, read big-endian;
    // None if a number does not fit 64 bits (B3).
    fn expected_entries<const ADDRESS_CELLS: usize, const SIZE_CELLS: usize>(
        bytes: &Value,
        entry_count: usize,
    ) -> Option<[(u64, u64); MAX_ENTRIES]> {
        let entry_bytes = CELL_BYTES * (ADDRESS_CELLS + SIZE_CELLS);
        let mut entries = [(0u64, 0u64); MAX_ENTRIES];
        let mut all_fit = true;
        for (k, entry) in entries.iter_mut().enumerate().take(entry_count) {
            let address_offset = k * entry_bytes;
            let size_offset = address_offset + CELL_BYTES * ADDRESS_CELLS;
            let address = cells_number(bytes, address_offset, ADDRESS_CELLS);
            let size = cells_number(bytes, size_offset, SIZE_CELLS);
            match (address, size) {
                (Some(address), Some(size)) => *entry = (address, size),
                _ => all_fit = false,
            }
        }
        all_fit.then_some(entries)
    }

    // E7-B5 for `ADDRESS_CELLS` address and `SIZE_CELLS` size cells (both
    // at least 1) and any value of 0 to 24 bytes (each length a concrete
    // iteration): a length that is not a multiple of 4 * (ADDRESS_CELLS +
    // SIZE_CELLS) is BadCells; otherwise each entry is (address, size)
    // read big-endian in those cells, and the value decodes exactly when
    // every number fits 64 bits (B3), into one range per entry.
    fn decode_reg_with<const ADDRESS_CELLS: usize, const SIZE_CELLS: usize>(bytes: &Value) {
        let entry_bytes = CELL_BYTES * (ADDRESS_CELLS + SIZE_CELLS);
        for len in 0..=VALUE_BYTES {
            let got = decode_reg(&bytes[..len], ADDRESS_CELLS as u32, SIZE_CELLS as u32);
            if len % entry_bytes != 0 {
                assert!(
                    matches!(got, Err(FdtError::BadCells)),
                    "E7-B5: whole entries"
                );
                continue;
            }
            let entry_count = len / entry_bytes;
            let Some(expected) = expected_entries::<ADDRESS_CELLS, SIZE_CELLS>(bytes, entry_count)
            else {
                assert!(
                    matches!(got, Err(FdtError::BadCells)),
                    "E7-B5: past 64 bits"
                );
                continue;
            };
            let reg = got.expect("E7-B5: whole entries that fit decode");
            assert!(reg.len() == entry_count, "E7-B5: one range per entry");
            for k in 0..entry_count {
                let entry = (reg[k].base, reg[k].size);
                assert!(entry == expected[k], "E7-B5: big-endian entries");
            }
        }
    }

    // E7-B3, B5: decode_reg_with for every pair of non-zero cell counts
    // whose entry fits 24 bytes (address + size cells at most 6), one
    // harness per address-cell count, values of up to 24 bytes (up to
    // three (1, 1) entries; cells above the low two, up to four). Zero
    // counts: proof_decode_reg_zero_counts; larger counts:
    // proof_decode_reg_large_counts (a sample).

    /// E7-B3, B5: one address cell, 1 to 5 size cells.
    #[kani::proof]
    #[kani::unwind(26)]
    fn proof_decode_reg_address_cells_1() {
        let bytes: Value = kani::any();
        decode_reg_with::<1, 1>(&bytes);
        decode_reg_with::<1, 2>(&bytes);
        decode_reg_with::<1, 3>(&bytes);
        decode_reg_with::<1, 4>(&bytes);
        decode_reg_with::<1, 5>(&bytes);
    }

    /// E7-B3, B5: two address cells, 1 to 4 size cells.
    #[kani::proof]
    #[kani::unwind(26)]
    fn proof_decode_reg_address_cells_2() {
        let bytes: Value = kani::any();
        decode_reg_with::<2, 1>(&bytes);
        decode_reg_with::<2, 2>(&bytes);
        decode_reg_with::<2, 3>(&bytes);
        decode_reg_with::<2, 4>(&bytes);
    }

    /// E7-B3, B5: three to five address cells, as many size cells as fit.
    #[kani::proof]
    #[kani::unwind(26)]
    fn proof_decode_reg_address_cells_3_to_5() {
        let bytes: Value = kani::any();
        decode_reg_with::<3, 1>(&bytes);
        decode_reg_with::<3, 2>(&bytes);
        decode_reg_with::<3, 3>(&bytes);
        decode_reg_with::<4, 1>(&bytes);
        decode_reg_with::<4, 2>(&bytes);
        decode_reg_with::<5, 1>(&bytes);
    }
}
