// SPDX-License-Identifier: BSD-3-Clause

// Copyright 2026 Open Trust Group. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! OTG: fuzzes acrn's device tree read-back,
//! `hypervisor::acrn_core::fdt::read_back` -- cros_fdt's parser and acrn's
//! extraction of the GIC -- against design/acrn-spec-draft.md E7-A1-A3,
//! A5, A7 and E7-B1-B9 (and E10.2a: the parse is of the copy alone).
//!
//! The first byte picks the mode:
//! - generated: a tree written with cros_fdt's writer from the input (root cells, `/intc` with its
//!   `interrupt-controller`, `compatible`, `reg`, own cells and `ranges`, `/intc/msic`, other
//!   nodes); the result must be the generator's ground truth: the values written, or one of the
//!   errors its defects allow (B9, B2-B7);
//! - deep: the same with a chain of nested nodes as long as 8 KiB allows (A5);
//! - mutated: a generated tree with header fields set near their limits, the structure block moved,
//!   a property moved after a subnode, a property or a node duplicated, bytes after END, strings
//!   bytes or any bytes changed;
//! - raw: any bytes, at most 8 KiB.
//!
//! Mutated and raw blobs are checked against a reference written here
//! from the spec's E7-A rows (what cros_fdt checks and what it does not)
//! and E7-B rows, and the Devicetree Specification v0.4 (5.2, 5.4, 2.2,
//! 2.3.5), never from acrn_core or cros_fdt's parser.
//!
//! Error precedence is unspecified (B8): any applicable error passes, Ok
//! never does for a defective blob. Where the spec leaves an outcome open
//! (`Want::open`), both are accepted, and an Ok must still be the values
//! the reference gives.

#![cfg(not(test))]
#![no_main]

use std::collections::BTreeSet;

use cros_fdt::Fdt;
use cros_fdt::FdtNode;
use crosvm_fuzz::acrn_input::Input;
use crosvm_fuzz::fuzz_target;
use hypervisor::acrn_core::fdt::read_back;
use hypervisor::acrn_core::fdt::FdtError;
use hypervisor::acrn_core::fdt::Gic;
use hypervisor::acrn_core::traps::Range;
use hypervisor::acrn_core::traps::NEBULA_FDT_HEADROOM;

// Devicetree Specification v0.4, 5.4.1: structure block tokens.
const BEGIN_NODE: u32 = 1;
const END_NODE: u32 = 2;
const PROP: u32 = 3;
const NOP: u32 = 4;
const END: u32 = 9;
const TOKEN_SIZE: usize = 4;
// Devicetree Specification v0.4, 5.2: the header, ten big-endian u32
// fields, by byte offset.
const MAGIC: u32 = 0xd00d_feed;
const HEADER_SIZE: usize = 40;
const HEADER_FIELDS: usize = 10;
const MAGIC_FIELD: usize = 0;
const TOTALSIZE: usize = 4;
const OFF_DT_STRUCT: usize = 8;
const OFF_DT_STRINGS: usize = 12;
const OFF_MEM_RSVMAP: usize = 16;
const VERSION: usize = 20;
const LAST_COMP_VERSION: usize = 24;
const SIZE_DT_STRINGS: usize = 32;
const SIZE_DT_STRUCT: usize = 36;
/// A reserve map entry: a u64 address and a u64 size.
const RESERVE_ENTRY_SIZE: usize = 16;
/// E7-A1: cros_fdt refuses a version below 17.
const MIN_VERSION: u64 = 17;
/// Devicetree Specification v0.4, 2.2.1: a node name is 1 to 31
/// characters.
const MAX_NODE_NAME_LEN: usize = 31;
/// The input is the copy E10.2a makes, at most the 8 KiB window.
const MAX_INPUT: usize = 0x2000;
/// E7-B1/E10.2: totalsize <= 8192 - H. H is a measured configuration
/// value, not logic (spec Q11); this target is written for H = 0x800 and
/// stops if the configuration changes (see the check in the target).
const NEBULA_HEADROOM: usize = 0x800;
const MAX_TOTALSIZE: u64 = (MAX_INPUT - NEBULA_HEADROOM) as u64;
/// E7-B1 (Q15).
const MAX_LAST_COMP_VERSION: u64 = 17;
/// B2: the default cell counts.
const DEFAULT_ADDRESS_CELLS: u32 = 2;
const DEFAULT_SIZE_CELLS: u32 = 1;
/// A header field: a big-endian u32.
const HEADER_FIELD_SIZE: usize = 4;
/// B3: cells above the low two must be 0.
const VALUE_CELLS: usize = 2;
const CELL_SIZE: usize = 4;

/// The error kinds of the read-back; precedence is unspecified (B8).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Kind {
    Short,
    TooBig,
    LastComp,
    Parse,
    NoGic,
    NotIts,
    NoReg,
    BadCells,
}

fn kind(error: &FdtError) -> Kind {
    match error {
        FdtError::Short => Kind::Short,
        FdtError::TooBig { .. } => Kind::TooBig,
        FdtError::LastCompVersion(_) => Kind::LastComp,
        FdtError::Parse(_) => Kind::Parse,
        FdtError::NoGic(_) => Kind::NoGic,
        FdtError::NotIts => Kind::NotIts,
        FdtError::NoReg(_) => Kind::NoReg,
        FdtError::BadCells => Kind::BadCells,
    }
}

/// What the spec allows for a blob.
#[derive(Debug, Default)]
struct Want {
    /// Errors that apply (any one of them may be returned, B8).
    errors: BTreeSet<Kind>,
    /// The Ok result, if the blob is not defective.
    ok: Option<Gic>,
    /// Cases the spec leaves open, by reason (Ok and Parse both allowed).
    open: Vec<&'static str>,
    reasons: Vec<&'static str>,
}

impl Want {
    fn defective(&self) -> bool {
        !self.errors.is_empty()
    }

    fn refuse(&mut self, kind: Kind, reason: &'static str) {
        self.errors.insert(kind);
        self.reasons.push(reason);
    }

    fn check(&self, got: &Result<Gic, FdtError>, blob: &[u8]) {
        let hex = Hex(blob);
        match got {
            Ok(gic) => {
                assert!(
                    !self.defective(),
                    "B8 Ok({gic:?}) for a defective blob: {self:?} {hex}"
                );
                let Some(want) = &self.ok else {
                    panic!("B8 Ok({gic:?}), spec says Err: {self:?} {hex}");
                };
                assert_eq!(gic, want, "B9/B2-B7 values: {self:?} {hex}");
            }
            Err(error) => {
                let kind = kind(error);
                let open_parse = kind == Kind::Parse && !self.open.is_empty();
                assert!(
                    self.errors.contains(&kind) || open_parse,
                    "B8 {error:?} does not apply: {self:?} {hex}"
                );
            }
        }
    }
}

/// A blob in hex, for failure messages.
struct Hex<'a>(&'a [u8]);

impl std::fmt::Display for Hex<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "blob[{}]=", self.0.len())?;
        for byte in self.0.iter() {
            write!(f, "{byte:02x}")?;
        }
        Ok(())
    }
}

fn read_be32(bytes: &[u8], offset: usize) -> Option<u32> {
    let word = bytes.get(offset..offset.checked_add(std::mem::size_of::<u32>())?)?;
    Some(u32::from_be_bytes([word[0], word[1], word[2], word[3]]))
}

fn read_be64(bytes: &[u8], offset: usize) -> Option<u64> {
    let high = read_be32(bytes, offset)? as u64;
    let low = read_be32(bytes, offset + CELL_SIZE)? as u64;
    Some((high << 32) | low)
}

/// Tokens and property values are 4-aligned (5.4.1).
fn align4(offset: usize) -> usize {
    (offset + 3) & !3
}

// ---- the reference: E7-A (cros_fdt as the spec describes it) ----

/// The header fields the reference reads, widened to u64.
struct Header {
    magic: u64,
    totalsize: u64,
    off_dt_struct: u64,
    off_dt_strings: u64,
    off_mem_rsvmap: u64,
    version: u64,
    size_dt_strings: u64,
    size_dt_struct: u64,
}

impl Header {
    fn read(blob: &[u8]) -> Option<Header> {
        let field = |offset: usize| read_be32(blob, offset).map(u64::from);
        Some(Header {
            magic: field(MAGIC_FIELD)?,
            totalsize: field(TOTALSIZE)?,
            off_dt_struct: field(OFF_DT_STRUCT)?,
            off_dt_strings: field(OFF_DT_STRINGS)?,
            off_mem_rsvmap: field(OFF_MEM_RSVMAP)?,
            version: field(VERSION)?,
            size_dt_strings: field(SIZE_DT_STRINGS)?,
            size_dt_struct: field(SIZE_DT_STRUCT)?,
        })
    }

    fn structure_block<'a>(&self, blob: &'a [u8]) -> &'a [u8] {
        let start = self.off_dt_struct as usize;
        &blob[start..start + self.size_dt_struct as usize]
    }

    fn strings_block<'a>(&self, blob: &'a [u8]) -> &'a [u8] {
        let start = self.off_dt_strings as usize;
        &blob[start..start + self.size_dt_strings as usize]
    }
}

#[derive(Debug)]
struct Node {
    name: String,
    // Last value wins for a repeated name (A2, Q-F1).
    props: Vec<(String, Vec<u8>)>,
    children: Vec<Node>,
}

impl Node {
    fn prop(&self, name: &str) -> Option<&[u8]> {
        self.props
            .iter()
            .find(|(prop_name, _)| prop_name == name)
            .map(|(_, value)| value.as_slice())
    }

    /// A2 (Q-F1): a repeated name replaces the value.
    fn set_prop(&mut self, name: String, value: Vec<u8>) {
        match self
            .props
            .iter_mut()
            .find(|(prop_name, _)| *prop_name == name)
        {
            Some(prop) => prop.1 = value,
            None => self.props.push((name, value)),
        }
    }

    fn child(&self, name: &str) -> Option<&Node> {
        self.children.iter().find(|child| child.name == name)
    }
}

// DT spec 2.2.1 node-name characters and 2.2.4 property-name characters.
fn is_node_name_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b",._+-".contains(&c)
}

fn is_property_name_char(c: u8) -> bool {
    c.is_ascii_alphanumeric() || b",._+?#-".contains(&c)
}

/// A2: the DT charset, with at most one '@'.
fn is_node_name_charset(raw: &[u8]) -> bool {
    let at_signs = raw.iter().filter(|&&c| c == b'@').count();
    at_signs <= 1 && raw.iter().all(|&c| is_node_name_char(c) || c == b'@')
}

/// DT spec 2.2.1 rules the spec's A2 does not list: no empty name but
/// the root's, no '@' first or last, at most 31 characters.
fn breaks_name_rules_a2_leaves_open(raw: &[u8], is_root: bool) -> bool {
    let empty_non_root = raw.is_empty() && !is_root;
    let at_sign_at_an_end = raw.first() == Some(&b'@') || raw.last() == Some(&b'@');
    empty_non_root || at_sign_at_an_end || raw.len() > MAX_NODE_NAME_LEN
}

type ParseResult<T> = Result<T, &'static str>;

struct Parser<'a> {
    block: &'a [u8],
    strings: &'a [u8],
    pos: usize,
    open: Vec<&'static str>,
}

impl Parser<'_> {
    fn next_word(&mut self) -> ParseResult<u32> {
        let word = read_be32(self.block, self.pos).ok_or("token past the block")?;
        self.pos += TOKEN_SIZE;
        Ok(word)
    }

    fn next_token_after_nops(&mut self) -> ParseResult<u32> {
        loop {
            let token = self.next_word()?;
            if token != NOP {
                return Ok(token);
            }
        }
    }

    fn next_bytes(&mut self, len: usize) -> ParseResult<Vec<u8>> {
        let end = self.pos.checked_add(len).ok_or("len")?;
        let bytes = self
            .block
            .get(self.pos..end)
            .ok_or("value past the block")?
            .to_vec();
        self.pos = align4(end);
        Ok(bytes)
    }

    // A2: a name NUL-terminated inside the block, padded, UTF-8, DT
    // charset with at most one '@'.
    fn node_name(&mut self, is_root: bool) -> ParseResult<String> {
        let rest = self.block.get(self.pos..).ok_or("name past the block")?;
        let len = rest
            .iter()
            .position(|&b| b == 0)
            .ok_or("name not NUL-terminated")?;
        let raw = &rest[..len];
        self.pos = align4(self.pos + len + 1);
        let name = std::str::from_utf8(raw)
            .map_err(|_| "name not UTF-8")?
            .to_string();
        // A2 (Q-F2): the root name need not be empty; like every node
        // name it is checked for the DT charset.
        if is_root && raw.is_empty() {
            return Ok(name);
        }
        if !is_node_name_charset(raw) {
            return Err("node name charset");
        }
        if breaks_name_rules_a2_leaves_open(raw, is_root) {
            self.open.push("node name shape");
        }
        Ok(name)
    }

    // A3: a name offset inside the strings block giving a non-empty
    // NUL-terminated string in the property-name charset.
    fn property_name(&self, offset: usize) -> ParseResult<String> {
        let from_offset = self
            .strings
            .get(offset..)
            .ok_or("name offset past the strings")?;
        let len = from_offset
            .iter()
            .position(|&b| b == 0)
            .ok_or("name offset: no NUL")?;
        if len == 0 {
            return Err("empty property name");
        }
        let raw = &from_offset[..len];
        if !raw.iter().all(|&c| is_property_name_char(c)) {
            return Err("property name charset");
        }
        Ok(std::str::from_utf8(raw).unwrap().to_string())
    }

    fn property_into(&mut self, node: &mut Node) -> ParseResult<()> {
        // A2: a property after a subnode is refused.
        if !node.children.is_empty() {
            return Err("property after a subnode");
        }
        let len = self.next_word()? as usize;
        let name_offset = self.next_word()? as usize;
        let value = self.next_bytes(len)?;
        let name = self.property_name(name_offset)?;
        node.set_prop(name, value);
        Ok(())
    }

    fn child_into(&mut self, node: &mut Node) -> ParseResult<()> {
        let child = self.node(false)?;
        // A2: duplicate sibling names are refused.
        if node.child(&child.name).is_some() {
            return Err("duplicate sibling node");
        }
        node.children.push(child);
        Ok(())
    }

    fn node(&mut self, is_root: bool) -> ParseResult<Node> {
        let name = self.node_name(is_root)?;
        let mut node = Node {
            name,
            props: Vec::new(),
            children: Vec::new(),
        };
        loop {
            match self.next_word()? {
                NOP => {}
                PROP => self.property_into(&mut node)?,
                BEGIN_NODE => self.child_into(&mut node)?,
                END_NODE => return Ok(node),
                _ => return Err("END inside a node or an unknown token"),
            }
        }
    }
}

/// A1: the header's fields against each other and the input.
fn check_header(header: &Header, input_len: usize) -> ParseResult<()> {
    let u32_limit = u32::MAX as u64;
    let struct_end = header.off_dt_struct + header.size_dt_struct;
    let strings_end = header.off_dt_strings + header.size_dt_strings;
    if header.magic != MAGIC as u64 {
        return Err("magic");
    }
    if header.version < MIN_VERSION {
        return Err("version");
    }
    if header.off_mem_rsvmap < HEADER_SIZE as u64 || header.off_mem_rsvmap >= header.off_dt_strings
    {
        return Err("reserve map offset");
    }
    if struct_end > u32_limit || struct_end > header.off_dt_strings {
        return Err("structure block");
    }
    if strings_end > u32_limit || strings_end > header.totalsize {
        return Err("strings block");
    }
    if header.totalsize > input_len as u64 {
        return Err("totalsize past the input");
    }
    Ok(())
}

/// A1: the reserve map, to the end of the input, until (0, 0).
fn check_reserve_map(blob: &[u8], offset: u64) -> ParseResult<()> {
    let mut entry = offset as usize;
    loop {
        let address = read_be64(blob, entry);
        let size = read_be64(blob, entry + 8);
        let (Some(address), Some(size)) = (address, size) else {
            return Err("reserve map not terminated");
        };
        if address == 0 && size == 0 {
            return Ok(());
        }
        entry += RESERVE_ENTRY_SIZE;
    }
}

/// A3: a non-empty strings block ends in NUL; UTF-8 is checked for the
/// strings up to the first empty one (two NULs in a row) only; bytes past
/// it are not checked (decided: cros_fdt's behaviour, inherited).
fn check_strings_block(strings: &[u8]) -> ParseResult<()> {
    let Some((&last, before_last)) = strings.split_last() else {
        return Ok(());
    };
    if last != 0 {
        return Err("strings block without a final NUL");
    }
    let mut checked_len = 0;
    for string in before_last.split(|&b| b == 0) {
        if string.is_empty() {
            break;
        }
        checked_len += string.len() + 1;
    }
    if std::str::from_utf8(&strings[..checked_len]).is_err() {
        return Err("strings block not UTF-8");
    }
    Ok(())
}

/// A2: NOPs, the root, NOPs, then END; bytes after END are not looked at
/// (Q-F2).
fn parse_structure(
    block: &[u8],
    strings: &[u8],
    open: &mut Vec<&'static str>,
) -> ParseResult<Node> {
    let mut parser = Parser {
        block,
        strings,
        pos: 0,
        open: Vec::new(),
    };
    if parser.next_token_after_nops()? != BEGIN_NODE {
        return Err("first token not BEGIN_NODE");
    }
    let root = parser.node(true)?;
    if parser.next_token_after_nops()? != END {
        return Err("no END after the root");
    }
    open.extend(parser.open);
    Ok(root)
}

/// E7-A1-A3: the tree cros_fdt makes of `blob`, or why it refuses it.
fn parse(blob: &[u8], open: &mut Vec<&'static str>) -> ParseResult<Node> {
    let header = Header::read(blob).ok_or("shorter than a header")?;
    check_header(&header, blob.len())?;
    check_reserve_map(blob, header.off_mem_rsvmap)?;
    let strings = header.strings_block(blob);
    check_strings_block(strings)?;
    parse_structure(header.structure_block(blob), strings, open)
}

// ---- the reference: E7-B (the extraction) ----

/// B2: a cell count, read as raw bytes: missing -> `default`, not 4
/// bytes -> None (BadCells).
fn cell_count(node: &Node, name: &str, default: u32) -> Option<u32> {
    match node.prop(name) {
        None => Some(default),
        Some(value) if value.len() == CELL_SIZE => read_be32(value, 0),
        Some(_) => None,
    }
}

/// B2: a node's (#address-cells, #size-cells); None if either is bad.
fn cell_counts(node: &Node) -> Option<(u32, u32)> {
    let address_cells = cell_count(node, "#address-cells", DEFAULT_ADDRESS_CELLS);
    let size_cells = cell_count(node, "#size-cells", DEFAULT_SIZE_CELLS);
    Some((address_cells?, size_cells?))
}

/// B3: `cells` big-endian cells as one number; None if a cell above the
/// low two is not 0.
fn cells_value(cells: &[u8]) -> Option<u64> {
    let count = cells.len() / CELL_SIZE;
    let mut value: u128 = 0;
    for (i, cell) in cells.chunks_exact(CELL_SIZE).enumerate() {
        let cell = read_be32(cell, 0).unwrap();
        let is_upper_cell = count - i > VALUE_CELLS;
        if is_upper_cell && cell != 0 {
            return None;
        }
        value = (value << 32) | cell as u128;
    }
    Some(value as u64)
}

/// B3-B5: `reg` as entries of (address_cells, size_cells) big-endian
/// cells; None for BadCells.
fn reg(value: &[u8], address_cells: u32, size_cells: u32) -> Option<Vec<Range>> {
    if address_cells == 0 || size_cells == 0 {
        return None; // B4
    }
    let entry_size = CELL_SIZE as u128 * (address_cells as u128 + size_cells as u128);
    if !(value.len() as u128).is_multiple_of(entry_size) {
        return None; // B5
    }
    let address_size = CELL_SIZE * address_cells as usize;
    let mut ranges = Vec::new();
    for entry in value.chunks(entry_size as usize) {
        let (address, size) = entry.split_at(address_size);
        ranges.push(Range {
            base: cells_value(address)?,
            size: cells_value(size)?,
        });
    }
    Some(ranges)
}

/// The ranges of `reg` read with `cells` (B2-B5, B7), recording in `want`
/// why there are none (NoReg, BadCells).
fn reg_with(
    reg_value: Option<&[u8]>,
    cells: Option<(u32, u32)>,
    want: &mut Want,
) -> Option<Vec<Range>> {
    let Some(reg_value) = reg_value else {
        want.errors.insert(Kind::NoReg);
        return None;
    };
    let Some((address_cells, size_cells)) = cells else {
        want.errors.insert(Kind::BadCells);
        return None;
    };
    let ranges = reg(reg_value, address_cells, size_cells);
    if ranges.is_none() {
        want.errors.insert(Kind::BadCells);
    }
    ranges
}

/// A4: a value read as a list of strings: NUL-terminated, pieces that are
/// not UTF-8 dropped, stopping at an empty piece; None if not
/// NUL-terminated.
fn string_list(value: &[u8]) -> Option<Vec<String>> {
    let (&0, before_nul) = value.split_last()? else {
        return None;
    };
    let mut strings = Vec::new();
    for piece in before_nul.split(|&b| b == 0) {
        if piece.is_empty() {
            break;
        }
        if let Ok(string) = std::str::from_utf8(piece) {
            strings.push(string.to_string());
        }
    }
    Some(strings)
}

fn lists(value: Option<&[u8]>, wanted: &str) -> bool {
    value
        .and_then(string_list)
        .is_some_and(|strings| strings.iter().any(|s| s == wanted))
}

/// E7-B2-B7 on a parsed tree.
fn extract(root: &Node, want: &mut Want) -> Option<Gic> {
    let root_cells = cell_counts(root);
    if root_cells.is_none() {
        // B2: a bad root cell count is BadCells wherever it is read.
        want.errors.insert(Kind::BadCells);
    }
    // B6: `/intc`, with `interrupt-controller` (an empty value, A7) and
    // `arm,gic-v3` in its compatible.
    let Some(intc) = root.child("intc") else {
        want.refuse(Kind::NoGic, "no /intc");
        return None;
    };
    let mut gic = Gic::default();
    if intc.prop("interrupt-controller") != Some(&[][..]) {
        want.refuse(Kind::NoGic, "no empty interrupt-controller");
    }
    if !lists(intc.prop("compatible"), "arm,gic-v3") {
        want.refuse(Kind::NoGic, "not arm,gic-v3");
    }
    if let Some(ranges) = reg_with(intc.prop("reg"), root_cells, want) {
        gic.reg = ranges;
    }
    gic.ranges_empty = intc.prop("ranges") == Some(&[][..]);
    // B7: `/intc/msic`, if there. A non-empty /intc ranges is only
    // recorded (ranges_empty false): its refusal is E10.4's.
    let Some(msic) = intc.child("msic") else {
        return Some(gic);
    };
    if !lists(msic.prop("compatible"), "arm,gic-v3-its") {
        want.errors.insert(Kind::NotIts);
    }
    // B7: /intc's own cells, read only now (lazy).
    let intc_cells = cell_counts(intc);
    if intc_cells.is_none() {
        want.errors.insert(Kind::BadCells);
    }
    if let Some(ranges) = reg_with(msic.prop("reg"), intc_cells, want) {
        gic.its = Some(ranges);
    }
    Some(gic)
}

/// What the spec allows `read_back` to return for `blob`.
fn reference(blob: &[u8]) -> Want {
    let mut want = Want::default();
    let Some(header) = blob.get(..HEADER_SIZE) else {
        // B1 needs the header; cros_fdt refuses it too (A1).
        want.errors.insert(Kind::Short);
        want.errors.insert(Kind::Parse);
        return want;
    };
    // B1, on the raw header.
    if read_be32(header, TOTALSIZE).unwrap() as u64 > MAX_TOTALSIZE {
        want.errors.insert(Kind::TooBig);
    }
    if read_be32(header, LAST_COMP_VERSION).unwrap() as u64 > MAX_LAST_COMP_VERSION {
        want.errors.insert(Kind::LastComp);
    }
    let mut open = Vec::new();
    match parse(blob, &mut open) {
        Err(reason) => want.refuse(Kind::Parse, reason),
        Ok(root) => {
            let gic = extract(&root, &mut want);
            // An open case also allows Parse; Ok only if nothing else is
            // wrong.
            want.open = open;
            if !want.defective() {
                want.ok = gic;
            }
        }
    }
    want
}

// ---- generated trees with ground truth (B9, B2-B7) ----

// How rare each case of the generator and the mutations is: "one in N".
/// An upper `reg` cell set (B3).
const UPPER_CELL_SET_ONE_IN: usize = 24;
/// A `reg` with a cell too many (B5).
const REG_EXTRA_CELL_ONE_IN: usize = 16;
/// `/intc` without `/intc/msic`.
const NO_ITS_ONE_IN: usize = 3;
/// A node without `reg` (B6, B7).
const NO_REG_ONE_IN: usize = 12;
/// No `/intc` at all (B6).
const NO_INTC_ONE_IN: usize = 16;
/// totalsize or last_comp_version set around its cap (B1).
const AT_A_CAP_ONE_IN: usize = 8;
/// A generated tree with a chain of nested nodes.
const CHAIN_ONE_IN: usize = 8;
/// Entries of a generated `compatible`: 0..=3.
const MAX_COMPATIBLE_ENTRIES: usize = 3;
/// How far the structure block moves (A1): 1..=7 bytes.
const MAX_STRUCTURE_BLOCK_SHIFT: usize = 7;
/// Tokens added after END (A2): 1..=4.
const MAX_TOKENS_AFTER_END: usize = 4;
/// Bytes one overwrite changes: 1..=4.
const MAX_OVERWRITTEN: usize = 4;

/// A byte with at least one bit set: XORed in, it changes the byte.
fn decode_non_zero_mask(input: &mut Input) -> u8 {
    1 + input.u8() % u8::MAX
}

/// A cell count property as written.
#[derive(Clone, Copy, Debug)]
enum CellProp {
    Absent,
    Count(u32),
    // Not 4 bytes long.
    WrongLength(usize),
}

#[derive(Clone, Copy)]
enum CellPropKind {
    Absent,
    Zero,
    WrongLength,
    OneToFour,
}

const CELL_PROP_KINDS: [(usize, CellPropKind); 4] = [
    (3, CellPropKind::Absent),
    (1, CellPropKind::Zero),
    (1, CellPropKind::WrongLength),
    (7, CellPropKind::OneToFour),
];
const WRONG_CELL_LENGTHS: [usize; 6] = [0, 1, 2, 3, 5, 8];
const MAX_CELLS_WRITTEN: usize = 4;

impl CellProp {
    fn decode(input: &mut Input) -> CellProp {
        match input.pick_weighted(&CELL_PROP_KINDS) {
            CellPropKind::Absent => CellProp::Absent,
            CellPropKind::Zero => CellProp::Count(0),
            CellPropKind::WrongLength => CellProp::WrongLength(input.pick(&WRONG_CELL_LENGTHS)),
            CellPropKind::OneToFour => CellProp::Count(1 + input.below(MAX_CELLS_WRITTEN) as u32),
        }
    }

    // The count it gives, None for BadCells (B2, B4).
    fn count(self, default: u32) -> Option<u32> {
        match self {
            CellProp::Absent => Some(default),
            CellProp::Count(0) | CellProp::WrongLength(_) => None,
            CellProp::Count(n) => Some(n),
        }
    }

    fn write(self, node: &mut FdtNode, name: &str) -> Option<()> {
        match self {
            CellProp::Absent => Some(()),
            CellProp::Count(n) => node.set_prop(name, n).ok(),
            CellProp::WrongLength(len) => node.set_prop(name, vec![0u8; len]).ok(),
        }
    }
}

/// A node's two cell count properties as written, and the counts they
/// give (None: BadCells).
struct CellProps {
    address: CellProp,
    size: CellProp,
}

impl CellProps {
    fn decode(input: &mut Input) -> CellProps {
        CellProps {
            address: CellProp::decode(input),
            size: CellProp::decode(input),
        }
    }

    /// The counts to write a `reg` in: each one's own, or its default
    /// where it is bad.
    fn counts_or_defaults(&self) -> (u32, u32) {
        let address_cells = self.address.count(DEFAULT_ADDRESS_CELLS);
        let size_cells = self.size.count(DEFAULT_SIZE_CELLS);
        (
            address_cells.unwrap_or(DEFAULT_ADDRESS_CELLS),
            size_cells.unwrap_or(DEFAULT_SIZE_CELLS),
        )
    }

    fn counts(&self) -> Option<(u32, u32)> {
        Some((
            self.address.count(DEFAULT_ADDRESS_CELLS)?,
            self.size.count(DEFAULT_SIZE_CELLS)?,
        ))
    }

    fn write(&self, node: &mut FdtNode) -> Option<()> {
        self.address.write(node, "#address-cells")?;
        self.size.write(node, "#size-cells")
    }
}

/// A `reg` as written: the ranges, and whether it was spoiled (an upper
/// cell set, or 4 bytes too many).
struct GenReg {
    bytes: Vec<u8>,
    ranges: Vec<Range>,
    spoiled: bool,
}

const MAX_REG_ENTRIES: usize = 4;

/// The low 32 bits of `value` if it has one cell, all of it otherwise.
fn fit_in_cells(value: u64, cells: u32) -> u64 {
    if cells as usize >= VALUE_CELLS {
        value
    } else {
        value & 0xffff_ffff
    }
}

/// Writes `value` in `cells` big-endian cells, the low two its own.
fn write_cells(input: &mut Input, value: u64, cells: u32, reg: &mut GenReg) {
    for i in (0..cells).rev() {
        let cell = match i {
            0 => value as u32,
            1 => (value >> 32) as u32,
            _ => upper_cell(input, reg),
        };
        reg.bytes.extend_from_slice(&cell.to_be_bytes());
    }
}

/// A cell above the low two: 0, or now and then 1 (B3), which spoils the
/// `reg`.
fn upper_cell(input: &mut Input, reg: &mut GenReg) -> u32 {
    if !input.one_in(UPPER_CELL_SET_ONE_IN) {
        return 0;
    }
    reg.spoiled = true;
    1
}

/// Writes ranges in `address_cells`/`size_cells` cells (counts the
/// generator knows are fine), maybe spoiled.
fn decode_reg(input: &mut Input, (address_cells, size_cells): (u32, u32)) -> GenReg {
    let mut reg = GenReg {
        bytes: Vec::new(),
        ranges: Vec::new(),
        spoiled: false,
    };
    for _ in 0..input.below(MAX_REG_ENTRIES) {
        let range = Range {
            base: fit_in_cells(input.u64(), address_cells),
            size: fit_in_cells(input.u64(), size_cells),
        };
        write_cells(input, range.base, address_cells, &mut reg);
        write_cells(input, range.size, size_cells, &mut reg);
        reg.ranges.push(range);
    }
    if input.one_in(REG_EXTRA_CELL_ONE_IN) {
        reg.bytes.extend_from_slice(&[0; CELL_SIZE]); // B5
        reg.spoiled = true;
    }
    reg
}

/// A `compatible` list from a pool where `wanted` is most likely, and
/// whether the spec reads `wanted` in it (A4: the list stops at an empty
/// piece).
fn decode_compatible(input: &mut Input, wanted: &'static str) -> (Vec<&'static str>, bool) {
    let pool = [(2, wanted), (1, "arm,gic-400"), (1, "x,y"), (1, "")];
    let list: Vec<&'static str> = (0..input.below(MAX_COMPATIBLE_ENTRIES + 1))
        .map(|_| input.pick_weighted(&pool))
        .collect();
    let listed = list
        .iter()
        .take_while(|s| !s.is_empty())
        .any(|s| *s == wanted);
    (list, listed)
}

/// Writes a `compatible` (if any) on `node`; true if it lists `wanted`.
fn write_compatible(input: &mut Input, node: &mut FdtNode, wanted: &'static str) -> Option<bool> {
    let (list, listed) = decode_compatible(input, wanted);
    if !list.is_empty() {
        node.set_prop("compatible", &list[..]).ok()?;
    }
    Some(listed)
}

/// Nodes the extraction must ignore: memory, another interrupt
/// controller, a node with a bad cell count nobody reads (B2, Q-F5), a
/// chain `depth` deep.
fn write_other_nodes(input: &mut Input, root: &mut FdtNode, depth: usize) -> Option<()> {
    if input.bool() {
        let memory = root.subnode_mut("memory").ok()?;
        memory.set_prop("device_type", "memory").ok()?;
        memory
            .set_prop("reg", &[0x8000_0000u64, 0x1000_0000][..])
            .ok()?;
    }
    if input.bool() {
        let other = root
            .subnode_mut(input.pick(&["intc@1", "gic", "intc2"]))
            .ok()?;
        other.set_prop("interrupt-controller", ()).ok()?;
        other.set_prop("compatible", "arm,gic-v3").ok()?;
        other.set_prop("#size-cells", vec![0u8; 3]).ok()?;
    }
    if depth > 0 {
        let mut node = root.subnode_mut("a").ok()?;
        for _ in 0..depth {
            node = node.subnode_mut("a").ok()?;
        }
        node.set_prop("reg", vec![1u8; 5]).ok()?;
    }
    Some(())
}

#[derive(Clone, Copy)]
enum InterruptControllerKind {
    Missing,
    NotEmpty,
    Empty,
}

const INTERRUPT_CONTROLLER_KINDS: [(usize, InterruptControllerKind); 3] = [
    (1, InterruptControllerKind::Missing),
    (1, InterruptControllerKind::NotEmpty),
    (8, InterruptControllerKind::Empty),
];

#[derive(Clone, Copy)]
enum RangesKind {
    Missing,
    NotEmpty,
    Empty,
}

const RANGES_KINDS: [(usize, RangesKind); 3] = [
    (1, RangesKind::Missing),
    (1, RangesKind::NotEmpty),
    (2, RangesKind::Empty),
];

/// `/intc` and its children, recording what they make in `gic` and
/// `want`.
fn write_intc(
    input: &mut Input,
    intc: &mut FdtNode,
    root_cells: &CellProps,
    gic: &mut Gic,
    want: &mut Want,
) -> Option<()> {
    match input.pick_weighted(&INTERRUPT_CONTROLLER_KINDS) {
        InterruptControllerKind::Missing => {
            want.errors.insert(Kind::NoGic);
        }
        InterruptControllerKind::NotEmpty => {
            intc.set_prop("interrupt-controller", vec![0u8; 4]).ok()?; // A7
            want.errors.insert(Kind::NoGic);
        }
        InterruptControllerKind::Empty => intc.set_prop("interrupt-controller", ()).ok()?,
    }
    if !write_compatible(input, intc, "arm,gic-v3")? {
        want.errors.insert(Kind::NoGic);
    }
    write_reg(input, intc, root_cells, want, |ranges| gic.reg = ranges)?;
    let intc_cells = CellProps::decode(input);
    intc_cells.write(intc)?;
    match input.pick_weighted(&RANGES_KINDS) {
        RangesKind::Missing => {}
        RangesKind::NotEmpty => intc.set_prop("ranges", &[0u32, 0, 0, 1][..]).ok()?,
        RangesKind::Empty => {
            intc.set_prop("ranges", ()).ok()?;
            gic.ranges_empty = true;
        }
    }
    let has_its = !input.one_in(NO_ITS_ONE_IN);
    if has_its {
        let its = intc.subnode_mut("msic").ok()?;
        write_its(input, its, &intc_cells, gic, want)?;
    }
    // A child of /intc that is not the ITS.
    if input.bool() {
        let other = intc
            .subnode_mut(input.pick(&["msic@0", "its", "v2m"]))
            .ok()?;
        other.set_prop("compatible", "arm,gic-v3-its").ok()?;
    }
    Some(())
}

/// `/intc/msic`; B7: /intc's cells are read for it.
fn write_its(
    input: &mut Input,
    its: &mut FdtNode,
    intc_cells: &CellProps,
    gic: &mut Gic,
    want: &mut Want,
) -> Option<()> {
    if !write_compatible(input, its, "arm,gic-v3-its")? {
        want.errors.insert(Kind::NotIts);
    }
    if intc_cells.counts().is_none() {
        want.errors.insert(Kind::BadCells);
    }
    write_reg(input, its, intc_cells, want, |ranges| {
        gic.its = Some(ranges)
    })
}

/// A `reg` on `node` in the counts `cells` give (a bad count's default
/// in its place), or none; `record` takes the ranges written.
fn write_reg(
    input: &mut Input,
    node: &mut FdtNode,
    cells: &CellProps,
    want: &mut Want,
    record: impl FnOnce(Vec<Range>),
) -> Option<()> {
    if input.one_in(NO_REG_ONE_IN) {
        want.errors.insert(Kind::NoReg);
        return Some(());
    }
    let reg = decode_reg(input, cells.counts_or_defaults());
    node.set_prop("reg", reg.bytes).ok()?;
    if reg.spoiled || cells.counts().is_none() {
        want.errors.insert(Kind::BadCells);
    }
    record(reg.ranges);
    Some(())
}

/// B1: totalsizes around the cap.
const TOTALSIZES_AT_CAP: [u64; 4] = [
    MAX_TOTALSIZE - 1,
    MAX_TOTALSIZE,
    MAX_TOTALSIZE + 1,
    MAX_TOTALSIZE + 2,
];

/// Now and then pads the blob after the strings block (inside totalsize,
/// which A1 allows) to a size at the cap (B1).
fn pad_to_cap(input: &mut Input, blob: &mut Vec<u8>) {
    if !input.one_in(AT_A_CAP_ONE_IN) {
        return;
    }
    let totalsize = input.pick(&TOTALSIZES_AT_CAP) as usize;
    if totalsize > blob.len() {
        blob.resize(totalsize, 0);
        write_header_field(blob, TOTALSIZE, totalsize as u32);
    }
}

/// B1: last_comp_versions around the cap (cros_fdt writes 16).
const LAST_COMP_VERSIONS_AT_CAP: [u32; 4] = [16, 17, 18, 19];

/// Now and then sets last_comp_version around its cap (B1), on a tree
/// that is otherwise what the generator says.
fn set_last_comp_version_near_cap(input: &mut Input, blob: &mut [u8], want: &mut Want) {
    if !input.one_in(AT_A_CAP_ONE_IN) {
        return;
    }
    let last_comp_version = input.pick(&LAST_COMP_VERSIONS_AT_CAP);
    write_header_field(blob, LAST_COMP_VERSION, last_comp_version);
    if last_comp_version as u64 > MAX_LAST_COMP_VERSION {
        want.errors.insert(Kind::LastComp);
    }
}

/// Builds a tree from the input; returns it and its ground truth.
fn generate(input: &mut Input, depth: usize) -> Option<(Vec<u8>, Want)> {
    let mut want = Want::default();
    let mut fdt = Fdt::new(&[]);
    let root_cells = CellProps::decode(input);
    let root = fdt.root_mut();
    root_cells.write(root)?;
    root.set_prop("compatible", "linux,dummy-virt").ok()?;
    if root_cells.counts().is_none() {
        want.errors.insert(Kind::BadCells);
    }
    write_other_nodes(input, root, depth)?;
    let mut gic = Gic::default();
    let has_intc = !input.one_in(NO_INTC_ONE_IN);
    if has_intc {
        let intc = fdt.root_mut().subnode_mut("intc").ok()?;
        write_intc(input, intc, &root_cells, &mut gic, &mut want)?;
    } else {
        want.errors.insert(Kind::NoGic);
    }
    let mut blob = fdt.finish().ok()?;
    pad_to_cap(input, &mut blob);
    set_last_comp_version_near_cap(input, &mut blob, &mut want);
    if blob.len() as u64 > MAX_TOTALSIZE {
        want.errors.insert(Kind::TooBig); // B1
    }
    if !want.defective() {
        want.ok = Some(gic);
    }
    Some((blob, want))
}

// ---- mutations of a generated blob ----

/// Sets the header field at byte offset `field` (if the blob has it).
fn write_header_field(blob: &mut [u8], field: usize, value: u32) {
    if let Some(bytes) = blob.get_mut(field..field + HEADER_FIELD_SIZE) {
        bytes.copy_from_slice(&value.to_be_bytes());
    }
}

fn header_field(blob: &[u8], field: usize) -> u32 {
    read_be32(blob, field).unwrap_or(0)
}

/// Adds `amount` to each header field in `fields`.
fn grow_header_fields(blob: &mut [u8], fields: &[usize], amount: u32) {
    for &field in fields {
        let grown = header_field(blob, field).wrapping_add(amount);
        write_header_field(blob, field, grown);
    }
}

/// Where inserted bytes belong.
#[derive(Clone, Copy, PartialEq, Eq)]
enum InsertedInto {
    /// A gap: the blocks at or past it move.
    Gap,
    /// The end of the structure block, which grows (right after END).
    StructureBlockEnd,
}

/// Inserts `bytes` at `at` and moves the header offsets at or past it,
/// and totalsize, to match.
fn insert(blob: &mut Vec<u8>, at: usize, bytes: &[u8], into: InsertedInto) {
    if at > blob.len() {
        return;
    }
    // Read before the insert, which may land inside the header itself.
    let totalsize = header_field(blob, TOTALSIZE);
    let size_dt_struct = header_field(blob, SIZE_DT_STRUCT);
    let offsets: Vec<(usize, u32)> = [OFF_DT_STRUCT, OFF_DT_STRINGS, OFF_MEM_RSVMAP]
        .iter()
        .map(|&field| (field, header_field(blob, field)))
        .collect();
    let len = bytes.len() as u32;
    blob.splice(at..at, bytes.iter().copied());
    write_header_field(blob, TOTALSIZE, totalsize.wrapping_add(len));
    for (field, offset) in offsets {
        let keeps_struct_start = into == InsertedInto::StructureBlockEnd && field == OFF_DT_STRUCT;
        if offset as usize >= at && !keeps_struct_start {
            write_header_field(blob, field, offset.wrapping_add(len));
        }
    }
    if into == InsertedInto::StructureBlockEnd {
        write_header_field(blob, SIZE_DT_STRUCT, size_dt_struct.wrapping_add(len));
    }
}

/// A token of a well-formed structure block: where it starts and ends in
/// the blob, and the node depth it begins at.
struct Token {
    start: usize,
    kind: u32,
    end: usize,
    depth: usize,
}

/// PROP's len and nameoff fields, between the token and the value.
const PROP_FIELDS_SIZE: usize = 2 * TOKEN_SIZE;

/// Where a token of `kind` whose payload starts at `payload` ends; None if
/// it does not parse within `block_end`.
fn token_end(blob: &[u8], kind: u32, payload: usize, block_end: usize) -> Option<usize> {
    let end = match kind {
        BEGIN_NODE => {
            let name_len = blob[payload..block_end].iter().position(|&b| b == 0)?;
            align4(payload + name_len + 1)
        }
        PROP => {
            let value_len = read_be32(blob, payload)? as usize;
            align4(payload + PROP_FIELDS_SIZE + value_len)
        }
        _ => payload,
    };
    (end <= block_end).then_some(end)
}

/// The structure block's tokens of a well-formed blob, up to the first
/// one that does not parse or is not a node, property or NOP token.
fn tokens(blob: &[u8]) -> Vec<Token> {
    let mut found = Vec::new();
    let block_start = header_field(blob, OFF_DT_STRUCT) as usize;
    let block_end = (block_start + header_field(blob, SIZE_DT_STRUCT) as usize).min(blob.len());
    let mut pos = block_start;
    let mut depth = 0usize;
    while pos + TOKEN_SIZE <= block_end {
        let start = pos;
        let kind = read_be32(blob, pos).unwrap();
        let Some(end) = token_end(blob, kind, pos + TOKEN_SIZE, block_end) else {
            break;
        };
        if kind == END_NODE {
            depth = depth.saturating_sub(1);
        }
        found.push(Token {
            start,
            kind,
            end,
            depth,
        });
        pos = end;
        match kind {
            BEGIN_NODE => depth += 1,
            END_NODE | NOP | PROP => {}
            _ => break,
        }
    }
    found
}

#[derive(Clone, Copy)]
enum HeaderValueKind {
    JustAbove,
    JustBelow,
    AtALimit,
    Anything,
}

const HEADER_VALUE_KINDS: [(usize, HeaderValueKind); 4] = [
    (1, HeaderValueKind::JustAbove),
    (1, HeaderValueKind::JustBelow),
    (1, HeaderValueKind::AtALimit),
    (1, HeaderValueKind::Anything),
];
/// Header values at the limits A1 and B1 test.
const HEADER_LIMITS: [u32; 10] = [0, 16, 17, 18, 39, 40, 0x1800, 0x1801, 0x2000, u32::MAX];
/// How far a field moves just above or below its value: 1..=8.
const NUDGE_LIMIT: usize = 8;

/// A1, B1: a header field near a limit.
fn mutate_header_field(input: &mut Input, blob: &mut [u8]) {
    let field = input.below(HEADER_FIELDS) * HEADER_FIELD_SIZE;
    let old = header_field(blob, field);
    let value = match input.pick_weighted(&HEADER_VALUE_KINDS) {
        HeaderValueKind::JustAbove => old.wrapping_add(1 + input.below(NUDGE_LIMIT) as u32),
        HeaderValueKind::JustBelow => old.wrapping_sub(1 + input.below(NUDGE_LIMIT) as u32),
        HeaderValueKind::AtALimit => input.pick(&HEADER_LIMITS),
        HeaderValueKind::Anything => input.u32(),
    };
    write_header_field(blob, field, value);
}

/// A1 (Q-F3): the structure block moved by 1..=7 bytes, maybe off
/// alignment.
fn move_structure_block(input: &mut Input, blob: &mut Vec<u8>) {
    let at = header_field(blob, OFF_DT_STRUCT) as usize;
    let distance = 1 + input.below(MAX_STRUCTURE_BLOCK_SHIFT);
    insert(blob, at, &vec![0u8; distance], InsertedInto::Gap);
}

/// A property token of `blob`, if any, picked by the input.
fn pick_property(input: &mut Input, tokens: &[Token]) -> Option<usize> {
    let properties: Vec<usize> = (0..tokens.len())
        .filter(|&i| tokens[i].kind == PROP)
        .collect();
    if properties.is_empty() {
        return None;
    }
    Some(input.pick(&properties))
}

/// A2: a property moved after the END_NODE of its node's first subnode
/// (props of a node sit at depth d, its subnodes' END_NODE too, its own
/// END_NODE at d - 1).
fn move_property_after_subnode(input: &mut Input, blob: &mut Vec<u8>) {
    let tokens = tokens(blob);
    let Some(index) = pick_property(input, &tokens) else {
        return;
    };
    let property = &tokens[index];
    let mut destination = None;
    for token in tokens[index + 1..]
        .iter()
        .filter(|token| token.kind == END_NODE)
    {
        if token.depth < property.depth {
            break;
        }
        if token.depth == property.depth {
            destination = Some(token.end);
            break;
        }
    }
    let Some(destination) = destination else {
        return;
    };
    let moved: Vec<u8> = blob.drain(property.start..property.end).collect();
    let destination = destination - moved.len();
    blob.splice(destination..destination, moved);
}

/// A2 (Q-F1): a property duplicated right after itself, maybe with a
/// value byte changed: the last value wins.
fn duplicate_property(input: &mut Input, blob: &mut Vec<u8>) {
    let tokens = tokens(blob);
    let Some(index) = pick_property(input, &tokens) else {
        return;
    };
    let (start, end) = (tokens[index].start, tokens[index].end);
    let mut copy = blob[start..end].to_vec();
    // PROP, len, nameoff, then the value.
    let value_start = 3 * TOKEN_SIZE;
    let value_len = read_be32(&copy, TOKEN_SIZE).unwrap_or(0) as usize;
    let has_value = value_len > 0 && value_start + value_len <= copy.len();
    if has_value && input.bool() {
        let changed = value_start + input.below(value_len);
        copy[changed] ^= decode_non_zero_mask(input);
    }
    let len = copy.len() as u32;
    blob.splice(end..end, copy);
    grow_header_fields(blob, &[TOTALSIZE, OFF_DT_STRINGS, SIZE_DT_STRUCT], len);
}

/// A2: a node other than the root duplicated right after itself, with
/// its subtree: two siblings of one name.
fn duplicate_node(input: &mut Input, blob: &mut Vec<u8>) {
    let tokens = tokens(blob);
    let is_child_node = |token: &Token| token.kind == BEGIN_NODE && token.depth > 0;
    let nodes: Vec<usize> = (0..tokens.len())
        .filter(|&i| is_child_node(&tokens[i]))
        .collect();
    if nodes.is_empty() {
        return;
    }
    let picked = input.pick(&nodes);
    let begin = &tokens[picked];
    // Its END_NODE: the first one after it at its depth.
    let is_its_end = |token: &&Token| token.kind == END_NODE && token.depth == begin.depth;
    let Some(end) = tokens
        .iter()
        .skip_while(|token| token.start <= begin.start)
        .find(is_its_end)
    else {
        return;
    };
    let subtree = blob[begin.start..end.end].to_vec();
    let len = subtree.len() as u32;
    blob.splice(end.end..end.end, subtree);
    grow_header_fields(blob, &[TOTALSIZE, OFF_DT_STRINGS, SIZE_DT_STRUCT], len);
}

/// A2 (Q-F2): 4 to 16 bytes after END, inside the structure block.
fn add_bytes_after_end(input: &mut Input, blob: &mut Vec<u8>) {
    let block_end =
        header_field(blob, OFF_DT_STRUCT) as usize + header_field(blob, SIZE_DT_STRUCT) as usize;
    let len = TOKEN_SIZE * (1 + input.below(MAX_TOKENS_AFTER_END));
    let bytes: Vec<u8> = (0..len).map(|_| input.u8()).collect();
    insert(blob, block_end, &bytes, InsertedInto::StructureBlockEnd);
}

/// Strings bytes that test A3: NUL, not UTF-8, outside the charset.
const STRINGS_BYTES: [u8; 7] = [0, 0xff, 0xc3, b' ', b'@', b'A', b'#'];

/// A3: a strings byte changed.
fn change_strings_byte(input: &mut Input, blob: &mut [u8]) {
    let strings_size = header_field(blob, SIZE_DT_STRINGS) as usize;
    if strings_size == 0 {
        return;
    }
    let at = header_field(blob, OFF_DT_STRINGS) as usize + input.below(strings_size);
    if at < blob.len() {
        blob[at] = input.pick(&STRINGS_BYTES);
    }
}

/// A3: an unused string added at the end of the strings block, with or
/// without its final NUL.
fn add_unused_string(input: &mut Input, blob: &mut Vec<u8>) {
    let strings_end =
        header_field(blob, OFF_DT_STRINGS) as usize + header_field(blob, SIZE_DT_STRINGS) as usize;
    let mut string = b"unused".to_vec();
    if input.bool() {
        string.push(0);
    }
    if strings_end > blob.len() {
        return;
    }
    let len = string.len() as u32;
    blob.splice(strings_end..strings_end, string);
    grow_header_fields(blob, &[TOTALSIZE, SIZE_DT_STRINGS], len);
}

/// Any 1..=4 bytes overwritten.
fn overwrite_bytes(input: &mut Input, blob: &mut [u8]) {
    if blob.is_empty() {
        return;
    }
    let at = input.below(blob.len());
    let len = 1 + input.below(MAX_OVERWRITTEN);
    let source = input.slice(len);
    let fitting = source.len().min(blob.len() - at);
    blob[at..at + fitting].copy_from_slice(&source[..fitting]);
}

#[derive(Clone, Copy)]
enum MutationKind {
    HeaderField,
    MoveStructureBlock,
    MovePropertyAfterSubnode,
    DuplicateProperty,
    DuplicateNode,
    BytesAfterEnd,
    StringsByte,
    UnusedString,
    Overwrite,
}

const MUTATION_KINDS: [(usize, MutationKind); 9] = [
    (2, MutationKind::HeaderField),
    (2, MutationKind::MoveStructureBlock),
    (3, MutationKind::MovePropertyAfterSubnode),
    (1, MutationKind::DuplicateProperty),
    (1, MutationKind::DuplicateNode),
    (2, MutationKind::BytesAfterEnd),
    (2, MutationKind::StringsByte),
    (1, MutationKind::UnusedString),
    (3, MutationKind::Overwrite),
];

#[derive(Clone, Copy)]
enum LengthChange {
    Truncate,
    Extend,
    Keep,
}

const LENGTH_CHANGES: [(usize, LengthChange); 3] = [
    (1, LengthChange::Truncate),
    (1, LengthChange::Extend),
    (6, LengthChange::Keep),
];
/// The most bytes added past the end of a mutated blob.
const MAX_EXTENSION: usize = 16;
/// Mutations applied to one blob: 1..=3.
const MAX_MUTATIONS: usize = 3;

fn mutate(input: &mut Input, blob: &mut Vec<u8>) {
    for _ in 0..1 + input.below(MAX_MUTATIONS) {
        match input.pick_weighted(&MUTATION_KINDS) {
            MutationKind::HeaderField => mutate_header_field(input, blob),
            MutationKind::MoveStructureBlock => move_structure_block(input, blob),
            MutationKind::MovePropertyAfterSubnode => move_property_after_subnode(input, blob),
            MutationKind::DuplicateProperty => duplicate_property(input, blob),
            MutationKind::DuplicateNode => duplicate_node(input, blob),
            MutationKind::BytesAfterEnd => add_bytes_after_end(input, blob),
            MutationKind::StringsByte => change_strings_byte(input, blob),
            MutationKind::UnusedString => add_unused_string(input, blob),
            MutationKind::Overwrite => overwrite_bytes(input, blob),
        }
    }
    match input.pick_weighted(&LENGTH_CHANGES) {
        LengthChange::Truncate => {
            let kept = input.below(blob.len() + 1);
            blob.truncate(kept);
        }
        LengthChange::Extend => blob.extend_from_slice(input.slice(MAX_EXTENSION)),
        LengthChange::Keep => {}
    }
}

// ---- the modes ----

#[derive(Clone, Copy)]
enum Mode {
    Generated,
    Deep,
    Mutated,
    Raw,
}

const MODES: [(usize, Mode); 4] = [
    (3, Mode::Generated),
    (1, Mode::Deep),
    (2, Mode::Mutated),
    (2, Mode::Raw),
];
/// A generated tree is now and then given a chain of up to 599 nodes.
const MAX_CHAIN: usize = 600;
/// A5: deep trees have chains of 400..=699 nodes, as deep as 8 KiB
/// allows.
const MIN_DEEP_CHAIN: usize = 400;
const DEEP_CHAIN_SPREAD: usize = 300;

fn check_generated(input: &mut Input) {
    let depth = if input.one_in(CHAIN_ONE_IN) {
        input.below(MAX_CHAIN)
    } else {
        0
    };
    let Some((blob, want)) = generate(input, depth) else {
        return;
    };
    if blob.len() > MAX_INPUT {
        return;
    }
    let got = read_back(&blob);
    want.check(&got, &blob);
    // The reference must agree with the ground truth (a check of this
    // target's own oracle).
    let reference = reference(&blob);
    assert_eq!(
        reference.ok, want.ok,
        "reference vs ground truth: {reference:?} {want:?}"
    );
    assert_eq!(
        reference.defective(),
        want.defective(),
        "reference vs ground truth: {reference:?} {want:?}"
    );
    reference.check(&got, &blob);
}

fn check_deep(input: &mut Input) {
    let depth = MIN_DEEP_CHAIN + input.below(DEEP_CHAIN_SPREAD);
    let Some((blob, want)) = generate(input, depth) else {
        return;
    };
    if blob.len() <= MAX_INPUT {
        want.check(&read_back(&blob), &blob);
    }
}

fn check_mutated(input: &mut Input) {
    let Some((mut blob, _)) = generate(input, 0) else {
        return;
    };
    mutate(input, &mut blob);
    if blob.len() <= MAX_INPUT {
        reference(&blob).check(&read_back(&blob), &blob);
    }
}

fn check_raw(blob: &[u8]) {
    if blob.len() <= MAX_INPUT {
        reference(blob).check(&read_back(blob), blob);
    }
}

fuzz_target!(|bytes| {
    // This target's oracle is written for nebula's headroom H = 0x800.
    assert_eq!(
        NEBULA_FDT_HEADROOM, NEBULA_HEADROOM,
        "H changed: update MAX_TOTALSIZE"
    );
    let mut input = Input::new(bytes);
    match input.pick_weighted(&MODES) {
        Mode::Generated => check_generated(&mut input),
        Mode::Deep => check_deep(&mut input),
        Mode::Mutated => check_mutated(&mut input),
        Mode::Raw => check_raw(input.rest()),
    }
});
