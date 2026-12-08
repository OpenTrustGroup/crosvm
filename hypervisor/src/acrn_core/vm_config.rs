// SPDX-License-Identifier: BSD-3-Clause

// Copyright 2026 Open Trust Group. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! OTG: the `nbl_vmm.VmConfig` message nebula's UOS vmm boots from, encoded
//! by hand in the protobuf wire format for the few fields set here. The
//! field numbers are those of nebula's `garnet/bin/guest/proto/vm_config.proto`.
//! Pure and built on any host (spec E11, C9).

use super::traps::Range;

/// The memory policy of a `VmemSpec`.
#[derive(Clone, Copy, Debug)]
pub enum MemoryPolicy {
    /// Identity-mapped, cached memory.
    Cached = 1,
}

/// A `VmemSpec`: one range of UOS memory.
#[derive(Clone, Debug)]
pub struct Vmem {
    pub gpa_base: u64,
    pub hpa_base: u64,
    pub size: u64,
    pub policy: MemoryPolicy,
    /// The UOS's main memory, which the vmm uses as its physical memory.
    pub is_physmem: bool,
    pub name: String,
}

pub use super::vgic::Vgic;

/// The `VmConfig` fields this backend sets.
#[derive(Clone, Debug, Default)]
pub struct VmConfig {
    pub vmid: u32,
    pub num_cpus: u32,
    /// Where vCPU 0 starts.
    pub entry: u64,
    pub vgic: Option<Vgic>,
    pub mem: Vec<Vmem>,
    /// vCPU 0's x0, x1, ...; for Linux, x0 is the devicetree's address.
    pub extra_params: Vec<u64>,
}

// The field numbers of vm_config.proto's messages.
mod vm_config_field {
    pub const VMID: u64 = 1;
    pub const NUM_CPUS: u64 = 2;
    pub const ENTRY: u64 = 4;
    pub const VGIC: u64 = 6;
    pub const MEM: u64 = 7;
    pub const EXTRA_PARAMS: u64 = 8;
    pub const SCHEMA_VERSION: u64 = 31;
}
mod vgic_spec_field {
    pub const GICD_PADDR: u64 = 1;
    pub const GICR_PADDR: u64 = 2;
    pub const HAS_ITS: u64 = 5;
    pub const ITS_PADDR: u64 = 6;
}
mod vmem_spec_field {
    pub const GPA_BASE: u64 = 1;
    pub const HPA_BASE: u64 = 2;
    pub const SIZE: u64 = 3;
    pub const POLICY: u64 = 4;
    pub const IS_PHYSMEM: u64 = 5;
    pub const NAME: u64 = 6;
}

/// The `schema_version` this encoding follows.
const SCHEMA_VERSION: u64 = 1;

// The protobuf wire format (protobuf.dev/programming-guides/encoding): a
// varint carries 7 bits a byte, low first, the top bit set on every byte
// but the last; a field's tag is its number shifted past a 3-bit wire
// type.
const VARINT_PAYLOAD_BITS: u32 = 7;
const VARINT_CONTINUATION: u8 = 0x80;
const TAG_WIRE_TYPE_BITS: u32 = 3;
const WIRE_TYPE_VARINT: u64 = 0;
const WIRE_TYPE_LEN: u64 = 2;

// A message being encoded.
struct Proto(Vec<u8>);

impl Proto {
    fn varint(&mut self, mut value: u64) {
        while value >= VARINT_CONTINUATION as u64 {
            let low_bits = value as u8;
            self.0.push(low_bits | VARINT_CONTINUATION);
            value >>= VARINT_PAYLOAD_BITS;
        }
        self.0.push(value as u8);
    }

    // A scalar field; left out when zero, as proto3 leaves a default out.
    fn uint_field(&mut self, field: u64, value: u64) {
        if value != 0 {
            self.varint((field << TAG_WIRE_TYPE_BITS) | WIRE_TYPE_VARINT);
            self.varint(value);
        }
    }

    // A length-delimited field: bytes, a string, a sub-message or a packed
    // repeated scalar.
    fn bytes_field(&mut self, field: u64, bytes: &[u8]) {
        self.varint((field << TAG_WIRE_TYPE_BITS) | WIRE_TYPE_LEN);
        self.varint(bytes.len() as u64);
        self.0.extend_from_slice(bytes);
    }
}

/// The most bytes SET_VM_CONFIG takes: one page (the HSM refuses more).
pub const VM_CONFIG_MAX: usize = 4096;

/// Why a configuration cannot be handed to nebula.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct TooLong(pub usize);

impl std::fmt::Display for TooLong {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "the VM configuration is {} bytes; at most {VM_CONFIG_MAX}", self.0)
    }
}

impl VmConfig {
    /// The configuration nebula boots a crosvm VM from (spec E10.7): vCPU
    /// 0 starts at `entry` with the devicetree's address `fdt` in x0 (x1 to
    /// x3 zero, the arm64 boot protocol); one memory range, the pool
    /// memory `ram`, at guest-physical = host-physical address, which nebula
    /// uses as the VM's physical memory; the vGIC the irqchip placed.
    pub fn boot(vmid: u16, num_cpus: u32, entry: u64, fdt: u64, ram: Range, vgic: Vgic) -> VmConfig {
        VmConfig {
            vmid: vmid.into(),
            num_cpus,
            entry,
            vgic: Some(vgic),
            mem: vec![Vmem {
                gpa_base: ram.base,
                hpa_base: ram.base,
                size: ram.size,
                policy: MemoryPolicy::Cached,
                is_physmem: true,
                name: "uos_ram".into(),
            }],
            extra_params: vec![fdt, 0, 0, 0],
        }
    }

    /// Encodes the message, at most one page of it (spec E11.2).
    pub fn encode(&self) -> Result<Vec<u8>, TooLong> {
        let mut config = Proto(Vec::new());
        config.uint_field(vm_config_field::VMID, self.vmid as u64);
        config.uint_field(vm_config_field::NUM_CPUS, self.num_cpus as u64);
        config.uint_field(vm_config_field::ENTRY, self.entry);
        if let Some(vgic) = self.vgic {
            config.bytes_field(vm_config_field::VGIC, &encode_vgic(&vgic));
        }
        for vmem in &self.mem {
            config.bytes_field(vm_config_field::MEM, &encode_vmem(vmem));
        }
        // Repeated scalars are packed in proto3; unpacked would do too.
        if !self.extra_params.is_empty() {
            config.bytes_field(
                vm_config_field::EXTRA_PARAMS,
                &packed_varints(&self.extra_params),
            );
        }
        config.uint_field(vm_config_field::SCHEMA_VERSION, SCHEMA_VERSION);
        let encoded = config.0;
        if encoded.len() > VM_CONFIG_MAX {
            return Err(TooLong(encoded.len()));
        }
        Ok(encoded)
    }
}

// A `VgicSpec` message.
fn encode_vgic(vgic: &Vgic) -> Vec<u8> {
    let mut spec = Proto(Vec::new());
    spec.uint_field(vgic_spec_field::GICD_PADDR, vgic.gicd_paddr);
    spec.uint_field(vgic_spec_field::GICR_PADDR, vgic.gicr_paddr);
    if let Some(its_paddr) = vgic.its_paddr {
        spec.uint_field(vgic_spec_field::HAS_ITS, u64::from(true));
        spec.uint_field(vgic_spec_field::ITS_PADDR, its_paddr);
    }
    spec.0
}

// A `VmemSpec` message.
fn encode_vmem(vmem: &Vmem) -> Vec<u8> {
    let mut spec = Proto(Vec::new());
    spec.uint_field(vmem_spec_field::GPA_BASE, vmem.gpa_base);
    spec.uint_field(vmem_spec_field::HPA_BASE, vmem.hpa_base);
    spec.uint_field(vmem_spec_field::SIZE, vmem.size);
    spec.uint_field(vmem_spec_field::POLICY, vmem.policy as u64);
    spec.uint_field(vmem_spec_field::IS_PHYSMEM, vmem.is_physmem as u64);
    spec.bytes_field(vmem_spec_field::NAME, vmem.name.as_bytes());
    spec.0
}

// The body of a packed repeated varint field.
fn packed_varints(values: &[u64]) -> Vec<u8> {
    let mut packed = Proto(Vec::new());
    for &value in values {
        packed.varint(value);
    }
    packed.0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn encodes_the_its() {
        let cfg = VmConfig {
            vgic: Some(Vgic {
                gicd_paddr: 0,
                gicr_paddr: 0,
                its_paddr: Some(0x8080000),
            }),
            ..Default::default()
        };
        // VmConfig.vgic (6) = { has_its (5) = 1, its_paddr (6) = 0x8080000 },
        // then schema_version (31) = 1.
        assert_eq!(
            cfg.encode().unwrap(),
            vec![0x32, 7, 0x28, 1, 0x30, 0x80, 0x80, 0xa0, 0x40, 0xf8, 1, 1]
        );
    }

    #[test]
    fn encodes_scalars_and_packed_params() {
        let cfg = VmConfig {
            vmid: 0,
            num_cpus: 1,
            entry: 0x80,
            vgic: None,
            mem: vec![],
            extra_params: vec![1, 300],
        };
        // num_cpus, entry, extra_params (packed: 1, 300), schema_version.
        assert_eq!(
            cfg.encode().unwrap(),
            vec![0x10, 1, 0x20, 0x80, 1, 0x42, 3, 1, 0xac, 2, 0xf8, 1, 1]
        );
    }

    // A whole boot configuration, compared with what protoc 3.5.1 (the
    // tree's, out/*/host_x64/protoc) encodes from nebula's vm_config.proto
    // for the same values in text form:
    //   vmid: 3  num_cpus: 2  entry: 9439084544
    //   vgic { gicd_paddr: 1073676288 gicr_paddr: 1073414144
    //          has_its: true its_paddr: 1073741824 }
    //   mem { gpa_base: 9437184000 hpa_base: 9437184000 size: 536870912
    //         policy: CACHED is_physmem: true name: "uos_ram" }
    //   extra_params: 9973006336 extra_params: 0 (twice more)
    //   schema_version: 1
    // (protoc --encode=nbl_vmm.VmConfig vm_config.proto)
    #[test]
    fn encodes_a_boot_configuration_as_protoc_does() {
        let cfg = VmConfig::boot(
            3,
            2,
            9439084544,
            9973006336,
            Range {
                base: 9437184000,
                size: 536870912,
            },
            Vgic {
                gicd_paddr: 1073676288,
                gicr_paddr: 1073414144,
                its_paddr: Some(1073741824),
            },
        );
        let golden: &[u8] = &[
            0x08, 0x03, 0x10, 0x02, 0x20, 0x80, 0x80, 0xf4, 0x94, 0x23, 0x32, 0x14, 0x08, 0x80,
            0x80, 0xfc, 0xff, 0x03, 0x10, 0x80, 0x80, 0xec, 0xff, 0x03, 0x28, 0x01, 0x30, 0x80,
            0x80, 0x80, 0x80, 0x04, 0x3a, 0x1f, 0x08, 0x80, 0x80, 0x80, 0x94, 0x23, 0x10, 0x80,
            0x80, 0x80, 0x94, 0x23, 0x18, 0x80, 0x80, 0x80, 0x80, 0x02, 0x20, 0x01, 0x28, 0x01,
            0x32, 0x07, 0x75, 0x6f, 0x73, 0x5f, 0x72, 0x61, 0x6d, 0x42, 0x08, 0x80, 0x80, 0xc0,
            0x93, 0x25, 0x00, 0x00, 0x00, 0xf8, 0x01, 0x01,
        ];
        assert_eq!(cfg.encode().unwrap(), golden);
    }

    #[test]
    fn encodes_every_varint_width() {
        // A u64 takes up to ten bytes: entry (field 4) = u64::MAX.
        let cfg = VmConfig {
            entry: u64::MAX,
            ..Default::default()
        };
        assert_eq!(
            cfg.encode().unwrap(),
            vec![0x20, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x01, 0xf8, 1, 1]
        );
    }

    #[test]
    fn refuses_more_than_a_page() {
        // n ten-byte varints packed in field 8 (tag, two-byte length), then
        // schema_version (three bytes): 10 n + 6 bytes.
        let cfg = |n| VmConfig {
            extra_params: vec![u64::MAX; n],
            ..Default::default()
        };
        assert_eq!(cfg(410).encode(), Err(TooLong(4106)));
        assert_eq!(cfg(409).encode().unwrap().len(), 4096);
    }
}

#[cfg(kani)]
mod kani_proofs {
    //! Kani proof of the spec's E11.3 (design/acrn-spec-draft.md), written
    //! by the prover: the varint is checked by decoding it here, per the
    //! protobuf encoding spec (base-128, little-endian groups of 7 bits,
    //! the high bit set on every byte but the last), in u128.

    use super::Proto;

    const CONTINUATION_BIT: u8 = 0x80;
    const PAYLOAD_MASK: u8 = 0x7f;
    const PAYLOAD_BITS: usize = 7;
    // A u64's 64 bits in groups of 7.
    const MAX_VARINT_BYTES: usize = 10;

    /// E11.3: every u64 encodes in 1 to 10 bytes that a protobuf decoder
    /// reads back as the same value, with no byte after the last group
    /// and no padding (the last byte is non-zero unless it is the only
    /// one).
    #[kani::proof]
    #[kani::unwind(12)]
    fn proof_varint_any_u64() {
        let value: u64 = kani::any();
        let mut proto = Proto(Vec::new());
        proto.varint(value);
        let bytes = &proto.0;
        assert!(
            !bytes.is_empty() && bytes.len() <= MAX_VARINT_BYTES,
            "E11.3: 1 to 10 bytes"
        );
        let mut decoded = 0u128;
        for (i, &byte) in bytes.iter().enumerate() {
            let last = i + 1 == bytes.len();
            let continues = byte & CONTINUATION_BIT != 0;
            assert!(continues != last, "E11.3: continuation bits");
            decoded |= ((byte & PAYLOAD_MASK) as u128) << (PAYLOAD_BITS * i);
        }
        assert!(decoded == value as u128, "E11.3: decodes to the value");
        let last_byte = bytes[bytes.len() - 1];
        assert!(bytes.len() == 1 || last_byte != 0, "E11.3: shortest form");
    }
}
