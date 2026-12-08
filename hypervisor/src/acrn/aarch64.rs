// SPDX-License-Identifier: BSD-3-Clause

// Copyright 2026 Open Trust Group. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! OTG: acrn on aarch64: the VM's boot, which nebula sets up from the
//! configuration `init_arch` hands it, and vCPUs that have no state here.

use std::collections::BTreeMap;
use std::sync::Arc;

use aarch64_sys_reg::AArch64SysRegId;
use anyhow::bail;
use base::Error;
use base::Result;
use cros_fdt::Fdt;
use libc::ENOTSUP;
use snapshot::AnySnapshot;
use vm_memory::GuestAddress;

use super::AcrnVcpu;
use super::AcrnVm;
use crate::Hypervisor;
use crate::PsciVersion;
use crate::VcpuAArch64;
use crate::VcpuFeature;
use crate::VcpuRegAArch64;
use crate::VmAArch64;
use crate::PSCI_0_2;

/// CTR_EL0.DminLine (bits 19:16): log2 of the words in the smallest data
/// cache line (Arm ARM, CTR_EL0).
const CTR_EL0_DMINLINE_SHIFT: u64 = 16;
const CTR_EL0_DMINLINE_MASK: u64 = 0xf;
/// Bytes in the words DminLine counts.
const WORD_BYTES: usize = 4;

/// Cleans `len` bytes of this process's memory at `start` to the point of
/// coherency. The UOS starts with its MMU and caches off, so it reads what
/// crosvm wrote through a cacheable mapping only after a clean.
fn clean_dcache_range(start: usize, len: usize) {
    let line_size = dcache_line_size();
    let mut addr = start & !(line_size - 1);
    while addr < start + len {
        // SAFETY: the address lies in a mapping this process owns.
        unsafe { std::arch::asm!("dc cvac, {}", in(reg) addr) };
        addr += line_size;
    }
    // SAFETY: a barrier.
    unsafe { std::arch::asm!("dsb sy") };
}

/// The smallest data cache line of this CPU, in bytes.
fn dcache_line_size() -> usize {
    let ctr: u64;
    // SAFETY: CTR_EL0 is readable at EL0 on Linux.
    unsafe { std::arch::asm!("mrs {}, ctr_el0", out(reg) ctr) };
    let words_log2 = (ctr >> CTR_EL0_DMINLINE_SHIFT) & CTR_EL0_DMINLINE_MASK;
    WORD_BYTES << words_log2
}

impl VmAArch64 for AcrnVm {
    fn get_hypervisor(&self) -> &dyn Hypervisor {
        &self.hyp
    }

    fn load_protected_vm_firmware(&self, _fw_addr: GuestAddress, _fw_max_size: u64) -> Result<()> {
        Err(Error::new(ENOTSUP))
    }

    fn create_vcpu(&self, id: usize) -> Result<Arc<dyn VcpuAArch64>> {
        Ok(Arc::new(self.create_acrn_vcpu(id)?))
    }

    fn create_fdt(&self, fdt: &mut Fdt, _phandles: &BTreeMap<&str, u32>) -> cros_fdt::Result<()> {
        // nebula serves PSCI on SMC only: override the conduit create_psci_node chose.
        fdt.root_mut()
            .subnode_mut("psci")?
            .set_prop("method", "smc")
    }

    /// Hands nebula the VM's configuration and the ranges to trap, then
    /// starts the VM (`AcrnVm::configure_and_start`), once every RAM region
    /// is cleaned to the point of coherency.
    fn init_arch(
        &self,
        payload_entry_address: GuestAddress,
        fdt_address: GuestAddress,
        _fdt_size: usize,
    ) -> anyhow::Result<()> {
        self.configure_and_start(payload_entry_address, fdt_address, &clean_dcache_range)
    }
}

impl VcpuAArch64 for AcrnVcpu {
    fn init(&self, _features: &[VcpuFeature]) -> Result<()> {
        // nebula configures the vCPUs it runs.
        Ok(())
    }

    fn init_pmu(&self, _irq: u64) -> Result<()> {
        Err(Error::new(ENOTSUP))
    }

    fn has_pvtime_support(&self) -> bool {
        false
    }

    fn init_pvtime(&self, _pvtime_ipa: u64) -> Result<()> {
        Err(Error::new(ENOTSUP))
    }

    fn set_one_reg(&self, _reg_id: VcpuRegAArch64, _data: u64) -> Result<()> {
        // nebula keeps the vCPUs' registers; boot registers go through the
        // VM configuration (HypervisorInitializedBootContext).
        Err(Error::new(ENOTSUP))
    }

    fn get_one_reg(&self, _reg_id: VcpuRegAArch64) -> Result<u64> {
        Err(Error::new(ENOTSUP))
    }

    fn set_vector_reg(&self, _reg_num: u8, _data: u128) -> Result<()> {
        Err(Error::new(ENOTSUP))
    }

    fn get_vector_reg(&self, _reg_num: u8) -> Result<u128> {
        Err(Error::new(ENOTSUP))
    }

    fn get_psci_version(&self) -> Result<PsciVersion> {
        Ok(PSCI_0_2)
    }

    fn set_guest_debug(&self, _addrs: &[GuestAddress], _enable_singlestep: bool) -> Result<()> {
        Err(Error::new(ENOTSUP))
    }

    fn get_max_hw_bps(&self) -> Result<usize> {
        Err(Error::new(ENOTSUP))
    }

    fn get_system_regs(&self) -> Result<BTreeMap<AArch64SysRegId, u64>> {
        Err(Error::new(ENOTSUP))
    }

    fn get_cache_info(&self) -> Result<BTreeMap<u8, u64>> {
        Err(Error::new(ENOTSUP))
    }

    fn set_cache_info(&self, _cache_info: BTreeMap<u8, u64>) -> Result<()> {
        Err(Error::new(ENOTSUP))
    }

    fn hypervisor_specific_snapshot(&self) -> anyhow::Result<AnySnapshot> {
        bail!("acrn cannot snapshot a vCPU")
    }

    fn hypervisor_specific_restore(&self, _data: AnySnapshot) -> anyhow::Result<()> {
        bail!("acrn cannot restore a vCPU")
    }
}
