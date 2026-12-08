// SPDX-License-Identifier: BSD-3-Clause

// Copyright 2026 Open Trust Group. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! OTG: a backend for nebula's ACRN-style hypervisor service module
//! (`/dev/acrn_hsm`), in the shape of the Gunyah and GenieZone backends.
//!
//! nebula runs the user VM's (UOS's) vCPUs and emulates its GICv3 and ITS
//! itself; it hands this process only the MMIO accesses it was asked to
//! trap, as ioreqs in a page shared through the HSM. So:
//!
//! * `Acrn` is the `Hypervisor`. It allocates the VM's memory from `/dev/guest_memory_pool`,
//!   physically contiguous, and answers `guest_ram_base` with its host-physical address: nebula
//!   maps a VM's memory at the guest-physical address equal to the host-physical one.
//! * `AcrnVm` is the `Vm`. Like Gunyah's, nebula sets up the boot context
//!   (`HypervisorCap::HypervisorInitializedBootContext`): `VmAArch64::init_arch` hands it the VM's
//!   configuration -- memory, vGIC, entry point and the devicetree in x0 -- and the MMIO ranges to
//!   trap, then starts the VM. Memory regions cannot be added afterwards.
//! * `AcrnVcpu` is the `Vcpu` crosvm runs one thread for. It owns one ioreq slot: `run()` waits for
//!   a request in it and returns `VcpuExit::Mmio`, `handle_mmio()` serves and completes it.
//!
//! One demultiplexing thread waits in `ATTACH_IOREQ_CLIENT`, which wakes for
//! any pending slot, and hands each new request to its vCPU. The HSM keeps a
//! slot pending until the vCPU completes it, so the thread does not wait in
//! the HSM again until some handed-out request has completed.
//!
//! Every request is served through `acrn_core::ioreq::serve` and its slot
//! writes are stored through `SlotWrites::for_each`, the functions the
//! checks of acrn_core cover.

#[cfg(target_arch = "aarch64")]
mod aarch64;
mod acrn_sys;
mod hsm;

use std::fs::File;
use std::fs::OpenOptions;
use std::path::Path;
use std::ptr;
use std::sync::atomic::AtomicBool;
use std::sync::atomic::AtomicU32;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::sync::Condvar;
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use anyhow::anyhow;
use anyhow::bail;
use anyhow::Context;
use base::error;
use base::info;
use base::warn;
use base::AsRawDescriptor;
use base::Error;
use base::Event;
use base::MappedRegion;
use base::Protection;
use base::RawDescriptor;
use base::Result;
use base::SafeDescriptor;
use libc::EINVAL;
use libc::ENOTSUP;
use vm_memory::GuestAddress;
use vm_memory::GuestMemory;
use vm_memory::MemoryRegion;
use vm_memory::MemoryRegionOptions;

use self::acrn_sys::*;
use self::hsm::io_error;
pub use self::hsm::Hsm;
pub use self::hsm::HsmDevice;
pub use self::hsm::Pool;
pub use self::hsm::PoolDevice;
pub use crate::acrn_core::vgic::Vgic;
pub use crate::acrn_core::vm_config::MemoryPolicy;
pub use crate::acrn_core::vm_config::VmConfig;
pub use crate::acrn_core::vm_config::Vmem;
use crate::acrn_core::fdt;
use crate::acrn_core::fdt::Gic;
use crate::acrn_core::ioreq;
use crate::acrn_core::ioreq::MmioRequest;
use crate::acrn_core::ioreq::Slot;
use crate::acrn_core::ioreq::SlotWrites;
use crate::acrn_core::ioreq::IOREQ_PAGE_SIZE;
use crate::acrn_core::ioreq::IO_REQUEST_MAX;
use crate::acrn_core::traps;
use crate::acrn_core::traps::Range;
use crate::acrn_core::traps::Served;
use crate::acrn_core::traps::FDT_HEADER_SIZE;
use crate::acrn_core::vgic;
use crate::acrn_core::vgic::ACRN_IPA_BITS;
use crate::acrn_core::ioreq::IOREQ_STATE_COMPLETE;
use crate::acrn_core::ioreq::SLOT_PROCESSED;
use crate::acrn_core::ioreq::SLOT_SIZE;
use crate::BalloonEvent;
use crate::ClockState;
use crate::Datamatch;
use crate::DeviceKind;
use crate::Hypervisor;
use crate::HypervisorCap;
use crate::HypervisorKind;
use crate::IoEventAddress;
use crate::IoParams;
use crate::MemCacheType;
use crate::MemSlot;
use crate::Vcpu;
use crate::VcpuExit;
use crate::VcpuSignalHandle;
use crate::VcpuSignalHandleInner;
use crate::Vm;
use crate::VmCap;

/// The HSM's device node.
pub const ACRN_PATH: &str = "/dev/acrn_hsm";
const POOL_PATH: &str = "/dev/guest_memory_pool";

// The ioreq page's layout and the protocol's constants live in
// acrn_core::ioreq, where they are checked against the HSM's header on any
// host.

/// How nebula traps a range, as machina::TrapType.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TrapType {
    /// The vCPU waits for the device model to complete the access.
    MmioSync = 0,
    /// A doorbell: the vCPU goes on at once, and the write reaches this
    /// process asynchronously, through the HSM's sideband slots. Reads are
    /// not trapped, so only a range the guest never reads may be one.
    MmioBell = 1,
}

/// A VM's memory from the guest memory pool: physically contiguous, at
/// host-physical address `base`. The pool frees it when `file` is closed.
struct PoolRegion {
    file: Arc<File>,
    base: u64,
    size: u64,
}

/// nebula's HSM, `/dev/acrn_hsm`.
pub struct Acrn {
    hsm: Arc<dyn Hsm>,
    pool: Option<Arc<PoolRegion>>,
}

impl Acrn {
    /// Opens the HSM at `device_path`.
    pub fn new_with_path(device_path: &Path) -> Result<Acrn> {
        let hsm = OpenOptions::new()
            .read(true)
            .write(true)
            .open(device_path)
            .map_err(io_error)?;
        Ok(Acrn::with_hsm(Box::new(HsmDevice::new(hsm))))
    }

    /// Talks to the HSM through `hsm`: the device (`HsmDevice`), or a fake
    /// one in tests.
    pub fn with_hsm(hsm: Box<dyn Hsm>) -> Acrn {
        Acrn {
            hsm: Arc::from(hsm),
            pool: None,
        }
    }

    /// Opens the HSM at its usual path.
    pub fn new() -> Result<Acrn> {
        Acrn::new_with_path(Path::new(ACRN_PATH))
    }

    /// Allocates `size` bytes of memory for VM `vmid` from the guest memory
    /// pool. From then on `guest_ram_base` answers its host-physical
    /// address, where the VM's memory layout must put it.
    pub fn allocate_memory(&mut self, vmid: u16, size: u64) -> Result<()> {
        if self.pool.is_some() {
            return Err(Error::new(EINVAL));
        }
        let pool = OpenOptions::new()
            .read(true)
            .write(true)
            .open(POOL_PATH)
            .map_err(io_error)?;
        self.allocate_memory_from(&PoolDevice::new(pool), vmid, size)
    }

    /// `allocate_memory` from `pool`: the device (`PoolDevice`), or a fake
    /// one in tests.
    pub fn allocate_memory_from(&mut self, pool: &dyn Pool, vmid: u16, size: u64) -> Result<()> {
        if self.pool.is_some() {
            return Err(Error::new(EINVAL));
        }
        let mut alloc = guest_memory_alloc_request {
            vmid,
            size: size.try_into().map_err(|_| Error::new(EINVAL))?,
        };
        pool.alloc(&mut alloc)?;
        let mut query = guest_memory_query_response::default();
        pool.query(&mut query)?;
        // Whether it can hold the VM's layout is acrn_core::layout::ram_ok's
        // to say (spec E12), which run_acrn asks before the memory is used.
        info!(
            "acrn: vm {} memory {:#x}+{:#x} from the pool",
            vmid, query.base, query.size
        );
        self.pool = Some(Arc::new(PoolRegion {
            file: pool.file(),
            base: query.base,
            size: query.size as u64,
        }));
        Ok(())
    }

    /// The pool memory `allocate_memory` got: base and size.
    pub fn pool_memory(&self) -> Option<Range> {
        self.pool.as_ref().map(|p| Range {
            base: p.base,
            size: p.size,
        })
    }

    /// Builds the VM's `GuestMemory` on the pool memory, for the layout the
    /// architecture made with `guest_ram_base`: one region, at the pool
    /// memory's base and within it. The pool maps its memory from the start
    /// whatever the offset, so the region is the file from offset 0.
    pub fn create_guest_memory(
        &self,
        layout: &[(GuestAddress, u64, MemoryRegionOptions)],
    ) -> Result<GuestMemory> {
        let pool = self.pool.as_ref().ok_or(Error::new(EINVAL))?;
        let (base, size) = match layout {
            [(base, size, _)] => (*base, *size),
            _ => {
                error!(
                    "acrn: the pool gives a VM one memory region, not {}",
                    layout.len()
                );
                return Err(Error::new(ENOTSUP));
            }
        };
        if base.offset() != pool.base || size > pool.size {
            error!(
                "acrn: memory {:#x}+{:#x} is not the pool's {:#x}+{:#x}",
                base.offset(),
                size,
                pool.base,
                pool.size
            );
            return Err(Error::new(EINVAL));
        }
        let region = MemoryRegion::new_from_file(size, base, 0, pool.file.clone())
            .map_err(|_| Error::new(EINVAL))?;
        GuestMemory::from_regions(vec![region]).map_err(|_| Error::new(EINVAL))
    }
}

impl AsRawDescriptor for Acrn {
    fn as_raw_descriptor(&self) -> RawDescriptor {
        self.hsm.as_raw_descriptor()
    }
}

impl Hypervisor for Acrn {
    fn try_clone(&self) -> Result<Self>
    where
        Self: Sized,
    {
        Ok(Acrn {
            hsm: self.hsm.clone(),
            pool: self.pool.clone(),
        })
    }

    fn check_capability(&self, cap: HypervisorCap) -> bool {
        match cap {
            HypervisorCap::ImmediateExit => true,
            // Memory is the pool's, handed over in the VM configuration.
            HypervisorCap::UserMemory => false,
            HypervisorCap::StaticSwiotlbAllocationRequired => false,
            // nebula starts the boot vCPU at the entry point with the
            // devicetree in x0, from the VM configuration init_arch gives it.
            HypervisorCap::HypervisorInitializedBootContext => true,
        }
    }

    fn guest_ram_base(&self) -> Option<GuestAddress> {
        self.pool.as_ref().map(|pool| GuestAddress(pool.base))
    }
}

/// The page of ioreq slots, shared with the hypervisor.
struct IoreqPage {
    page: *mut u8,
}

// SAFETY: the page is shared with the hypervisor by design; every access
// goes through volatile or atomic operations.
unsafe impl Send for IoreqPage {}
// SAFETY: as above.
unsafe impl Sync for IoreqPage {}

impl Drop for IoreqPage {
    fn drop(&mut self) {
        // SAFETY: the mapping `new` made, unmapped once. The HSM's pin keeps
        // the page itself until the VM is destroyed.
        unsafe { libc::munmap(self.page as *mut libc::c_void, IOREQ_PAGE_SIZE) };
    }
}

impl IoreqPage {
    /// The HSM pins a user page rather than mapping one of its own: a
    /// private anonymous page, kept out of children, zeroed, faulted in
    /// and locked.
    fn new() -> Result<IoreqPage> {
        let ioreqs = IoreqPage::map()?;
        ioreqs.keep_out_of_children()?;
        ioreqs.fault_in_zeroed();
        ioreqs.lock_resident();
        Ok(ioreqs)
    }

    // A private anonymous mapping of one page, which `drop` unmaps.
    fn map() -> Result<IoreqPage> {
        // SAFETY: a fresh mapping, owned by the object made of it.
        let page = unsafe {
            libc::mmap(
                ptr::null_mut(),
                IOREQ_PAGE_SIZE,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_PRIVATE | libc::MAP_ANONYMOUS,
                -1,
                0,
            )
        };
        if page == libc::MAP_FAILED {
            return Err(Error::last());
        }
        Ok(IoreqPage {
            page: page as *mut u8,
        })
    }

    // The HSM pins the page with get_user_pages_fast (FOLL_GET), which the
    // kernel's early copy of pinned pages at fork does not cover. After a
    // fork -- a jailed device's process -- the page would be copy-on-write,
    // this process's next write to a slot would move it to a fresh copy,
    // and the hypervisor would go on using the pinned page nobody here
    // sees: every ioreq would hang. MADV_DONTFORK is madvise(2)'s answer
    // for a page a device writes into.
    fn keep_out_of_children(&self) -> Result<()> {
        // SAFETY: advice on the page this object maps.
        let ret = unsafe {
            libc::madvise(
                self.page as *mut libc::c_void,
                IOREQ_PAGE_SIZE,
                libc::MADV_DONTFORK,
            )
        };
        if ret != 0 {
            return Err(Error::last());
        }
        Ok(())
    }

    fn fault_in_zeroed(&self) {
        // SAFETY: the page this object maps, writable.
        unsafe { ptr::write_bytes(self.page, 0, IOREQ_PAGE_SIZE) };
    }

    fn lock_resident(&self) {
        // SAFETY: the page this object maps.
        let ret = unsafe { libc::mlock(self.page as *const libc::c_void, IOREQ_PAGE_SIZE) };
        if ret != 0 {
            // The HSM's pin keeps it resident all the same.
            warn!("acrn: mlock of the ioreq page: {}", Error::last());
        }
    }

    fn field<T>(&self, slot: usize, off: usize) -> *mut T {
        // SAFETY: slot < 16 (IO_REQUEST_MAX) and off lies within a 256-byte
        // slot.
        unsafe { self.page.add(slot * SLOT_SIZE + off) as *mut T }
    }

    fn read<T: Copy>(&self, slot: usize, off: usize) -> T {
        // SAFETY: see `field`.
        unsafe { ptr::read_volatile(self.field::<T>(slot, off)) }
    }

    fn write<T>(&self, slot: usize, off: usize, v: T) {
        // SAFETY: see `field`.
        unsafe { ptr::write_volatile(self.field::<T>(slot, off), v) }
    }

    /// A copy of a slot, taken while the slot is the device model's
    /// (processed state PROCESSING, until `Shared::complete`).
    fn slot(&self, slot: usize) -> Slot {
        self.read(slot, 0)
    }

    /// Stores a completion's slot writes into `slot`, through
    /// `SlotWrites::for_each`, the path the checks of acrn_core see.
    fn store(&self, slot: usize, writes: &SlotWrites) {
        writes.for_each(|off, bytes| {
            // Never outside the slot, whatever a write says.
            assert!(slot < IO_REQUEST_MAX && off + bytes.len() <= SLOT_SIZE);
            for (i, b) in bytes.iter().enumerate() {
                self.write(slot, off + i, *b);
            }
        });
    }

    fn processed(&self, slot: usize) -> &AtomicU32 {
        // SAFETY: see `field`; the field is a naturally aligned u32.
        unsafe { &*(self.field::<u32>(slot, SLOT_PROCESSED) as *const AtomicU32) }
    }
}

struct SlotState {
    // Handed to the vCPU and not yet picked up by `run()`.
    ready: Vec<bool>,
    // Handed to the vCPU and not yet completed.
    busy: Vec<bool>,
    // How many requests were completed, so that the demultiplexer can wait
    // for the next completion.
    completions: u64,
    // The demultiplexer has stopped: the HSM no longer serves the VM (its
    // ioreq client was destroyed). No request comes any more. The HSM says
    // nothing when the UOS powers off, though (Jira OT-364).
    stopped: bool,
}

impl SlotState {
    fn new(num_vcpus: usize) -> SlotState {
        SlotState {
            ready: vec![false; num_vcpus],
            busy: vec![false; num_vcpus],
            completions: 0,
            stopped: false,
        }
    }
}

/// What the VM, the demultiplexer and the vCPUs share.
struct Shared {
    hsm: Box<dyn Hsm>,
    vmid: u16,
    ioreqs: IoreqPage,
    num_vcpus: usize,
    state: Mutex<SlotState>,
    // Signalled on every change of `state`.
    state_changed: Condvar,
}

impl Shared {
    /// Completes the request handed to `slot` (spec E5.5-7): its slot
    /// writes, then processed = COMPLETE with release ordering, so that
    /// every write is visible before it, then one NOTIFY naming the slot.
    /// The HSM stores COMPLETE again on NOTIFY; that is safe only while the
    /// slot's completion_polling stays 0, which nebula never sets: it waits
    /// for the NOTIFY rather than polling processed.
    fn complete(&self, slot: usize, writes: &SlotWrites) -> Result<()> {
        let vcpu = ioreq::notify_vcpu(slot, self.num_vcpus).ok_or_else(|| {
            error!("acrn: no NOTIFY for slot {}", slot);
            Error::new(EINVAL)
        })?;
        self.ioreqs.store(slot, writes);
        self.ioreqs
            .processed(slot)
            .store(IOREQ_STATE_COMPLETE, Ordering::Release);
        let mut notify = acrn_ioreq_notify {
            vmid: self.vmid,
            reserved: 0,
            vcpu,
        };
        let ret = self.hsm.notify_request_finish(&mut notify);
        let mut state = self.state.lock().unwrap();
        state.busy[slot] = false;
        state.completions += 1;
        self.state_changed.notify_all();
        ret
    }

    fn demux(&self, num_vcpus: usize) {
        loop {
            if let Err(e) = self.hsm.attach_ioreq_client() {
                // A signal only interrupts the wait; any other error means
                // the HSM no longer serves the VM, and the vCPUs are told.
                if e.errno() == libc::EINTR {
                    continue;
                }
                error!("acrn: ATTACH_IOREQ_CLIENT: {}", e);
                return;
            }
            // The sideband slots are nebula's trap-bell threads': the HSM
            // completes them itself and never hands one out, so they are
            // never read here (spec E4.5).
            let mut state = self.state.lock().unwrap();
            let hand = ioreq::scan(num_vcpus, &state.busy, |slot| {
                self.ioreqs.processed(slot).load(Ordering::Acquire)
            });
            let handed = hand != 0;
            for slot in 0..state.busy.len() {
                if hand & (1 << slot) != 0 {
                    state.busy[slot] = true;
                    state.ready[slot] = true;
                }
            }
            if handed {
                self.state_changed.notify_all();
                continue;
            }
            // Everything pending is with a vCPU already, and the HSM would
            // wake us again at once; wait for a completion instead.
            if state.busy.iter().any(|b| *b) {
                let seen = state.completions;
                while state.completions == seen && state.busy.iter().any(|b| *b) {
                    state = self.state_changed.wait(state).unwrap();
                }
            }
        }
    }
}

/// A user VM created through the HSM.
pub struct AcrnVm {
    hyp: Acrn,
    shared: Arc<Shared>,
    vmid: u16,
    num_vcpus: usize,
    guest_mem: GuestMemory,
    // Where nebula is to emulate the GICv3 (and ITS), which the irqchip
    // decides; handed to nebula with the VM configuration.
    vgic: Mutex<Option<Vgic>>,
    // The MMIO ranges on crosvm's bus, which the irqchip takes once every
    // device is on it (IrqChip::finalize_devices); trapped at the start.
    served: Mutex<Served>,
}

/// CREATE_VM for `num_vcpus` vCPUs whose ioreq slots are `ioreqs`,
/// asking for `requested_vmid`; answers the vmid the HSM gave. The HSM
/// dispatches as many slots as CREATE_VM answered, and knows the VM by
/// the vmid it answered (spec E13.2-3): another vCPU count than the one
/// asked for destroys the VM again.
fn create_hsm_vm(
    hsm: &dyn Hsm,
    requested_vmid: u16,
    num_vcpus: usize,
    ioreqs: &IoreqPage,
) -> Result<u16> {
    let mut create = acrn_vm_creation {
        vmid: requested_vmid,
        vcpu_num: num_vcpus as u16,
        ioreq_buf: ioreqs.page as u64,
        ..Default::default()
    };
    hsm.create_vm(&mut create)?;
    if let Err(e) = ioreq::vcpus_ok(num_vcpus, Some(create.vcpu_num)) {
        error!("acrn: {}", e);
        if let Err(e) = hsm.destroy_vm() {
            error!("acrn: DESTROY_VM: {}", e);
        }
        return Err(Error::new(EINVAL));
    }
    let vmid = create.vmid;
    Ok(vmid)
}

impl AcrnVm {
    /// Creates VM `vmid` with `num_vcpus` vCPUs on `guest_mem`, which
    /// `Acrn::create_guest_memory` made.
    pub fn new(hyp: &Acrn, vmid: u16, num_vcpus: usize, guest_mem: GuestMemory) -> Result<AcrnVm> {
        if let Err(e) = ioreq::vcpus_ok(num_vcpus, None) {
            error!("acrn: {}", e);
            return Err(Error::new(EINVAL));
        }
        let hsm = hyp.hsm.try_clone_hsm()?;
        let ioreqs = IoreqPage::new()?;
        let vmid = create_hsm_vm(&*hsm, vmid, num_vcpus, &ioreqs)?;
        let state = SlotState::new(num_vcpus);
        Ok(AcrnVm {
            hyp: hyp.try_clone()?,
            shared: Arc::new(Shared {
                hsm,
                vmid,
                ioreqs,
                num_vcpus,
                state: Mutex::new(state),
                state_changed: Condvar::new(),
            }),
            vmid,
            num_vcpus,
            guest_mem,
            vgic: Mutex::new(None),
            served: Mutex::new(Served::default()),
        })
    }

    /// Records where nebula is to emulate the VM's GICv3 and ITS. The
    /// irqchip calls this, before the VM starts.
    pub fn set_vgic(&self, vgic: Vgic) {
        *self.vgic.lock().unwrap() = Some(vgic);
    }

    fn vgic(&self) -> Option<Vgic> {
        *self.vgic.lock().unwrap()
    }

    /// Takes the ranges on crosvm's buses, which nebula is to trap when the
    /// VM starts: `pio` port I/O ranges, which must be none, and the MMIO
    /// ranges. The irqchip calls this from `finalize_devices`, once, after
    /// the last device was added and before `init_arch`.
    pub fn set_served_mmio(
        &self,
        pio: usize,
        mmio: impl IntoIterator<Item = Range>,
    ) -> Result<()> {
        self.served.lock().unwrap().take(pio, mmio).map_err(|e| {
            error!("acrn: {}", e);
            Error::new(EINVAL)
        })
    }

    /// Has nebula raise `msi` -- (msi_addr, msi_data) as
    /// `acrn_core::irq::msi_entry` encodes it -- in the VM each time `evt` is
    /// signalled. An eventfd carries one target at a time;
    /// `unregister_irqfd` it before giving it another.
    pub fn register_irqfd(&self, evt: &Event, msi: (u64, u64)) -> Result<()> {
        let mut irqfd = acrn_irqfd {
            fd: evt.as_raw_descriptor(),
            flags: 0,
            msi: acrn_msi_entry {
                msi_addr: msi.0,
                msi_data: msi.1,
            },
        };
        self.shared.hsm.irqfd(&mut irqfd)
    }

    /// Stops raising anything for `evt`.
    pub fn unregister_irqfd(&self, evt: &Event) -> Result<()> {
        let mut irqfd = acrn_irqfd {
            fd: evt.as_raw_descriptor(),
            flags: ACRN_IRQFD_FLAG_DEASSIGN,
            msi: acrn_msi_entry::default(),
        };
        self.shared.hsm.irqfd(&mut irqfd)
    }

    /// Hands nebula the encoded `nbl_vmm.VmConfig` the UOS vmm boots from.
    fn set_vm_config(&self, config: &VmConfig) -> Result<()> {
        let data = config.encode().map_err(|e| {
            error!("acrn: {}", e);
            Error::new(EINVAL)
        })?;
        let mut set = acrn_set_vm_config {
            data: data.as_ptr() as *const libc::c_void,
            size: data.len() as u64,
        };
        self.shared.hsm.set_vm_config(&mut set)
    }

    /// Asks nebula to trap `[base, base + size)` and forward the accesses to
    /// this process. nebula reads its traps once, when the VM starts.
    fn add_mmio_mapping(&self, base: u64, size: u64, trap_type: TrapType) -> Result<()> {
        self.mmio_mapping(base, size, trap_type as u8)
    }

    fn mmio_mapping(&self, base: u64, size: u64, trap_type: u8) -> Result<()> {
        let mut mapping = acrn_mmio_mapping {
            base,
            size,
            trap_type,
        };
        self.shared.hsm.add_mmio_mapping(&mut mapping)
    }

    /// Creates the ioreq client, starts the thread that serves it, then
    /// starts the VM (spec E10.6).
    fn start(&self) -> Result<()> {
        self.shared.hsm.create_ioreq_client()?;
        let shared = self.shared.clone();
        let num_vcpus = self.num_vcpus;
        thread::Builder::new()
            .name("acrn_ioreq".into())
            .spawn(move || {
                shared.demux(num_vcpus);
                // Tell the vCPUs, which would otherwise wait for a request
                // that never comes.
                shared.state.lock().unwrap().stopped = true;
                shared.state_changed.notify_all();
            })
            .map_err(io_error)?;
        self.shared.hsm.start_vm()?;
        Ok(())
    }

    // The GIC of the devicetree crosvm wrote at `fdt_address`, in `ram`: its
    // header read once, checked to fit the window nebula patches it in, then
    // the blob of that length read, parsed by cros_fdt and the GIC taken
    // from it (spec E7, E10.1-2a).
    fn read_fdt(&self, fdt_address: GuestAddress, ram: Range) -> anyhow::Result<Gic> {
        let mut header = [0u8; FDT_HEADER_SIZE];
        self.guest_mem
            .read_exact_at_addr(&mut header, fdt_address)
            .context("reading the devicetree header")?;
        let size = traps::fdt_extent(&header, fdt_address.offset(), ram)
            .map_err(|e| anyhow!("{}", e))?;
        let mut blob = vec![0u8; size];
        self.guest_mem
            .read_exact_at_addr(&mut blob, fdt_address)
            .context("reading the devicetree")?;
        info!("acrn: devicetree {:#x} bytes at {:#x}", size, fdt_address.offset());
        fdt::read_back(&blob).map_err(|e| anyhow!("{}", e))
    }

    /// `VmAArch64::init_arch`, apart from the cache maintenance, which
    /// `clean` (host address, length) does for every RAM region: hands
    /// nebula the VM's configuration and the ranges to trap, taken from
    /// crosvm's bus (`AcrnVm::set_served_mmio`), then starts the VM. nebula
    /// reads both once, when its vmm for the VM comes up.
    fn configure_and_start(
        &self,
        payload_entry_address: GuestAddress,
        fdt_address: GuestAddress,
        clean: &dyn Fn(usize, usize),
    ) -> anyhow::Result<()> {
        let vgic = self
            .vgic()
            .context("no vGIC placement: the VM needs an AcrnIrqChip")?;
        let mut ram = Vec::new();
        for region in self.guest_mem.regions() {
            ram.push(Range {
                base: region.guest_addr.offset(),
                size: region.size as u64,
            });
            // What crosvm loaded there -- kernel, initramfs, devicetree --
            // must be in memory when the UOS starts with its caches off.
            clean(region.host_addr, region.size);
        }
        let [main_ram] = ram.as_slice() else {
            bail!("{} RAM regions; nebula boots one", ram.len());
        };
        let info = self.read_fdt(fdt_address, *main_ram)?;
        // The vGIC nebula emulates is the one the guest is told of.
        vgic::check(&info, &vgic, self.num_vcpus).map_err(|e| anyhow!("{}", e))?;

        // Exactly the ranges on crosvm's bus (spec E9a), never memory, the
        // vGIC, what nebula serves itself or past the IPA size.
        let excluded = vgic::excluded(&ram, &vgic, self.num_vcpus, self.get_guest_phys_addr_bits());
        let traps = {
            let served = self.served.lock().unwrap();
            let ranges = served.ranges().map_err(|e| anyhow!("{}", e))?;
            traps::trap_set(ranges, &excluded)
                .map_err(|e| anyhow!("deriving the MMIO traps: {}", e))?
        };

        // Physically contiguous pool memory, where the guest-physical address
        // is the host-physical one.
        let config = VmConfig::boot(
            self.vmid,
            self.num_vcpus as u32,
            payload_entry_address.offset(),
            fdt_address.offset(),
            *main_ram,
            vgic,
        );
        self.set_vm_config(&config).context("SET_VM_CONFIG")?;
        for t in &traps {
            self.add_mmio_mapping(t.base, t.size, TrapType::MmioSync)
                .with_context(|| format!("ADD_MMIO_MAPPING {:#x}+{:#x}", t.base, t.size))?;
            info!("acrn: trapping {:#x}+{:#x}", t.base, t.size);
        }
        self.start().context("starting the VM")?;
        info!("acrn: started vm {}", self.vmid);
        Ok(())
    }

    fn create_acrn_vcpu(&self, id: usize) -> Result<AcrnVcpu> {
        if id >= self.num_vcpus {
            return Err(Error::new(EINVAL));
        }
        Ok(AcrnVcpu {
            id,
            shared: self.shared.clone(),
            immediate_exit: Arc::new(AtomicBool::new(false)),
        })
    }
}

impl AsRawDescriptor for AcrnVm {
    fn as_raw_descriptor(&self) -> RawDescriptor {
        self.shared.hsm.as_raw_descriptor()
    }
}

impl Vm for AcrnVm {
    fn try_clone_descriptor(&self) -> Result<SafeDescriptor> {
        Err(Error::new(ENOTSUP))
    }

    fn hypervisor_kind(&self) -> HypervisorKind {
        HypervisorKind::Acrn
    }

    fn check_capability(&self, c: VmCap) -> bool {
        match c {
            VmCap::ArmPmuV3 => false,
            VmCap::DirtyLog => false,
            VmCap::PvClock => false,
            VmCap::Protected => false,
            VmCap::EarlyInitCpuid => false,
            VmCap::ReadOnlyMemoryRegion => false,
            VmCap::MemNoncoherentDma => false,
            VmCap::Mte => false,
            VmCap::Sve => false,
            VmCap::NestedVirt => false,
        }
    }

    fn get_guest_phys_addr_bits(&self) -> u8 {
        // 32 GiB: crosvm's MMIO pools end here, and the UOS vmm puts devices
        // of its own from 32 GiB up (the IPC channel at 0x8_0000_0000, ...,
        // its PL011 at 0xf_fff3_2000; acrn_core::vgic::NEBULA_SERVED), which
        // no trap may cover. The margin is zero.
        ACRN_IPA_BITS
    }

    fn get_memory(&self) -> &GuestMemory {
        &self.guest_mem
    }

    fn add_memory_region(
        &self,
        guest_addr: GuestAddress,
        mem_region: Box<dyn MappedRegion>,
        _read_only: bool,
        _log_dirty_pages: bool,
        _cache: MemCacheType,
    ) -> Result<MemSlot> {
        // nebula takes a VM's memory only as the physically contiguous
        // ranges of its configuration, before the VM starts.
        error!(
            "acrn: cannot add memory {:#x}+{:#x}",
            guest_addr.offset(),
            mem_region.size()
        );
        Err(Error::new(ENOTSUP))
    }

    fn msync_memory_region(&self, _slot: MemSlot, _offset: usize, _size: usize) -> Result<()> {
        Err(Error::new(ENOTSUP))
    }

    fn madvise_pageout_memory_region(
        &self,
        _slot: MemSlot,
        _offset: usize,
        _size: usize,
    ) -> Result<()> {
        Err(Error::new(ENOTSUP))
    }

    fn madvise_remove_memory_region(
        &self,
        _slot: MemSlot,
        _offset: usize,
        _size: usize,
    ) -> Result<()> {
        Err(Error::new(ENOTSUP))
    }

    fn remove_memory_region(&self, _slot: MemSlot) -> Result<Box<dyn MappedRegion>> {
        Err(Error::new(ENOTSUP))
    }

    fn create_device(&self, _kind: DeviceKind) -> Result<SafeDescriptor> {
        Err(Error::new(ENOTSUP))
    }

    fn get_dirty_log(&self, _slot: MemSlot, _dirty_log: &mut [u8]) -> Result<()> {
        Err(Error::new(ENOTSUP))
    }

    fn register_ioevent(
        &self,
        _evt: Event,
        addr: IoEventAddress,
        datamatch: Datamatch,
    ) -> Result<()> {
        if datamatch != Datamatch::AnyLength || !matches!(addr, IoEventAddress::Mmio(_)) {
            error!("acrn: ioevents are MMIO with Datamatch::AnyLength only");
            return Err(Error::new(ENOTSUP));
        }
        // Nothing to register yet: the notify write is trapped with the
        // rest of the device and reaches it through the bus, where
        // virtio-pci's notification fallback signals the queue event.
        Ok(())
    }

    fn unregister_ioevent(
        &self,
        _evt: Event,
        _addr: IoEventAddress,
        datamatch: Datamatch,
    ) -> Result<()> {
        if datamatch != Datamatch::AnyLength {
            return Err(Error::new(ENOTSUP));
        }
        Ok(())
    }

    fn handle_io_events(&self, _addr: IoEventAddress, _data: &[u8]) -> Result<()> {
        Ok(())
    }

    fn get_pvclock(&self) -> Result<ClockState> {
        Err(Error::new(ENOTSUP))
    }

    fn set_pvclock(&self, _state: &ClockState) -> Result<()> {
        Err(Error::new(ENOTSUP))
    }

    fn add_fd_mapping(
        &self,
        _slot: u32,
        _offset: usize,
        _size: usize,
        _fd: &dyn AsRawDescriptor,
        _fd_offset: u64,
        _prot: Protection,
    ) -> Result<()> {
        Err(Error::new(ENOTSUP))
    }

    fn remove_mapping(&self, _slot: u32, _offset: usize, _size: usize) -> Result<()> {
        Err(Error::new(ENOTSUP))
    }

    fn handle_balloon_event(&self, _event: BalloonEvent) -> Result<()> {
        // The pool's memory is not the host's to take back page by page.
        Err(Error::new(ENOTSUP))
    }

    fn enable_hypercalls(&self, _nr: u64, _count: usize) -> Result<()> {
        Err(Error::new(ENOTSUP))
    }
}

struct AcrnVcpuSignalHandle {
    immediate_exit: Arc<AtomicBool>,
}

impl VcpuSignalHandleInner for AcrnVcpuSignalHandle {
    fn signal_immediate_exit(&self) {
        // An atomic store is async signal safe; `run()` polls the flag.
        self.immediate_exit.store(true, Ordering::Release);
    }
}

/// How often a vCPU waiting in `run()` looks at its immediate-exit flag:
/// a signal handler sets it but cannot notify the condition variable.
const IMMEDIATE_EXIT_POLL: Duration = Duration::from_millis(100);

/// A vCPU of an `AcrnVm`, as the device model sees it: a source of MMIO
/// exits, from its ioreq slot. nebula runs the vCPU itself.
pub struct AcrnVcpu {
    id: usize,
    shared: Arc<Shared>,
    immediate_exit: Arc<AtomicBool>,
}

impl Vcpu for AcrnVcpu {
    fn run(&self) -> Result<VcpuExit> {
        let mut state = self.shared.state.lock().unwrap();
        loop {
            if self.immediate_exit.load(Ordering::Acquire) {
                // As KVM_RUN with immediate_exit set.
                return Err(Error::new(libc::EINTR));
            }
            if state.ready[self.id] {
                state.ready[self.id] = false;
                return Ok(VcpuExit::Mmio);
            }
            if state.stopped {
                return Ok(VcpuExit::Shutdown(Ok(())));
            }
            state = self
                .shared
                .state_changed
                .wait_timeout(state, IMMEDIATE_EXIT_POLL)
                .unwrap()
                .0;
        }
    }

    fn id(&self) -> usize {
        self.id
    }

    fn set_immediate_exit(&self, exit: bool) {
        self.immediate_exit.store(exit, Ordering::Release);
        self.shared.state_changed.notify_all();
    }

    fn signal_handle(&self) -> VcpuSignalHandle {
        VcpuSignalHandle {
            inner: Box::new(AcrnVcpuSignalHandle {
                immediate_exit: self.immediate_exit.clone(),
            }),
        }
    }

    fn handle_mmio(&self, handle_fn: &mut dyn FnMut(IoParams) -> Result<()>) -> Result<()> {
        let slot = self.id;
        // Only a request handed to this slot, and not yet completed, is
        // served (spec E5.8).
        if !self.shared.state.lock().unwrap().busy[slot] {
            error!("acrn: vcpu {} has no request to serve", slot);
            return Err(Error::new(EINVAL));
        }
        // One copy of the slot, served once (spec E5.1-4).
        let (request, status, writes) = ioreq::serve(&self.shared.ioreqs.slot(slot), handle_fn);
        if let MmioRequest::Unsupported(why) = request {
            warn!("acrn: vcpu {} ioreq not served: {:?}", slot, why);
        } else if status != ioreq::ZX_OK {
            warn!("acrn: vcpu {} {:x?} failed", slot, request);
        }
        self.shared.complete(slot, &writes)
    }

    fn handle_io(&self, _handle_fn: &mut dyn FnMut(IoParams)) -> Result<()> {
        Err(Error::new(libc::ENOSYS))
    }

    fn on_suspend(&self) -> Result<()> {
        Ok(())
    }

    unsafe fn enable_raw_capability(&self, _cap: u32, _args: &[u64; 4]) -> Result<()> {
        Err(Error::new(libc::ENOSYS))
    }
}
