// SPDX-License-Identifier: BSD-3-Clause

// Copyright 2026 Open Trust Group. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! OTG: bindings for nebula's ACRN-style HSM (`/dev/acrn_hsm`), from the
//! HSM's uapi/acrn.h, and for its guest memory pool.

#![allow(non_upper_case_globals)]
#![allow(non_camel_case_types)]
#![allow(non_snake_case)]

use base::ioctl_io_nr;
use base::ioctl_iow_nr;
use base::ioctl_iowr_nr;

// generated with acrn_sys/bindgen.sh; built in acrn_core, which checks
// its layout on any host.
pub use crate::acrn_core::bindings::*;

// The calls of the HSM's uapi/acrn.h this backend makes.
ioctl_iowr_nr!(
    ACRN_IOCTL_CREATE_VM,
    ACRN_IOCTL_TYPE,
    0x10,
    acrn_vm_creation
);
ioctl_io_nr!(ACRN_IOCTL_DESTROY_VM, ACRN_IOCTL_TYPE, 0x11);
ioctl_io_nr!(ACRN_IOCTL_START_VM, ACRN_IOCTL_TYPE, 0x12);
ioctl_iow_nr!(
    ACRN_IOCTL_NOTIFY_REQUEST_FINISH,
    ACRN_IOCTL_TYPE,
    0x31,
    acrn_ioreq_notify
);
ioctl_io_nr!(ACRN_IOCTL_CREATE_IOREQ_CLIENT, ACRN_IOCTL_TYPE, 0x32);
ioctl_io_nr!(ACRN_IOCTL_ATTACH_IOREQ_CLIENT, ACRN_IOCTL_TYPE, 0x33);
ioctl_iow_nr!(ACRN_IOCTL_IOEVENTFD, ACRN_IOCTL_TYPE, 0x70, acrn_ioeventfd);
ioctl_iow_nr!(ACRN_IOCTL_IRQFD, ACRN_IOCTL_TYPE, 0x71, acrn_irqfd);
ioctl_iow_nr!(
    ACRN_IOCTL_SET_VM_CONFIG,
    ACRN_IOCTL_TYPE,
    0x80,
    acrn_set_vm_config
);
ioctl_iow_nr!(
    ACRN_IOCTL_ADD_MMIO_MAPPING,
    ACRN_IOCTL_TYPE,
    0x82,
    acrn_mmio_mapping
);
ioctl_iow_nr!(
    ACRN_IOCTL_ASYNC_IOREQS,
    ACRN_IOCTL_TYPE,
    0xa0,
    acrn_async_ioreqs
);

// The guest memory pool (/dev/guest_memory_pool) has no uapi header: its
// driver defines these, each with a `char *` as the size type.
pub const GUEST_MEMORY_POOL_IOC_MAGIC: u32 = b'g' as u32;
ioctl_iow_nr!(
    GUEST_MEMORY_POOL_IOC_ALLOC,
    GUEST_MEMORY_POOL_IOC_MAGIC,
    0x80,
    *const u8
);
ioctl_iow_nr!(
    GUEST_MEMORY_POOL_IOC_QUERY,
    GUEST_MEMORY_POOL_IOC_MAGIC,
    0x81,
    *const u8
);

/// The driver's `struct guest_memory_alloc_request`.
#[repr(C)]
#[derive(Debug, Default, Copy, Clone)]
pub struct guest_memory_alloc_request {
    pub vmid: u16,
    pub size: usize,
}

/// The driver's `struct guest_memory_query_response`.
#[repr(C)]
#[derive(Debug, Default, Copy, Clone)]
pub struct guest_memory_query_response {
    pub base: u64,
    pub size: usize,
}
