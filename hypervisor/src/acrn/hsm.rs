// SPDX-License-Identifier: BSD-3-Clause

// Copyright 2026 Open Trust Group. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! OTG: the calls this backend makes to nebula's HSM (`/dev/acrn_hsm`) and
//! to its guest memory pool (`/dev/guest_memory_pool`), as traits, in the
//! way upstream puts its vhost-net and tap devices behind `NetT` and
//! `TapT` (vhost/src/net.rs, net_util/src/sys/linux/tap.rs): the backend
//! talks to the device through the trait, `HsmDevice` and `PoolDevice`
//! make the ioctls, and `super::fakes` answers them in unit tests.
//!
//! Each method is one ioctl of the HSM's uapi/acrn.h (or of the pool's
//! driver), with the argument the ioctl takes: the backend decides every
//! field, the device only carries it.

use std::fs::File;
use std::os::unix::io::AsRawFd;
use std::ptr;
use std::sync::Arc;

use base::AsRawDescriptor;
use base::Error;
use base::RawDescriptor;
use base::Result;
use libc::EINVAL;

use super::acrn_sys::*;

/// The HSM's calls, on the open device of one VM.
pub trait Hsm: AsRawDescriptor + Send + Sync {
    /// Another handle on the same open device (`dup`).
    fn try_clone_hsm(&self) -> Result<Box<dyn Hsm>>;
    /// ACRN_IOCTL_CREATE_VM; the HSM answers `vmid` and `vcpu_num`.
    fn create_vm(&self, create: &mut acrn_vm_creation) -> Result<()>;
    /// ACRN_IOCTL_DESTROY_VM.
    fn destroy_vm(&self) -> Result<()>;
    /// ACRN_IOCTL_START_VM.
    fn start_vm(&self) -> Result<()>;
    /// ACRN_IOCTL_SET_VM_CONFIG.
    fn set_vm_config(&self, config: &mut acrn_set_vm_config) -> Result<()>;
    /// ACRN_IOCTL_ADD_MMIO_MAPPING.
    fn add_mmio_mapping(&self, mapping: &mut acrn_mmio_mapping) -> Result<()>;
    /// ACRN_IOCTL_CREATE_IOREQ_CLIENT.
    fn create_ioreq_client(&self) -> Result<()>;
    /// ACRN_IOCTL_ATTACH_IOREQ_CLIENT: waits for a pending ioreq.
    fn attach_ioreq_client(&self) -> Result<()>;
    /// ACRN_IOCTL_NOTIFY_REQUEST_FINISH.
    fn notify_request_finish(&self, notify: &mut acrn_ioreq_notify) -> Result<()>;
    /// ACRN_IOCTL_IOEVENTFD.
    fn ioeventfd(&self, ioeventfd: &mut acrn_ioeventfd) -> Result<()>;
    /// ACRN_IOCTL_IRQFD.
    fn irqfd(&self, irqfd: &mut acrn_irqfd) -> Result<()>;
    /// ACRN_IOCTL_ASYNC_IOREQS: waits for doorbell writes, then fills
    /// `batch`.
    fn async_ioreqs(&self, batch: &mut acrn_async_ioreqs) -> Result<()>;
}

/// The guest memory pool's calls, on the open device of one allocation.
pub trait Pool: Send + Sync {
    /// GUEST_MEMORY_POOL_IOC_ALLOC.
    fn alloc(&self, request: &mut guest_memory_alloc_request) -> Result<()>;
    /// GUEST_MEMORY_POOL_IOC_QUERY.
    fn query(&self, response: &mut guest_memory_query_response) -> Result<()>;
    /// The file whose mapping, from offset 0, is the allocated memory.
    fn file(&self) -> Arc<File>;
}

pub(super) fn ioctl_with_ptr<T>(
    fd: &dyn AsRawFd,
    request: base::linux::IoctlNr,
    arg: *mut T,
) -> Result<i32> {
    // SAFETY: every caller passes a request whose encoded size matches `T`,
    // or one that takes no argument.
    let ret = unsafe { libc::ioctl(fd.as_raw_fd(), request as _, arg) };
    if ret < 0 {
        Err(Error::last())
    } else {
        Ok(ret)
    }
}

fn ioctl_none(fd: &dyn AsRawFd, request: base::linux::IoctlNr) -> Result<i32> {
    ioctl_with_ptr::<u8>(fd, request, ptr::null_mut())
}

pub(super) fn io_error(e: std::io::Error) -> Error {
    Error::new(e.raw_os_error().unwrap_or(EINVAL))
}

/// The HSM device itself.
pub struct HsmDevice(File);

impl HsmDevice {
    pub fn new(file: File) -> HsmDevice {
        HsmDevice(file)
    }
}

impl AsRawDescriptor for HsmDevice {
    fn as_raw_descriptor(&self) -> RawDescriptor {
        self.0.as_raw_descriptor()
    }
}

impl Hsm for HsmDevice {
    fn try_clone_hsm(&self) -> Result<Box<dyn Hsm>> {
        Ok(Box::new(HsmDevice(self.0.try_clone().map_err(io_error)?)))
    }

    fn create_vm(&self, create: &mut acrn_vm_creation) -> Result<()> {
        ioctl_with_ptr(&self.0, ACRN_IOCTL_CREATE_VM, create).map(|_| ())
    }

    fn destroy_vm(&self) -> Result<()> {
        ioctl_none(&self.0, ACRN_IOCTL_DESTROY_VM).map(|_| ())
    }

    fn start_vm(&self) -> Result<()> {
        ioctl_none(&self.0, ACRN_IOCTL_START_VM).map(|_| ())
    }

    fn set_vm_config(&self, config: &mut acrn_set_vm_config) -> Result<()> {
        ioctl_with_ptr(&self.0, ACRN_IOCTL_SET_VM_CONFIG, config).map(|_| ())
    }

    fn add_mmio_mapping(&self, mapping: &mut acrn_mmio_mapping) -> Result<()> {
        ioctl_with_ptr(&self.0, ACRN_IOCTL_ADD_MMIO_MAPPING, mapping).map(|_| ())
    }

    fn create_ioreq_client(&self) -> Result<()> {
        ioctl_none(&self.0, ACRN_IOCTL_CREATE_IOREQ_CLIENT).map(|_| ())
    }

    fn attach_ioreq_client(&self) -> Result<()> {
        ioctl_none(&self.0, ACRN_IOCTL_ATTACH_IOREQ_CLIENT).map(|_| ())
    }

    fn notify_request_finish(&self, notify: &mut acrn_ioreq_notify) -> Result<()> {
        ioctl_with_ptr(&self.0, ACRN_IOCTL_NOTIFY_REQUEST_FINISH, notify).map(|_| ())
    }

    fn ioeventfd(&self, ioeventfd: &mut acrn_ioeventfd) -> Result<()> {
        ioctl_with_ptr(&self.0, ACRN_IOCTL_IOEVENTFD, ioeventfd).map(|_| ())
    }

    fn irqfd(&self, irqfd: &mut acrn_irqfd) -> Result<()> {
        ioctl_with_ptr(&self.0, ACRN_IOCTL_IRQFD, irqfd).map(|_| ())
    }

    fn async_ioreqs(&self, batch: &mut acrn_async_ioreqs) -> Result<()> {
        ioctl_with_ptr(&self.0, ACRN_IOCTL_ASYNC_IOREQS, batch).map(|_| ())
    }
}

/// The guest memory pool device itself.
pub struct PoolDevice(Arc<File>);

impl PoolDevice {
    pub fn new(file: File) -> PoolDevice {
        PoolDevice(Arc::new(file))
    }
}

impl Pool for PoolDevice {
    fn alloc(&self, request: &mut guest_memory_alloc_request) -> Result<()> {
        ioctl_with_ptr(&*self.0, GUEST_MEMORY_POOL_IOC_ALLOC, request).map(|_| ())
    }

    fn query(&self, response: &mut guest_memory_query_response) -> Result<()> {
        ioctl_with_ptr(&*self.0, GUEST_MEMORY_POOL_IOC_QUERY, response).map(|_| ())
    }

    fn file(&self) -> Arc<File> {
        self.0.clone()
    }
}
