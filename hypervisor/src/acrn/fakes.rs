// SPDX-License-Identifier: BSD-3-Clause

// Copyright 2026 Open Trust Group. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! OTG: a fake HSM and guest memory pool for unit tests, as upstream's
//! `vhost::net::fakes::FakeNet` and `net_util::fakes::FakeTap` stand in
//! for their devices. `FakeHsm` records every call with its argument and
//! answers what the test scripts: CREATE_VM's answer, a failure of the
//! n-th call of a kind, the requests ATTACH hands out (written into the
//! ioreq page CREATE_VM was given, as the hypervisor and the HSM would)
//! and the doorbell batches ASYNC_IOREQS returns. ATTACH and
//! ASYNC_IOREQS wait, as the HSM's do, until the test scripts something
//! or DESTROY_VM, after which they fail with ENODEV.
//!
//! It refuses what the HSM (drivers/virt/grt/acrn_nbl, hsm.c) refuses:
//! any call but CREATE_VM before CREATE_VM or after DESTROY_VM (EINVAL),
//! non-zero reserved fields in CREATE_VM, NOTIFY and IOEVENTFD (EINVAL),
//! ATTACH before CREATE_IOREQ_CLIENT (ENODEV), a second
//! CREATE_IOREQ_CLIENT (EEXIST) and a second irqfd on an
//! eventfd (EBUSY). ATTACH and ASYNC_IOREQS wait in poll(2), so that a
//! signal ends their wait as it ends the HSM's wait_event_interruptible:
//! ATTACH then returns with nothing new, ASYNC_IOREQS with an empty batch.
//! Like the HSM, it tells eventfds apart by the eventfd,
//! not by the descriptor (`eventfd_id`). Like the HSM's,
//! its ATTACH returns at once while a request it handed out has not been
//! NOTIFYed (`has_pending_request`, ioreq.c).

use std::collections::BTreeMap;
use std::collections::VecDeque;
use std::fs::File;
use std::mem::size_of;
use std::sync::atomic::AtomicU32;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::sync::Condvar;
use std::sync::Mutex;
use std::sync::MutexGuard;
use std::time::Duration;
use std::time::Instant;

use base::AsRawDescriptor;
use base::Error;
use base::Event;
use base::RawDescriptor;
use base::Result;
use base::SafeDescriptor;
use base::SharedMemory;

use super::acrn_sys::*;
use super::Hsm;
use super::Pool;
use crate::acrn_core::ioreq::Slot;
use crate::acrn_core::ioreq::IOREQ_STATE_PROCESSING;
use crate::acrn_core::ioreq::IO_REQUEST_MAX;
use crate::acrn_core::ioreq::SLOT_PROCESSED;
use crate::acrn_core::ioreq::SLOT_SIZE;

/// How long `start_vm` waits for the drainer when asked to
/// (`FakeHsm::start_waits_for_drainer`).
const DRAINER_WAIT: Duration = Duration::from_secs(10);

/// What tells eventfds apart, as the HSM's eventfd_ctx does: the
/// `eventfd-id` /proc/self/fdinfo shows for it (Linux 6.0 and later), the
/// same for every descriptor of one eventfd; the descriptor itself where
/// the kernel shows none.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EventfdId {
    Eventfd(u64),
    Descriptor(i32),
}

pub fn eventfd_id(fd: i32) -> EventfdId {
    std::fs::read_to_string(format!("/proc/self/fdinfo/{fd}"))
        .ok()
        .and_then(|info| {
            info.lines()
                .find_map(|l| l.strip_prefix("eventfd-id:"))
                .and_then(|id| id.trim().parse().ok())
        })
        .map_or(EventfdId::Descriptor(fd), EventfdId::Eventfd)
}

/// The MMIO ranges `vm` took from crosvm's bus (`AcrnVm::set_served_mmio`),
/// for tests of what hands them over; None if none (or no range) were
/// taken.
pub fn served_mmio(vm: &super::AcrnVm) -> Option<Vec<crate::acrn_core::traps::Range>> {
    vm.served.lock().unwrap().ranges().ok().map(<[_]>::to_vec)
}

/// A call the fake HSM got, with the fields of its argument.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Call {
    CreateVm {
        vmid: u16,
        vcpu_num: u16,
        reserved0: u16,
        reserved1: u16,
        ioreq_buf: u64,
    },
    DestroyVm,
    StartVm,
    /// The encoded configuration the call pointed at.
    SetVmConfig(Vec<u8>),
    AddMmioMapping {
        base: u64,
        size: u64,
        trap_type: u8,
    },
    CreateIoreqClient,
    AttachIoreqClient,
    NotifyRequestFinish {
        vmid: u16,
        reserved: u16,
        vcpu: u32,
    },
    Ioeventfd {
        fd: u32,
        // The eventfd `fd` named when the call came in (the HSM matches
        // ioeventfds by eventfd, ioeventfd.c).
        eventfd: EventfdId,
        flags: u32,
        addr: u64,
        len: u32,
        reserved: u32,
        data: u64,
    },
    Irqfd {
        fd: i32,
        flags: u32,
        msi_addr: u64,
        msi_data: u64,
    },
    AsyncIoreqs,
}

/// The kind of a `Call`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum CallKind {
    CreateVm,
    DestroyVm,
    StartVm,
    SetVmConfig,
    AddMmioMapping,
    CreateIoreqClient,
    AttachIoreqClient,
    NotifyRequestFinish,
    Ioeventfd,
    Irqfd,
    AsyncIoreqs,
}

impl Call {
    pub fn kind(&self) -> CallKind {
        match self {
            Call::CreateVm { .. } => CallKind::CreateVm,
            Call::DestroyVm => CallKind::DestroyVm,
            Call::StartVm => CallKind::StartVm,
            Call::SetVmConfig(_) => CallKind::SetVmConfig,
            Call::AddMmioMapping { .. } => CallKind::AddMmioMapping,
            Call::CreateIoreqClient => CallKind::CreateIoreqClient,
            Call::AttachIoreqClient => CallKind::AttachIoreqClient,
            Call::NotifyRequestFinish { .. } => CallKind::NotifyRequestFinish,
            Call::Ioeventfd { .. } => CallKind::Ioeventfd,
            Call::Irqfd { .. } => CallKind::Irqfd,
            Call::AsyncIoreqs => CallKind::AsyncIoreqs,
        }
    }
}

/// What one ATTACH_IOREQ_CLIENT does.
#[derive(Clone, Debug)]
pub enum Attach {
    /// Puts each request into its slot of the ioreq page, then marks the
    /// slot PROCESSING (release), as the HSM hands a request to the default
    /// client, and returns.
    Hand(Vec<(usize, Slot)>),
    /// Fails with this errno.
    Fail(i32),
}

#[derive(Default)]
struct State {
    calls: Vec<Call>,
    counts: BTreeMap<CallKind, usize>,
    // (kind, n, errno): the n-th call (from 0) of the kind fails.
    failures: Vec<(CallKind, usize, i32)>,
    // CREATE_VM's answer: (vmid, vcpu_num).
    create_answer: Option<(u16, u16)>,
    ioreq_page: u64,
    scripted_attaches: VecDeque<Attach>,
    scripted_batches: VecDeque<std::result::Result<acrn_async_ioreqs, i32>>,
    // CREATE_VM succeeded and DESTROY_VM has not been called.
    vm_exists: bool,
    destroyed: bool,
    ioreq_client_exists: bool,
    // Slots handed out and not yet NOTIFYed (the HSM's ioreqs_map).
    pending_slots: u16,
    // The eventfds (`eventfd_id`) with an irqfd assigned.
    irqfds: Vec<EventfdId>,
    start_waits_for_drainer: bool,
    // Run when CREATE_IOREQ_CLIENT comes in, before it is answered.
    on_create_client: Option<Arc<dyn Fn() + Send + Sync>>,
    // Run when DESTROY_VM comes in, before it is answered.
    on_destroy_vm: Option<Arc<dyn Fn() + Send + Sync>>,
    // The eventfds of the calls waiting in poll, by waiter id.
    waiters: Vec<(u64, Event)>,
    next_waiter: u64,
}

impl State {
    fn count(&self, kind: CallKind) -> usize {
        self.counts.get(&kind).copied().unwrap_or(0)
    }

    // START_VM is to wait while the drainer has not yet asked for a batch.
    fn start_blocked_on_drainer(&self) -> bool {
        self.start_waits_for_drainer && self.count(CallKind::AsyncIoreqs) == 0
    }

    // What ATTACH answers now, if anything: the next scripted answer
    // (handing its requests out first), else at once while a handed
    // request is not yet NOTIFYed, as the HSM's has_pending_request.
    fn next_attach_answer(&mut self) -> Option<Result<()>> {
        match self.scripted_attaches.pop_front() {
            Some(Attach::Hand(slots)) => {
                self.hand_out(&slots);
                Some(Ok(()))
            }
            Some(Attach::Fail(errno)) => Some(Err(Error::new(errno))),
            None if self.pending_slots != 0 => Some(Ok(())),
            None => None,
        }
    }

    // What ASYNC_IOREQS answers now, if anything: the next scripted
    // batch or errno.
    fn next_batch(&mut self) -> Option<Result<acrn_async_ioreqs>> {
        let scripted = self.scripted_batches.pop_front()?;
        Some(scripted.map_err(Error::new))
    }

    // Writes each request into its slot of the ioreq page, then marks the
    // slot PROCESSING, as the HSM hands a request to the default client.
    fn hand_out(&mut self, slots: &[(usize, Slot)]) {
        for (slot, request) in slots {
            assert!(*slot < IO_REQUEST_MAX);
            self.pending_slots |= 1 << slot;
            let slot_address = self.ioreq_page as usize + slot * SLOT_SIZE;
            write_request(slot_address, request);
            mark_processing(slot_address);
        }
    }
}

// The `processed` field of a slot, which `mark_processing` stores last.
const PROCESSED_FIELD: std::ops::Range<usize> = SLOT_PROCESSED..SLOT_PROCESSED + size_of::<u32>();

// Writes `request` into the slot at `slot_address`, all but its
// `processed` field.
fn write_request(slot_address: usize, request: &Slot) {
    for (offset, byte) in request.iter().enumerate() {
        if PROCESSED_FIELD.contains(&offset) {
            continue;
        }
        // SAFETY: the ioreq page CREATE_VM was handed lives as long as the
        // VM's Shared, which the thread calling ATTACH holds; `offset` lies
        // within the slot, the slot within the page.
        unsafe { std::ptr::write_volatile((slot_address + offset) as *mut u8, *byte) };
    }
}

// Marks the slot at `slot_address` PROCESSING (release): its request is
// complete in the page before.
fn mark_processing(slot_address: usize) {
    // SAFETY: as in `write_request`; `processed` is a naturally aligned
    // u32.
    let processed = unsafe { &*((slot_address + SLOT_PROCESSED) as *const AtomicU32) };
    processed.store(IOREQ_STATE_PROCESSING, Ordering::Release);
}

// A blocking call's wait: an eventfd `wake` signals, polled.
struct Waiter {
    id: u64,
    event: Event,
}

#[derive(Default)]
struct Shared {
    state: Mutex<State>,
    // Signalled on every change of `state`.
    state_changed: Condvar,
}

/// A fake `/dev/acrn_hsm`. Its clones (`try_clone_hsm`) share its state.
pub struct FakeHsm {
    shared: Arc<Shared>,
    // A descriptor to hand out as the device's.
    descriptor: Event,
}

impl FakeHsm {
    pub fn new() -> FakeHsm {
        FakeHsm {
            shared: Arc::new(Shared::default()),
            descriptor: Event::new().expect("an eventfd"),
        }
    }

    /// Another handle on the same fake, for the test to keep.
    pub fn handle(&self) -> FakeHsm {
        FakeHsm {
            shared: self.shared.clone(),
            descriptor: self.descriptor.try_clone().expect("an eventfd"),
        }
    }

    /// Every call so far, in order.
    pub fn calls(&self) -> Vec<Call> {
        self.shared.state.lock().unwrap().calls.clone()
    }

    /// The kinds of every call so far, in order.
    pub fn kinds(&self) -> Vec<CallKind> {
        self.calls().iter().map(Call::kind).collect()
    }

    /// How many calls of `kind` there were.
    pub fn count(&self, kind: CallKind) -> usize {
        self.shared.state.lock().unwrap().count(kind)
    }

    /// CREATE_VM answers `vmid` and `vcpu_num` (by default it leaves the
    /// request's).
    pub fn answer_create_vm(&self, vmid: u16, vcpu_num: u16) {
        self.shared.state.lock().unwrap().create_answer = Some((vmid, vcpu_num));
    }

    /// The `n`-th call (from 0) of `kind` fails with `errno`.
    pub fn fail(&self, kind: CallKind, n: usize, errno: i32) {
        self.shared
            .state
            .lock()
            .unwrap()
            .failures
            .push((kind, n, errno));
    }

    /// Queues what a later ATTACH_IOREQ_CLIENT does.
    pub fn push_attach(&self, attach: Attach) {
        let mut state = self.shared.state.lock().unwrap();
        state.scripted_attaches.push_back(attach);
        self.wake(&state);
    }

    /// Queues what a later ASYNC_IOREQS answers: a batch or an errno.
    pub fn push_batch(&self, batch: std::result::Result<acrn_async_ioreqs, i32>) {
        let mut state = self.shared.state.lock().unwrap();
        state.scripted_batches.push_back(batch);
        self.wake(&state);
    }

    /// START_VM waits (up to DRAINER_WAIT) until ASYNC_IOREQS was called,
    /// and fails with ETIMEDOUT if it was not: the drainer must run by
    /// then.
    pub fn start_waits_for_drainer(&self) {
        self.shared.state.lock().unwrap().start_waits_for_drainer = true;
    }

    /// Runs `hook` when CREATE_IOREQ_CLIENT comes in, before it is
    /// answered (without the fake's lock held).
    pub fn on_create_client(&self, hook: impl Fn() + Send + Sync + 'static) {
        self.shared.state.lock().unwrap().on_create_client = Some(Arc::new(hook));
    }

    /// Runs `hook` when DESTROY_VM comes in, before it is answered
    /// (without the fake's lock held).
    pub fn on_destroy_vm(&self, hook: impl Fn() + Send + Sync + 'static) {
        self.shared.state.lock().unwrap().on_destroy_vm = Some(Arc::new(hook));
    }

    /// Waits up to `timeout` until there were `n` calls of `kind`.
    pub fn wait_for(&self, kind: CallKind, n: usize, timeout: Duration) -> bool {
        self.wait_until(Instant::now() + timeout, |state| state.count(kind) >= n)
    }

    // Waits until `done` holds or `deadline` passes; false if it passed.
    fn wait_until(&self, deadline: Instant, done: impl Fn(&State) -> bool) -> bool {
        let mut state = self.shared.state.lock().unwrap();
        while !done(&state) {
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            state = self
                .shared
                .state_changed
                .wait_timeout(state, deadline - now)
                .unwrap()
                .0;
        }
        true
    }

    // Wakes whoever waits for the state to change.
    fn wake(&self, state: &State) {
        self.shared.state_changed.notify_all();
        for (_, event) in &state.waiters {
            let _ = event.signal();
        }
    }

    fn waiter(&self, state: &mut State) -> Result<Waiter> {
        let event = Event::new()?;
        let id = state.next_waiter;
        state.next_waiter += 1;
        state.waiters.push((id, event.try_clone()?));
        Ok(Waiter { id, event })
    }

    fn unwait(state: &mut State, waiter: &Waiter) {
        state.waiters.retain(|(id, _)| *id != waiter.id);
    }

    // Waits for `wake` or a signal, without the lock; true if a signal
    // ended the wait. poll(2) is never restarted after a signal handler
    // (signal(7)), so it returns EINTR whatever the handler's flags.
    fn wait<'a>(
        &'a self,
        state: MutexGuard<'a, State>,
        waiter: &Waiter,
    ) -> (MutexGuard<'a, State>, bool) {
        drop(state);
        let mut pfd = libc::pollfd {
            fd: waiter.event.as_raw_descriptor(),
            events: libc::POLLIN,
            revents: 0,
        };
        // SAFETY: one valid pollfd, for the call.
        let ret = unsafe { libc::poll(&mut pfd, 1, -1) };
        let interrupted = ret < 0 && Error::last().errno() == libc::EINTR;
        if ret > 0 {
            let _ = waiter.event.wait();
        }
        (self.shared.state.lock().unwrap(), interrupted)
    }

    // Waits until `answer` gives an answer (Some), a signal ends the wait
    // (None; the HSM's waits are interruptible) or the VM is destroyed
    // (ENODEV), whichever comes first.
    fn wait_for_answer<'a, T>(
        &'a self,
        mut state: MutexGuard<'a, State>,
        mut answer: impl FnMut(&mut State) -> Option<Result<T>>,
    ) -> Result<Option<T>> {
        let waiter = self.waiter(&mut state)?;
        let ret = loop {
            if state.destroyed {
                break Err(Error::new(libc::ENODEV));
            }
            if let Some(answered) = answer(&mut state) {
                break answered.map(Some);
            }
            let interrupted;
            (state, interrupted) = self.wait(state, &waiter);
            if interrupted && !state.destroyed {
                break Ok(None);
            }
        };
        FakeHsm::unwait(&mut state, &waiter);
        ret
    }

    // Records `call`, then fails it if the HSM would (no VM) or the test
    // asked for that.
    fn record_call(&self, call: Call) -> Result<()> {
        let kind = call.kind();
        let mut state = self.shared.state.lock().unwrap();
        state.calls.push(call);
        let earlier_calls = state.count(kind);
        state.counts.insert(kind, earlier_calls + 1);
        self.wake(&state);
        if !state.vm_exists && kind != CallKind::CreateVm {
            return Err(Error::new(libc::EINVAL));
        }
        let scripted_failure = state
            .failures
            .iter()
            .find(|(failing_kind, n, _)| *failing_kind == kind && *n == earlier_calls);
        match scripted_failure {
            Some(&(_, _, errno)) => Err(Error::new(errno)),
            None => Ok(()),
        }
    }
}

impl Default for FakeHsm {
    fn default() -> Self {
        FakeHsm::new()
    }
}

impl AsRawDescriptor for FakeHsm {
    fn as_raw_descriptor(&self) -> RawDescriptor {
        self.descriptor.as_raw_descriptor()
    }
}

impl Hsm for FakeHsm {
    fn try_clone_hsm(&self) -> Result<Box<dyn Hsm>> {
        Ok(Box::new(FakeHsm {
            shared: self.shared.clone(),
            descriptor: self.descriptor.try_clone()?,
        }))
    }

    fn create_vm(&self, create: &mut acrn_vm_creation) -> Result<()> {
        self.record_call(Call::CreateVm {
            vmid: create.vmid,
            vcpu_num: create.vcpu_num,
            reserved0: create.reserved0,
            reserved1: create.reserved1,
            ioreq_buf: create.ioreq_buf,
        })?;
        if (create.reserved0 | create.reserved1) != 0 {
            return Err(Error::new(libc::EINVAL));
        }
        let mut state = self.shared.state.lock().unwrap();
        state.vm_exists = true;
        state.ioreq_page = create.ioreq_buf;
        if let Some((vmid, vcpu_num)) = state.create_answer {
            create.vmid = vmid;
            create.vcpu_num = vcpu_num;
        }
        Ok(())
    }

    fn destroy_vm(&self) -> Result<()> {
        let hook = self.shared.state.lock().unwrap().on_destroy_vm.clone();
        if let Some(hook) = hook {
            hook();
        }
        self.record_call(Call::DestroyVm)?;
        let mut state = self.shared.state.lock().unwrap();
        state.vm_exists = false;
        state.destroyed = true;
        self.wake(&state);
        Ok(())
    }

    fn start_vm(&self) -> Result<()> {
        self.record_call(Call::StartVm)?;
        let deadline = Instant::now() + DRAINER_WAIT;
        if !self.wait_until(deadline, |state| !state.start_blocked_on_drainer()) {
            return Err(Error::new(libc::ETIMEDOUT));
        }
        Ok(())
    }

    fn set_vm_config(&self, config: &mut acrn_set_vm_config) -> Result<()> {
        // SAFETY: the caller's buffer of `size` bytes lives for the call.
        let data =
            unsafe { std::slice::from_raw_parts(config.data as *const u8, config.size as usize) };
        self.record_call(Call::SetVmConfig(data.to_vec()))
    }

    fn add_mmio_mapping(&self, mapping: &mut acrn_mmio_mapping) -> Result<()> {
        self.record_call(Call::AddMmioMapping {
            base: mapping.base,
            size: mapping.size,
            trap_type: mapping.trap_type,
        })
    }

    fn create_ioreq_client(&self) -> Result<()> {
        let hook = self.shared.state.lock().unwrap().on_create_client.clone();
        if let Some(hook) = hook {
            hook();
        }
        self.record_call(Call::CreateIoreqClient)?;
        let mut state = self.shared.state.lock().unwrap();
        if state.ioreq_client_exists {
            return Err(Error::new(libc::EEXIST));
        }
        state.ioreq_client_exists = true;
        Ok(())
    }

    fn attach_ioreq_client(&self) -> Result<()> {
        self.record_call(Call::AttachIoreqClient)?;
        let state = self.shared.state.lock().unwrap();
        if !state.ioreq_client_exists {
            return Err(Error::new(libc::ENODEV));
        }
        // A signal ends the wait with nothing new, as the HSM answers it.
        self.wait_for_answer(state, State::next_attach_answer)?;
        Ok(())
    }

    fn notify_request_finish(&self, notify: &mut acrn_ioreq_notify) -> Result<()> {
        self.record_call(Call::NotifyRequestFinish {
            vmid: notify.vmid,
            reserved: notify.reserved,
            vcpu: notify.vcpu,
        })?;
        if notify.reserved != 0 {
            return Err(Error::new(libc::EINVAL));
        }
        // The HSM takes the slot from the low 16 bits.
        let slot = notify.vcpu as u16;
        let mut state = self.shared.state.lock().unwrap();
        if (slot as usize) < IO_REQUEST_MAX {
            state.pending_slots &= !(1 << slot);
        }
        self.wake(&state);
        Ok(())
    }

    fn ioeventfd(&self, ioeventfd: &mut acrn_ioeventfd) -> Result<()> {
        self.record_call(Call::Ioeventfd {
            fd: ioeventfd.fd,
            eventfd: eventfd_id(ioeventfd.fd as i32),
            flags: ioeventfd.flags,
            addr: ioeventfd.addr,
            len: ioeventfd.len,
            reserved: ioeventfd.reserved,
            data: ioeventfd.data,
        })?;
        if ioeventfd.reserved != 0 {
            return Err(Error::new(libc::EINVAL));
        }
        Ok(())
    }

    fn irqfd(&self, irqfd: &mut acrn_irqfd) -> Result<()> {
        self.record_call(Call::Irqfd {
            fd: irqfd.fd,
            flags: irqfd.flags,
            msi_addr: irqfd.msi.msi_addr,
            msi_data: irqfd.msi.msi_data,
        })?;
        let id = eventfd_id(irqfd.fd);
        let mut state = self.shared.state.lock().unwrap();
        if irqfd.flags & ACRN_IRQFD_FLAG_DEASSIGN != 0 {
            state.irqfds.retain(|i| *i != id);
        } else if state.irqfds.contains(&id) {
            return Err(Error::new(libc::EBUSY));
        } else {
            state.irqfds.push(id);
        }
        Ok(())
    }

    fn async_ioreqs(&self, batch: &mut acrn_async_ioreqs) -> Result<()> {
        self.record_call(Call::AsyncIoreqs)?;
        let state = self.shared.state.lock().unwrap();
        match self.wait_for_answer(state, State::next_batch)? {
            Some(answered) => *batch = answered,
            // An empty batch, as the HSM answers a signal.
            None => batch.count = 0,
        }
        Ok(())
    }
}

/// A call the fake pool got.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PoolCall {
    Alloc { vmid: u16, size: usize },
    Query,
}

/// A fake `/dev/guest_memory_pool`: its memory is a memfd of `size` bytes,
/// at host-physical address `base`.
pub struct FakePool {
    base: u64,
    size: usize,
    file: Arc<File>,
    calls: Mutex<Vec<PoolCall>>,
}

impl FakePool {
    pub fn new(base: u64, size: usize) -> FakePool {
        let shm = SharedMemory::new("acrn-fake-pool", size as u64).expect("a memfd");
        FakePool {
            base,
            size,
            file: Arc::new(File::from(SafeDescriptor::from(shm))),
            calls: Mutex::new(Vec::new()),
        }
    }

    pub fn calls(&self) -> Vec<PoolCall> {
        self.calls.lock().unwrap().clone()
    }
}

impl Pool for FakePool {
    fn alloc(&self, request: &mut guest_memory_alloc_request) -> Result<()> {
        self.calls.lock().unwrap().push(PoolCall::Alloc {
            vmid: request.vmid,
            size: request.size,
        });
        Ok(())
    }

    fn query(&self, response: &mut guest_memory_query_response) -> Result<()> {
        self.calls.lock().unwrap().push(PoolCall::Query);
        response.base = self.base;
        response.size = self.size;
        Ok(())
    }

    fn file(&self) -> Arc<File> {
        self.file.clone()
    }
}
