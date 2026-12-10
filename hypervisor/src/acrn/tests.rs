// SPDX-License-Identifier: BSD-3-Clause

// Copyright 2026 Open Trust Group. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! OTG: the backend's HSM interactions against a fake HSM (`super::fakes`),
//! one test per property of design/acrn-spec-draft.md whose check is
//! "unit (fake HSM, via the HSM trait)", named after it. Expected values
//! come from the spec's text, not from the backend's helpers.

use std::sync::atomic::AtomicBool;
use std::sync::atomic::Ordering;
use std::sync::mpsc;
use std::sync::Arc;
use std::sync::Mutex;
use std::thread;
use std::time::Duration;

use base::AsRawDescriptor;
use base::Event;
use base::FromRawDescriptor;
use cros_fdt::Fdt;
use libc::EINTR;
use libc::EIO;
use libc::ENODEV;
use vm_memory::GuestAddress;
use vm_memory::GuestMemory;
use vm_memory::MemoryRegionOptions;

use super::acrn_sys::*;
use super::fakes::eventfd_id;
use super::fakes::Attach;
use super::fakes::Call;
use super::fakes::CallKind;
use super::fakes::EventfdId;
use super::fakes::FakeHsm;
use super::fakes::FakePool;
use super::fakes::PoolCall;
use super::Acrn;
use super::AcrnVm;
use super::AsyncWriter;
use super::BellPage;
use super::Hsm;
use crate::acrn_core::ioreq::Slot;
use crate::acrn_core::traps::Range;
use crate::acrn_core::vgic;
use crate::Datamatch;
use crate::Hypervisor;
use crate::IoEventAddress;
use crate::IoOperation;
use crate::PciBar;
use crate::Vcpu;
use crate::VcpuExit;
use crate::Vm;

const MIB: u64 = 0x10_0000;
const RAM_BASE: u64 = 0x8000_0000;
const RAM_SIZE: u64 = 4 * MIB;
// Where arch puts the devicetree: inside RAM, with nebula's two-page
// window inside RAM too (E10.1).
const FDT_ADDR: u64 = RAM_BASE + RAM_SIZE - 2 * MIB;
const ENTRY: u64 = RAM_BASE + 0x20_0000;
const VMID: u16 = 2;
const PAGE: u64 = 0x1000;
// The UART crosvm puts at the address of a PC's COM1.
const UART: u64 = 0x3f8;
// How long a test waits for something that must happen.
const PATIENCE: Duration = Duration::from_secs(10);
// How long a test watches for something that must not happen: a thread
// that spins, or a run() that returns without a request.
const QUIET_TIME: Duration = Duration::from_millis(200);
const NO_RETURN_TIME: Duration = Duration::from_millis(300);

fn ram() -> GuestMemory {
    GuestMemory::new(&[(GuestAddress(RAM_BASE), RAM_SIZE)]).unwrap()
}

fn vm_on(fake: &FakeHsm, num_vcpus: usize) -> AcrnVm {
    let hyp = Acrn::with_hsm(Box::new(fake.handle()));
    AcrnVm::new(&hyp, VMID, num_vcpus, ram()).unwrap()
}

type Writes = Arc<Mutex<Vec<(u64, Vec<u8>)>>>;

// A bus for the drainer that records what it is given.
fn recording_writer() -> (AsyncWriter, Writes) {
    let writes = Writes::default();
    let log = writes.clone();
    let writer: AsyncWriter = Box::new(move |addr, data| {
        log.lock().unwrap().push((addr, data.to_vec()));
        true
    });
    (writer, writes)
}

// A VM whose ioreq client, demultiplexer and drainer run.
fn started(fake: &FakeHsm, num_vcpus: usize) -> AcrnVm {
    let vm = vm_on(fake, num_vcpus);
    vm.set_async_writer(recording_writer().0);
    vm.start().unwrap();
    vm
}

// A slot's layout, by hand from uapi/acrn.h rather than from the
// constants under test: type at 0, status at 8; the mmio request at 64:
// direction, reserved, address, size, value.
const SLOT_BYTES: usize = 256;
const TYPE_BYTES: std::ops::Range<usize> = 0..4;
const STATUS_BYTES: std::ops::Range<usize> = 8..12;
const DIRECTION_BYTES: std::ops::Range<usize> = 64..68;
const ADDRESS_BYTES: std::ops::Range<usize> = 72..80;
const SIZE_BYTES: std::ops::Range<usize> = 80..88;
const VALUE_BYTES: std::ops::Range<usize> = 88..96;
const TYPE_MMIO: u32 = 1;
const DIR_READ: u32 = 0;
const DIR_WRITE: u32 = 1;

// An MMIO request as nebula writes one into a slot.
fn mmio_slot(direction: u32, address: u64, size: u64, value: u64) -> Slot {
    let mut slot = [0u8; SLOT_BYTES];
    slot[TYPE_BYTES].copy_from_slice(&TYPE_MMIO.to_le_bytes());
    slot[DIRECTION_BYTES].copy_from_slice(&direction.to_le_bytes());
    slot[ADDRESS_BYTES].copy_from_slice(&address.to_le_bytes());
    slot[SIZE_BYTES].copy_from_slice(&size.to_le_bytes());
    slot[VALUE_BYTES].copy_from_slice(&value.to_le_bytes());
    slot
}

fn run_in_thread(vcpu: Arc<super::AcrnVcpu>) -> mpsc::Receiver<base::Result<VcpuExit>> {
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        let _ = tx.send(vcpu.run());
    });
    rx
}

// run(), which must return within PATIENCE.
fn run_within(vcpu: &Arc<super::AcrnVcpu>) -> base::Result<VcpuExit> {
    run_in_thread(vcpu.clone())
        .recv_timeout(PATIENCE)
        .expect("run() did not return")
}

// E4.6: ATTACH: EINTR -> retry; any other error (ENODEV = client destroyed)
// -> stop, and every run() returns Shutdown within a bounded time; no
// thread waits forever.
#[test]
fn e4_6_attach_retries_eintr_and_stops_every_vcpu_on_other_errors() {
    let num_vcpus = 3;
    for errno in [ENODEV, EIO] {
        let fake = FakeHsm::new();
        fake.push_attach(Attach::Fail(EINTR));
        fake.push_attach(Attach::Fail(EINTR));
        fake.push_attach(Attach::Fail(errno));
        let vm = started(&fake, num_vcpus);
        let waits: Vec<_> = (0..num_vcpus)
            .map(|id| run_in_thread(Arc::new(vm.create_acrn_vcpu(id).unwrap())))
            .collect();
        for (id, rx) in waits.iter().enumerate() {
            let exit = rx
                .recv_timeout(PATIENCE)
                .unwrap_or_else(|_| panic!("vcpu {id} still waits (errno {errno})"));
            assert!(
                matches!(exit, Ok(VcpuExit::Shutdown(Ok(())))),
                "vcpu {id}: {exit:?}"
            );
        }
        // Both EINTRs retried, then nothing more: the thread is gone.
        let attaches = 3;
        assert!(fake.wait_for(CallKind::AttachIoreqClient, attaches, PATIENCE));
        thread::sleep(QUIET_TIME);
        assert_eq!(
            fake.count(CallKind::AttachIoreqClient),
            attaches,
            "errno {errno}"
        );
        // A vCPU asked again is told the same at once.
        let again = run_in_thread(Arc::new(vm.create_acrn_vcpu(1).unwrap()));
        assert!(matches!(
            again.recv_timeout(PATIENCE),
            Ok(Ok(VcpuExit::Shutdown(Ok(()))))
        ));
    }
}

// E4.8: run() returns Mmio once per hand-out of its own slot id, and
// Err(EINTR) when immediate exit is set (KVM semantics).
//
// Immediate exit set before run(): EINTR, without waiting.
#[test]
fn e4_8_run_returns_eintr_without_waiting_when_immediate_exit_is_set() {
    let fake = FakeHsm::new();
    let vm = started(&fake, 1);
    let vcpu = Arc::new(vm.create_acrn_vcpu(0).unwrap());
    vcpu.set_immediate_exit(true);
    assert_eq!(run_within(&vcpu).unwrap_err().errno(), EINTR);
}

// Hands `vcpu`'s slot a one-byte write of `value` at `address`.
fn hand_write(fake: &FakeHsm, vcpu: usize, address: u64, value: u64) {
    let request = mmio_slot(DIR_WRITE, address, 1, value);
    fake.push_attach(Attach::Hand(vec![(vcpu, request)]));
}

// Serves `vcpu`'s handed request; returns the writes it made.
fn serve_writes(vcpu: &super::AcrnVcpu) -> Vec<(u64, Vec<u8>)> {
    let mut writes = Vec::new();
    vcpu.handle_mmio(&mut |p| {
        if let IoOperation::Write(data) = p.operation {
            writes.push((p.address, data.to_vec()));
        }
        Ok(())
    })
    .unwrap();
    writes
}

// The NOTIFY_REQUEST_FINISH calls so far.
fn notify_calls(fake: &FakeHsm) -> Vec<Call> {
    fake.calls()
        .into_iter()
        .filter(|c| c.kind() == CallKind::NotifyRequestFinish)
        .collect()
}

// A run() of `vcpu`, which has nothing handed, waits until an immediate
// exit, and then returns EINTR.
fn assert_waits_until_immediate_exit(vcpu: Arc<super::AcrnVcpu>) {
    let handle = vcpu.signal_handle();
    let exit = run_in_thread(vcpu);
    thread::sleep(NO_RETURN_TIME);
    assert!(exit.try_recv().is_err(), "run() returned without a request");
    handle.signal_immediate_exit();
    let result = exit.recv_timeout(PATIENCE).unwrap();
    assert_eq!(result.unwrap_err().errno(), EINTR);
}

// Each hand-out to vCPU 1 makes one Mmio exit, one NOTIFY naming the
// HSM's vmid, and nothing more: no fourth Mmio for vCPU 1, none ever for
// vCPU 0.
#[test]
fn e4_8_run_returns_mmio_once_per_hand_out_of_its_own_slot() {
    let fake = FakeHsm::new();
    // A vmid of the HSM's choosing, which NOTIFY must name (E5.6).
    let hsm_vmid = 9;
    fake.answer_create_vm(hsm_vmid, 2);
    let vm = started(&fake, 2);
    let idle_vcpu = Arc::new(vm.create_acrn_vcpu(0).unwrap());
    let served_vcpu_id = 1;
    let served_vcpu = Arc::new(vm.create_acrn_vcpu(served_vcpu_id).unwrap());

    // The HSM's ATTACH also returns with nothing new (a signal ends its
    // wait, ioreq.c acrn_ioreq_client_wait): nothing is handed.
    fake.push_attach(Attach::Hand(vec![]));

    let rounds = 3;
    for round in 0..rounds {
        let address = UART + round;
        hand_write(&fake, served_vcpu_id, address, round);
        assert!(
            matches!(run_within(&served_vcpu), Ok(VcpuExit::Mmio)),
            "round {round}"
        );
        // While the request is in flight the HSM's ATTACH keeps returning
        // at once; it is not handed again, to anyone, and the
        // demultiplexer does not spin.
        let attaches = fake.count(CallKind::AttachIoreqClient);
        thread::sleep(QUIET_TIME);
        let attaches_while_in_flight = fake.count(CallKind::AttachIoreqClient) - attaches;
        assert!(attaches_while_in_flight <= 2);
        assert_eq!(vm.shared.state.lock().unwrap().ready, [false, false]);
        assert_eq!(serve_writes(&served_vcpu), [(address, vec![round as u8])]);
    }
    let notify = Call::NotifyRequestFinish {
        vmid: hsm_vmid,
        reserved: 0,
        vcpu: served_vcpu_id as u32,
    };
    assert_eq!(notify_calls(&fake), vec![notify; rounds as usize]);

    // A waiting run() ends only by an immediate exit, with EINTR.
    assert_waits_until_immediate_exit(idle_vcpu);
    assert_waits_until_immediate_exit(served_vcpu);
}

// The vGIC of E14.8, by hand: the GICD's 64 KiB end at 1 GiB, a GICR
// frame of 128 KiB per vCPU below it.
const GICD_END: u64 = 0x4000_0000;
const GICD_SIZE: u64 = 0x1_0000;
const GICR_FRAME_SIZE: u64 = 0x2_0000;

// A devicetree with crosvm's GICv3 node for `num_vcpus` vCPUs, no ITS.
fn gic_tree(num_vcpus: usize) -> Vec<u8> {
    let gicd = vgic::GICD_BASE;
    let gicr_size = vgic::GICR_STRIDE * num_vcpus as u64;
    let mut fdt = Fdt::new(&[]);
    let root = fdt.root_mut();
    root.set_prop("#address-cells", 2u32).unwrap();
    root.set_prop("#size-cells", 2u32).unwrap();
    let intc = root.subnode_mut("intc").unwrap();
    intc.set_prop("compatible", "arm,gic-v3").unwrap();
    intc.set_prop("interrupt-controller", ()).unwrap();
    intc.set_prop("reg", &[gicd, GICD_SIZE, gicd - gicr_size, gicr_size])
        .unwrap();
    fdt.finish().unwrap()
}

// The bus of a VM with no virtio-pci device: a UART, the RTC and the
// watchdog, the PCI CAM.
fn plain_bus() -> Vec<Range> {
    [
        (0x3f8, 8),
        (0x2000, 0x1000),
        (0x3000, 0x1000),
        (0x1_0000, 0x100_0000),
    ]
    .into_iter()
    .map(|(base, size)| Range { base, size })
    .collect()
}

// Two virtio-pci devices' BAR 0, at the addresses crosvm's allocator gives
// the first two (the UOS's lspci on nebula: 0x2000000 and 0x2008000).
const BAR_A: u64 = 0x200_0000;
const BAR_B: u64 = 0x200_8000;
const VIRTIO_PCI_BAR0_SIZE: u64 = 0x8000;
// The PCI IDs of virtio-pci devices (virtio 1.2, 4.1.2.1), written out
// here rather than taken from the code under test: the vendor, and the
// modern device IDs of a console and a block device.
const VIRTIO_VENDOR: u16 = 0x1af4;
const VIRTIO_CONSOLE: u16 = 0x1043;
const VIRTIO_BLOCK: u16 = 0x1042;
// crosvm's notification region in BAR 0 (virtio_pci_device.rs
// NOTIFICATION_BAR_OFFSET), by hand.
const NOTIFICATION_OFFSET: u64 = 0x3000;
const NOTIFY_A: u64 = BAR_A + NOTIFICATION_OFFSET;
const NOTIFY_B: u64 = BAR_B + NOTIFICATION_OFFSET;
// The size of a notify register (virtio_pci_device.rs
// NOTIFY_OFF_MULTIPLIER): the HSM ioeventfd's length, and the step from one
// queue's register to the next.
const NOTIFY_REGISTER: u64 = 4;
// ADD_MMIO_MAPPING trap types: machina::TrapType::kMmioSync, kMmioBell.
const TRAP_SYNC: u8 = 0;
const TRAP_BELL: u8 = 1;

fn virtio_pci_bars() -> Vec<Range> {
    [BAR_A, BAR_B]
        .into_iter()
        .map(|base| Range {
            base,
            size: VIRTIO_PCI_BAR0_SIZE,
        })
        .collect()
}

// BAR 0 of a virtio-pci device of `device_id` at `bar0`, as the PCI layer
// reports it (arch::generate_pci_root).
fn virtio_bar0(device_id: u16, bar0: Range) -> PciBar {
    PciBar {
        vendor_id: VIRTIO_VENDOR,
        device_id,
        index: 0,
        address: bar0.base,
        size: bar0.size,
    }
}

// `plain_bus` and the two virtio-pci devices' BAR 0.
fn virtio_bus() -> Vec<Range> {
    let mut bus = plain_bus();
    bus.extend(virtio_pci_bars());
    bus
}

// A VM ready for configure_and_start: vGIC placed, the bus's ranges
// taken (`served`), the BAR 0 of each virtio-pci device on it
// (`virtio_bars`), a drainer bus, the devicetree in RAM.
fn configured_on(
    fake: &FakeHsm,
    num_vcpus: usize,
    served: Vec<Range>,
    virtio_bars: Vec<Range>,
) -> AcrnVm {
    let vm = vm_on(fake, num_vcpus);
    vm.set_vgic(vgic::place(num_vcpus, false).unwrap());
    vm.set_served_mmio(0, served).unwrap();
    for bar0 in virtio_bars {
        vm.add_pci_bar(virtio_bar0(VIRTIO_CONSOLE, bar0)).unwrap();
    }
    vm.set_async_writer(recording_writer().0);
    vm.guest_mem
        .write_all_at_addr(&gic_tree(num_vcpus), GuestAddress(FDT_ADDR))
        .unwrap();
    vm
}

fn configured(fake: &FakeHsm, num_vcpus: usize) -> AcrnVm {
    configured_on(fake, num_vcpus, plain_bus(), Vec::new())
}

fn configured_with_virtio(fake: &FakeHsm, num_vcpus: usize) -> AcrnVm {
    configured_on(fake, num_vcpus, virtio_bus(), virtio_pci_bars())
}

fn trap_call(base: u64, size: u64, trap_type: u8) -> Call {
    Call::AddMmioMapping {
        base,
        size,
        trap_type,
    }
}

// The traps of `configured`, by hand: the UART's page, the RTC and
// watchdog pages (adjacent: one), the CAM; all synchronous.
fn configured_traps() -> Vec<Call> {
    vec![
        trap_call(0x0, PAGE, TRAP_SYNC),
        trap_call(0x2000, 2 * PAGE, TRAP_SYNC),
        trap_call(0x1_0000, 0x100_0000, TRAP_SYNC),
    ]
}

// The traps of `configured_with_virtio`, worked out by hand from spec
// E6.4 and E9 (literals, not the code's cut arithmetic): those of
// `configured`, then each BAR 0 synchronous but for its notification
// page (BAR_A's tail and BAR_B's head touch: one trap), then the bells.
fn configured_with_virtio_traps() -> Vec<Call> {
    // BAR_A up to its notification page.
    const LOW_TRAP: (u64, u64) = (0x200_0000, 0x3000);
    // Past BAR_A's notification page up to BAR_B's: 0x4000 + 0x3000.
    const MIDDLE_TRAP: (u64, u64) = (0x200_4000, 0x7000);
    // Past BAR_B's notification page to BAR_B's end.
    const HIGH_TRAP: (u64, u64) = (0x200_c000, 0x4000);
    // The two notification pages, BAR + 0x3000.
    const BELL_TRAPS: [(u64, u64); 2] = [(0x200_3000, 0x1000), (0x200_b000, 0x1000)];
    let mut traps = configured_traps();
    for (base, len) in [LOW_TRAP, MIDDLE_TRAP, HIGH_TRAP] {
        traps.push(trap_call(base, len, TRAP_SYNC));
    }
    for (base, len) in BELL_TRAPS {
        traps.push(trap_call(base, len, TRAP_BELL));
    }
    traps
}

// configure_and_start with the entry point and devicetree of every test,
// and no cache to clean.
fn start_configured(vm: &AcrnVm) -> anyhow::Result<()> {
    vm.configure_and_start(GuestAddress(ENTRY), GuestAddress(FDT_ADDR), &|_, _| {})
}

// The ADD_MMIO_MAPPING calls so far.
fn trap_calls(fake: &FakeHsm) -> Vec<Call> {
    fake.calls()
        .into_iter()
        .filter(|c| c.kind() == CallKind::AddMmioMapping)
        .collect()
}

// The calls up to START_VM other than the threads' waits.
fn start_sequence(fake: &FakeHsm) -> Vec<CallKind> {
    fake.kinds()
        .into_iter()
        .filter(|k| !matches!(k, CallKind::AttachIoreqClient | CallKind::AsyncIoreqs))
        .collect()
}

// E10.6: every trap registered before START_VM is MmioSync; order
// SET_VM_CONFIG, all ADD_MMIO_MAPPINGs, CREATE_IOREQ_CLIENT, start the
// async drainer (E16.3), START_VM; any failure -> no START_VM.
#[test]
fn e10_6_configures_traps_and_starts_in_order() {
    let fake = FakeHsm::new();
    // START_VM fails unless the drainer is in ASYNC_IOREQS by then.
    fake.start_waits_for_drainer();
    let vm = configured(&fake, 2);
    // When CREATE_IOREQ_CLIENT comes in, nothing but the VM holds its
    // shared state: neither the demultiplexer nor the drainer, which each
    // take a reference before they are started, exists yet.
    let holders = Arc::new(Mutex::new(None));
    {
        let (shared, holders) = (Arc::downgrade(&vm.shared), holders.clone());
        fake.on_create_client(move || *holders.lock().unwrap() = Some(shared.strong_count()));
    }
    let cleaned = Mutex::new(Vec::new());
    vm.configure_and_start(GuestAddress(ENTRY), GuestAddress(FDT_ADDR), &|addr, len| {
        cleaned.lock().unwrap().push((addr, len))
    })
    .unwrap();
    use CallKind::*;
    assert_eq!(
        start_sequence(&fake),
        [
            CreateVm,
            SetVmConfig,
            AddMmioMapping,
            AddMmioMapping,
            AddMmioMapping,
            CreateIoreqClient,
            StartVm
        ]
    );
    assert_eq!(trap_calls(&fake), configured_traps());
    // The ioreq client exists before the demultiplexer and the drainer
    // are started, and before either waits in the HSM.
    assert_eq!(*holders.lock().unwrap(), Some(1));
    let kinds = fake.kinds();
    let client = kinds.iter().position(|k| *k == CreateIoreqClient).unwrap();
    assert!(
        kinds[..client]
            .iter()
            .all(|k| !matches!(k, AttachIoreqClient | AsyncIoreqs)),
        "{kinds:?}"
    );
    // All of RAM cleaned, once.
    let region = vm.guest_mem.regions().next().unwrap();
    assert_eq!(
        *cleaned.lock().unwrap(),
        [(region.host_addr, RAM_SIZE as usize)]
    );
}

// E10.6 with virtio-pci devices on the bus (user decision 2026-12-08):
// each device's notification page is a bell trap made before START_VM,
// after the synchronous traps, which leave those pages out; from then on
// the pages are the VM's doorbell pages, with no ioeventfd yet, before
// the ioreq client exists (so before any bell can take a write, E16.10).
#[test]
fn e10_6_makes_the_bells_before_start_vm() {
    let fake = FakeHsm::new();
    let vm = configured_with_virtio(&fake, 2);
    let pages_at_client = Arc::new(Mutex::new(None));
    {
        let (shared, pages_at_client) = (Arc::downgrade(&vm.shared), pages_at_client.clone());
        fake.on_create_client(move || {
            let shared = shared.upgrade().unwrap();
            let pages: Vec<u64> = shared.bells.lock().unwrap().keys().copied().collect();
            *pages_at_client.lock().unwrap() = Some(pages);
        });
    }
    start_configured(&vm).unwrap();
    use CallKind::*;
    let traps = configured_with_virtio_traps().len();
    let mut want = vec![CreateVm, SetVmConfig];
    want.extend(vec![AddMmioMapping; traps]);
    want.extend([CreateIoreqClient, StartVm]);
    assert_eq!(start_sequence(&fake), want);
    assert_eq!(trap_calls(&fake), configured_with_virtio_traps());
    assert_eq!(
        *pages_at_client.lock().unwrap(),
        Some(vec![NOTIFY_A, NOTIFY_B])
    );
    assert_eq!(bell_pages(&vm), [(NOTIFY_A, 0), (NOTIFY_B, 0)]);
}

// A virtio-pci BAR 0 too small to hold the notification page has no bell
// to make: refused when the PCI layer reports it.
#[test]
fn e10_6_a_virtio_pci_bar_without_a_notification_page_is_refused() {
    let fake = FakeHsm::new();
    let vm = vm_on(&fake, 1);
    // Ends where the notification page would start.
    let short_bar = Range {
        base: BAR_A,
        size: NOTIFICATION_OFFSET,
    };
    assert_eq!(
        vm.add_pci_bar(virtio_bar0(VIRTIO_BLOCK, short_bar))
            .unwrap_err()
            .errno(),
        libc::EINVAL
    );
}

// E6, E6.10: of the BARs the PCI layer reports, only a virtio 1.x device's
// BAR 0 gives a bell page; another BAR of the same device, a device of
// another vendor and a device with a transitional virtio ID give none.
#[test]
fn e6_10_add_pci_bar_takes_only_virtio_bar0s() {
    const SHARED_MEMORY_BAR: usize = 2;
    const REDHAT_VENDOR: u16 = 0x1b36;
    const TRANSITIONAL_VIRTIO_BLOCK: u16 = 0x1001;
    let fake = FakeHsm::new();
    let vm = vm_on(&fake, 1);
    let bar_a = Range {
        base: BAR_A,
        size: VIRTIO_PCI_BAR0_SIZE,
    };
    let bar_b = Range {
        base: BAR_B,
        size: VIRTIO_PCI_BAR0_SIZE,
    };
    let not_a_notification_bar = [
        PciBar {
            index: SHARED_MEMORY_BAR,
            ..virtio_bar0(VIRTIO_BLOCK, bar_b)
        },
        PciBar {
            vendor_id: REDHAT_VENDOR,
            ..virtio_bar0(VIRTIO_BLOCK, bar_b)
        },
        virtio_bar0(TRANSITIONAL_VIRTIO_BLOCK, bar_b),
    ];

    vm.add_pci_bar(virtio_bar0(VIRTIO_CONSOLE, bar_a)).unwrap();
    for bar in not_a_notification_bar {
        vm.add_pci_bar(bar).unwrap();
    }

    assert_eq!(*vm.virtio_bell_pages.lock().unwrap(), vec![NOTIFY_A]);
}

// E6.4 (b), E9a.5: a bell page that a served range overlaps only partly
// stays in the range (without_bell_pages cuts out whole pages only), so
// sync_traps must refuse the range through the bell pages it hands
// trap_set as excluded. The range [0x200_3800, +0x1000) rounds out to the
// trap [0x200_3000, +0x2000), whose first page is the bell page; RAM, the
// vGIC and the IPA tail lie far from it.
#[test]
fn e6_4_sync_traps_refuses_a_range_over_part_of_a_bell_page() {
    let num_vcpus = 1;
    let bell_page = 0x200_3000;
    let half_over_the_bell_page = Range {
        base: 0x200_3800,
        size: 0x1000,
    };
    let fake = FakeHsm::new();
    let vm = vm_on(&fake, num_vcpus);
    vm.set_served_mmio(0, [half_over_the_bell_page]).unwrap();
    let ram = [Range {
        base: RAM_BASE,
        size: RAM_SIZE,
    }];
    let placed_vgic = vgic::place(num_vcpus, false).unwrap();
    let error = vm
        .sync_traps(&ram, &placed_vgic, &[bell_page])
        .unwrap_err()
        .to_string();
    assert!(
        error.contains("trap 0x2003000+0x2000 overlaps 0x2003000+0x1000"),
        "{error}"
    );
}

// No START_VM: what E10.6 asks after any failure.
fn assert_no_start_vm(fake: &FakeHsm, what: &str) {
    assert!(
        !fake.kinds().contains(&CallKind::StartVm),
        "{what}: START_VM after a failure: {:?}",
        fake.kinds()
    );
}

// E10.6: a failing ioctl on the way: no START_VM, nothing past it.
#[test]
fn e10_6_no_start_vm_after_a_failing_ioctl() {
    use CallKind::*;
    for (kind, n) in [
        (SetVmConfig, 0),
        (AddMmioMapping, 0),
        (AddMmioMapping, 2),
        (CreateIoreqClient, 0),
    ] {
        let fake = FakeHsm::new();
        fake.fail(kind, n, EIO);
        let vm = configured(&fake, 2);
        assert!(start_configured(&vm).is_err());
        assert_no_start_vm(&fake, &format!("{kind:?} #{n}"));
        let kinds = start_sequence(&fake);
        let failed = kinds
            .iter()
            .enumerate()
            .filter(|(_, k)| **k == kind)
            .nth(n)
            .unwrap()
            .0;
        assert_eq!(kinds.len(), failed + 1, "{kind:?} #{n}: {kinds:?}");
    }
}

// Where the bells come among the traps of `configured_with_virtio`.
fn bell_trap_positions() -> Vec<usize> {
    configured_with_virtio_traps()
        .iter()
        .enumerate()
        .filter(|(_, trap)| {
            matches!(
                trap,
                Call::AddMmioMapping {
                    trap_type: TRAP_BELL,
                    ..
                }
            )
        })
        .map(|(position, _)| position)
        .collect()
}

// E10.6: nebula refuses a bell (the last two traps): no START_VM,
// nothing after it.
#[test]
fn e10_6_no_start_vm_after_a_refused_bell() {
    let bell_positions = bell_trap_positions();
    assert_eq!(bell_positions.len(), 2);
    for n in bell_positions {
        let fake = FakeHsm::new();
        fake.fail(CallKind::AddMmioMapping, n, EIO);
        let vm = configured_with_virtio(&fake, 2);
        assert!(start_configured(&vm).is_err());
        assert_no_start_vm(&fake, &format!("bell #{n}"));
        assert_eq!(
            fake.kinds().last(),
            Some(&CallKind::AddMmioMapping),
            "bell #{n}"
        );
    }
}

// E10.6: failures before any ioctl: no vGIC placed, no bus ranges taken,
// a devicetree whose GIC is not the vGIC, no bus for the drainer.
//
// A VM with its devicetree in RAM and a drainer bus, but neither vGIC nor
// bus ranges.
fn vm_with_devicetree_and_drainer(fake: &FakeHsm, num_vcpus: usize) -> AcrnVm {
    let vm = vm_on(fake, num_vcpus);
    vm.guest_mem
        .write_all_at_addr(&gic_tree(num_vcpus), GuestAddress(FDT_ADDR))
        .unwrap();
    vm.set_async_writer(recording_writer().0);
    vm
}

#[test]
fn e10_6_no_ioctl_without_a_vgic() {
    let fake = FakeHsm::new();
    let vm = vm_with_devicetree_and_drainer(&fake, 2);
    assert!(start_configured(&vm).is_err());
    assert_eq!(start_sequence(&fake), [CallKind::CreateVm]);
}

#[test]
fn e10_6_no_ioctl_without_the_bus_ranges() {
    let fake = FakeHsm::new();
    let vm = vm_with_devicetree_and_drainer(&fake, 2);
    vm.set_vgic(vgic::place(2, false).unwrap());
    assert!(start_configured(&vm).is_err());
    assert_eq!(start_sequence(&fake), [CallKind::CreateVm]);
}

#[test]
fn e10_6_no_ioctl_when_the_devicetree_gic_is_not_the_vgic() {
    let fake = FakeHsm::new();
    let vm = configured(&fake, 2);
    let vgic_with_its = vgic::place(2, true).unwrap();
    vm.set_vgic(vgic_with_its);
    assert!(start_configured(&vm).is_err());
    assert_eq!(start_sequence(&fake), [CallKind::CreateVm]);
}

#[test]
fn e10_6_no_start_vm_without_a_drainer_bus() {
    let fake = FakeHsm::new();
    let vm = configured(&fake, 2);
    let _ = vm.async_writer.lock().unwrap().take();
    assert!(start_configured(&vm).is_err());
    assert_no_start_vm(&fake, "no drainer bus");
    assert!(!fake.kinds().contains(&CallKind::CreateIoreqClient));
}

// E12.2: with a hypervisor-chosen base b, regions = [(b, mem_size)] (the
// architecture's shift of kernel, initrd and FDT by b - 0x8000_0000 is
// aarch64's, which this host cannot build).
const POOL_BASES: [u64; 3] = [0x8000_0000, 0xe600_0000, 0x2_3800_0000];
const POOL_SIZE: usize = 16 * MIB as usize;
const GUEST_RAM_SIZE: u64 = 8 * MIB;

// An Acrn whose guest memory comes from a fake pool at `pool_base`, with
// GUEST_RAM_SIZE allocated from it.
fn acrn_on_pool(pool_base: u64) -> (Acrn, FakePool) {
    let pool = FakePool::new(pool_base, POOL_SIZE);
    let mut acrn = Acrn::with_hsm(Box::new(FakeHsm::new()));
    acrn.allocate_memory_from(&pool, VMID, GUEST_RAM_SIZE)
        .unwrap();
    (acrn, pool)
}

#[test]
fn e12_2_the_ram_base_is_the_pool_base_once_allocated() {
    for pool_base in POOL_BASES {
        let pool = FakePool::new(pool_base, POOL_SIZE);
        let mut acrn = Acrn::with_hsm(Box::new(FakeHsm::new()));
        assert_eq!(acrn.guest_ram_base(), None);
        acrn.allocate_memory_from(&pool, VMID, GUEST_RAM_SIZE)
            .unwrap();
        let expected_calls = [
            PoolCall::Alloc {
                vmid: VMID,
                size: GUEST_RAM_SIZE as usize,
            },
            PoolCall::Query,
        ];
        assert_eq!(pool.calls(), expected_calls);
        assert_eq!(acrn.guest_ram_base(), Some(GuestAddress(pool_base)));
    }
}

#[test]
fn e12_2_ram_is_one_region_at_the_pool_base() {
    for pool_base in POOL_BASES {
        let (acrn, _pool) = acrn_on_pool(pool_base);
        let layout = [(
            GuestAddress(pool_base),
            GUEST_RAM_SIZE,
            MemoryRegionOptions::new(),
        )];
        let memory = acrn.create_guest_memory(&layout).unwrap();
        let regions: Vec<(u64, u64)> = memory
            .regions()
            .map(|region| (region.guest_addr.offset(), region.size as u64))
            .collect();
        assert_eq!(
            regions,
            [(pool_base, GUEST_RAM_SIZE)],
            "base {pool_base:#x}"
        );
        // The memory is the pool's, from its start.
        let marker = 0x5au8;
        memory
            .write_obj_at_addr(marker, GuestAddress(pool_base))
            .unwrap();
        let read_back: u8 = memory.read_obj_from_addr(GuestAddress(pool_base)).unwrap();
        assert_eq!(read_back, marker);
    }
}

// Anything but one region at the pool's base, within it: refused.
#[test]
fn e12_2_any_other_memory_layout_is_refused() {
    let options = MemoryRegionOptions::new;
    for pool_base in POOL_BASES {
        let (acrn, _pool) = acrn_on_pool(pool_base);
        let past_the_base = GuestAddress(pool_base + 2 * MIB);
        let larger_than_the_pool = 32 * MIB;
        for layout in [
            vec![(past_the_base, GUEST_RAM_SIZE, options())],
            vec![(GuestAddress(pool_base), larger_than_the_pool, options())],
            vec![
                (GuestAddress(pool_base), MIB, options()),
                (GuestAddress(pool_base + MIB), MIB, options()),
            ],
        ] {
            assert!(
                acrn.create_guest_memory(&layout).is_err(),
                "base {pool_base:#x}"
            );
        }
    }
}

#[test]
fn e12_2_the_pool_hands_out_one_allocation() {
    for pool_base in POOL_BASES {
        let (mut acrn, pool) = acrn_on_pool(pool_base);
        assert!(acrn
            .allocate_memory_from(&pool, VMID, GUEST_RAM_SIZE)
            .is_err());
    }
}

// E13.2: returned vcpu_num != requested -> VM destroyed, error.
#[test]
fn e13_2_a_vcpu_count_other_than_requested_destroys_the_vm() {
    use CallKind::*;
    for returned in [0u16, 1, 3, 12, 16, u16::MAX] {
        let fake = FakeHsm::new();
        fake.answer_create_vm(VMID, returned);
        let hyp = Acrn::with_hsm(Box::new(fake.handle()));
        assert!(
            AcrnVm::new(&hyp, VMID, 2, ram()).is_err(),
            "returned {returned}"
        );
        assert_eq!(fake.kinds(), [CreateVm, DestroyVm], "returned {returned}");
        assert!(matches!(
            fake.calls()[0],
            Call::CreateVm {
                vmid: VMID,
                vcpu_num: 2,
                ..
            }
        ));
    }
    // The count asked for: kept, destroyed only when dropped.
    let fake = FakeHsm::new();
    fake.answer_create_vm(VMID, 2);
    let vm = vm_on(&fake, 2);
    assert_eq!(fake.kinds(), [CreateVm]);
    drop(vm);
    assert_eq!(fake.kinds(), [CreateVm, DestroyVm]);
}

// An ASYNC_IOREQS batch of (address, value, size) items.
fn batch(items: &[(u64, u64, u64)]) -> acrn_async_ioreqs {
    let mut ioreqs = acrn_async_ioreqs {
        count: items.len() as i32,
        ..Default::default()
    };
    for (item, &(address, value, size)) in ioreqs.items.iter_mut().zip(items) {
        item.address = address;
        item.value = value;
        item.size = size;
    }
    ioreqs
}

// The drainer tests' doorbell page: device A's notification page.
const BELL: u64 = NOTIFY_A;

// A VM with one doorbell page, as register_ioevent leaves it, and the
// drainer's bus.
fn drainable(fake: &FakeHsm) -> (Arc<AcrnVm>, AsyncWriter, Writes) {
    let vm = vm_on(fake, 1);
    vm.shared
        .bells
        .lock()
        .unwrap()
        .insert(BELL, BellPage::default());
    let (writer, writes) = recording_writer();
    (Arc::new(vm), writer, writes)
}

// Runs the drainer in a thread; the receiver hears when it returns.
fn drain_in_thread(
    vm: &Arc<AcrnVm>,
    stop: &Arc<AtomicBool>,
    writer: AsyncWriter,
) -> mpsc::Receiver<()> {
    let (vm, stop) = (vm.clone(), stop.clone());
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        vm.shared.drain(&stop, &writer);
        let _ = tx.send(());
    });
    rx
}

// The drainer returns within PATIENCE.
fn returns(drainer: mpsc::Receiver<()>) {
    drainer
        .recv_timeout(PATIENCE)
        .expect("the drainer did not return")
}

// A stop flag the test may set.
fn stop_flag(set: bool) -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(set))
}

// E16.9: the ioctl returns count 0 also when a signal interrupts the wait:
// count 0 -> check the stop flag, retry. ENODEV -> the VM is being
// destroyed: the thread exits. Any other errno: exit and report.
//
// Count 0, stop not set: retried; the next batch is served; ENODEV ends
// the thread.
#[test]
fn e16_9_drainer_retries_on_count_0_and_exits_on_enodev() {
    let fake = FakeHsm::new();
    let (vm, writer, writes) = drainable(&fake);
    fake.push_batch(Ok(batch(&[])));
    fake.push_batch(Ok(batch(&[])));
    fake.push_batch(Ok(batch(&[(BELL + 0x10, 0x1234, 4)])));
    fake.push_batch(Err(ENODEV));
    returns(drain_in_thread(&vm, &stop_flag(false), writer));
    assert_eq!(
        *writes.lock().unwrap(),
        [(BELL + 0x10, vec![0x34, 0x12, 0, 0])]
    );
    assert_eq!(fake.count(CallKind::AsyncIoreqs), 4);
}

// E16.9: any other errno ends the drainer too, whatever is queued after
// it.
#[test]
fn e16_9_drainer_exits_on_another_errno() {
    let fake = FakeHsm::new();
    let (vm, writer, writes) = drainable(&fake);
    fake.push_batch(Ok(batch(&[])));
    fake.push_batch(Err(EIO));
    fake.push_batch(Ok(batch(&[(BELL, 1, 4)])));
    returns(drain_in_thread(&vm, &stop_flag(false), writer));
    assert!(writes.lock().unwrap().is_empty());
    assert_eq!(fake.count(CallKind::AsyncIoreqs), 2);
}

// E16.9: count 0 with the stop flag set while the drainer waits: it stops
// and asks no more.
#[test]
fn e16_9_drainer_stops_on_count_0_with_the_stop_flag_set() {
    let fake = FakeHsm::new();
    let (vm, writer, _) = drainable(&fake);
    let stop = stop_flag(false);
    let drainer = drain_in_thread(&vm, &stop, writer);
    assert!(fake.wait_for(CallKind::AsyncIoreqs, 1, PATIENCE));
    stop.store(true, Ordering::Release);
    fake.push_batch(Ok(batch(&[])));
    returns(drainer);
    assert_eq!(fake.count(CallKind::AsyncIoreqs), 1);
}

// E16.9: a stop flag set before the drainer starts: no wait at all.
#[test]
fn e16_9_drainer_does_not_wait_with_the_stop_flag_set() {
    let fake = FakeHsm::new();
    let (vm, writer, _) = drainable(&fake);
    returns(drain_in_thread(&vm, &stop_flag(true), writer));
    assert_eq!(fake.count(CallKind::AsyncIoreqs), 0);
}

// The fake tells eventfds apart as the HSM does (irqfd.c: by eventfd_ctx),
// so a second irqfd through another descriptor of the same eventfd is
// refused, and a deassign through one is found.
#[test]
fn fake_irqfds_are_per_eventfd_not_per_descriptor() {
    let fake = FakeHsm::new();
    let vm = vm_on(&fake, 1);
    let evt = Event::new().unwrap();
    let dup = evt.try_clone().unwrap();
    let other = Event::new().unwrap();
    assert_eq!(
        eventfd_id(evt.as_raw_descriptor()),
        eventfd_id(dup.as_raw_descriptor())
    );
    assert_ne!(
        eventfd_id(evt.as_raw_descriptor()),
        eventfd_id(other.as_raw_descriptor())
    );
    // Any MSIs: the fake does not look at them.
    let msi = |n: u64| (n, u64::MAX);
    vm.register_irqfd(&evt, msi(32)).unwrap();
    assert_eq!(
        vm.register_irqfd(&dup, msi(33)).unwrap_err().errno(),
        libc::EBUSY
    );
    vm.register_irqfd(&other, msi(33)).unwrap();
    vm.unregister_irqfd(&dup).unwrap();
    vm.register_irqfd(&evt, msi(34)).unwrap();
}

// One default ioreq client per VM: the HSM refuses a second (hsm.c,
// ACRN_IOCTL_CREATE_IOREQ_CLIENT), and so does the fake.
#[test]
fn fake_refuses_a_second_ioreq_client() {
    let fake = FakeHsm::new();
    let _vm = vm_on(&fake, 1);
    fake.create_ioreq_client().unwrap();
    assert_eq!(
        fake.create_ioreq_client().unwrap_err().errno(),
        libc::EEXIST
    );
}

// E16.11: teardown does not hang even when DESTROY_VM does not wake the
// drainer: Drop signals it, the HSM ends the interrupted wait with an
// empty batch (ioreq.c acrn_get_async_ioreqs ignores the wait's result),
// and the drainer sees its stop flag.
#[test]
fn e16_11_drop_ends_the_drainer_by_signal_when_destroy_vm_fails() {
    let fake = FakeHsm::new();
    fake.fail(CallKind::DestroyVm, 0, EIO);
    let vm = started(&fake, 1);
    assert!(fake.wait_for(CallKind::AsyncIoreqs, 1, PATIENCE));
    let (tx, rx) = mpsc::channel();
    thread::spawn(move || {
        drop(vm);
        let _ = tx.send(());
    });
    rx.recv_timeout(PATIENCE).expect("dropping the VM hangs");
    assert_eq!(fake.count(CallKind::DestroyVm), 1);
}

// The doorbell control path (spec E6, as the user decided 2026-12-08):
// every virtio-pci device's notification page is a bell trap from before
// START_VM (E10.6); register_ioevent and unregister_ioevent only assign
// and deassign the HSM ioeventfd, and never change a trap. Two virtio-pci
// devices' BAR 0 (32 KiB each, crosvm's notification region at +0x3000,
// virtio_pci_device.rs NOTIFICATION_BAR_OFFSET) are on the bus of
// `configured_with_virtio`.

// A started VM whose bus has the two virtio-pci devices.
fn doorbell_vm(fake: &FakeHsm) -> AcrnVm {
    let vm = configured_with_virtio(fake, 1);
    start_configured(&vm).unwrap();
    vm
}

// The doorbell control calls since START_VM: ADD_MMIO_MAPPING and
// IOEVENTFD.
fn doorbell_calls(fake: &FakeHsm) -> Vec<Call> {
    let calls = fake.calls();
    let start = calls
        .iter()
        .position(|c| c.kind() == CallKind::StartVm)
        .expect("the VM was started");
    calls[start + 1..]
        .iter()
        .filter(|c| matches!(c.kind(), CallKind::AddMmioMapping | CallKind::Ioeventfd))
        .cloned()
        .collect()
}

// The pages the VM keeps as bells, with how many ioeventfds each has.
fn bell_pages(vm: &AcrnVm) -> Vec<(u64, usize)> {
    vm.shared
        .bells
        .lock()
        .unwrap()
        .iter()
        .map(|(page, bell)| (*page, bell.ioevents.len()))
        .collect()
}

// The HSM ioeventfd E6.2 asks for: `evt`, 4 bytes at `addr`, MMIO, any
// data (neither ACRN_IOEVENTFD_FLAG_PIO nor _DATAMATCH), plus `flags`.
fn ioeventfd_call(evt: &Event, addr: u64, flags: u32) -> Call {
    Call::Ioeventfd {
        fd: evt.as_raw_descriptor() as u32,
        eventfd: eventfd_id(evt.as_raw_descriptor()),
        flags,
        addr,
        len: NOTIFY_REGISTER as u32,
        reserved: 0,
        data: 0,
    }
}

// What tells two IOEVENTFD calls apart: every field but the descriptor,
// which may be another one of the same eventfd.
fn ioeventfd_identity(call: &Call) -> Option<(EventfdId, u32, u64, u32, u32, u64)> {
    match *call {
        Call::Ioeventfd {
            eventfd,
            flags,
            addr,
            len,
            reserved,
            data,
            ..
        } => Some((eventfd, flags, addr, len, reserved, data)),
        _ => None,
    }
}

fn same_ioeventfd(got: &Call, want: &Call) -> bool {
    match (ioeventfd_identity(got), ioeventfd_identity(want)) {
        (Some(got_identity), Some(want_identity)) => got_identity == want_identity,
        _ => got == want,
    }
}

fn assert_doorbell_calls(got: &[Call], want: &[Call]) {
    assert_eq!(got.len(), want.len(), "{got:#x?}");
    for (got_call, want_call) in got.iter().zip(want) {
        assert!(
            same_ioeventfd(got_call, want_call),
            "got {got_call:#x?}, want {want_call:#x?}; all: {got:#x?}"
        );
    }
}

fn register(vm: &AcrnVm, evt: &Event, addr: u64) -> base::Result<()> {
    vm.register_ioevent(
        evt.try_clone().unwrap(),
        IoEventAddress::Mmio(addr),
        Datamatch::AnyLength,
    )
}

fn unregister(vm: &AcrnVm, evt: &Event, addr: u64) -> base::Result<()> {
    vm.unregister_ioevent(
        evt.try_clone().unwrap(),
        IoEventAddress::Mmio(addr),
        Datamatch::AnyLength,
    )
}

// E6.2: the HSM ioeventfd is assigned with len = 4, wildcard, MMIO, and
// registering asks for nothing else: the page is a bell already.
#[test]
fn e6_2_the_hsm_ioeventfd_is_4_bytes_any_data_mmio_and_nothing_else() {
    let fake = FakeHsm::new();
    let vm = doorbell_vm(&fake);
    let evt = Event::new().unwrap();
    let second_queue = NOTIFY_A + NOTIFY_REGISTER;
    register(&vm, &evt, second_queue).unwrap();
    assert_doorbell_calls(
        &doorbell_calls(&fake),
        &[ioeventfd_call(&evt, second_queue, 0)],
    );
    assert_eq!(bell_pages(&vm), [(NOTIFY_A, 1), (NOTIFY_B, 0)]);
}

// E6.3: only a queue notify register on a page that is a bell can be
// registered: BAR 0's common config page, the RTC, an address off the
// bus, and a notification page of a range the bus did not name as a
// virtio-pci BAR 0 are refused, with nothing asked of the HSM.
#[test]
fn e6_3_an_address_off_the_bells_is_refused() {
    let fake = FakeHsm::new();
    let vm = doorbell_vm(&fake);
    let evt = Event::new().unwrap();
    let common_config = BAR_A + PAGE;
    let rtc = 0x2000;
    // Where a notification page would lie, but no bus range holds it.
    let off_the_bus = 0x400_3000;
    for addr in [common_config, rtc, off_the_bus] {
        assert_eq!(
            register(&vm, &evt, addr).unwrap_err().errno(),
            libc::ENOTSUP,
            "{addr:#x}"
        );
    }
    assert_eq!(doorbell_calls(&fake), []);
}

// E6.3: BAR_A's range is on the bus, but not as a virtio-pci BAR 0: its
// notification page is no bell.
#[test]
fn e6_3_a_bar_not_named_as_virtio_pci_bar0_has_no_bell() {
    let fake = FakeHsm::new();
    let vm = configured_on(&fake, 1, virtio_bus(), Vec::new());
    start_configured(&vm).unwrap();
    let evt = Event::new().unwrap();
    assert_eq!(
        register(&vm, &evt, NOTIFY_A).unwrap_err().errno(),
        libc::ENOTSUP
    );
    assert_eq!(doorbell_calls(&fake), []);
}

// E6.3, before the start: no bell exists yet, so nothing can be
// registered, and the HSM is asked nothing.
#[test]
fn e6_3_nothing_is_registered_before_the_bells_are_made() {
    let fake = FakeHsm::new();
    let vm = configured_with_virtio(&fake, 1);
    let evt = Event::new().unwrap();
    assert_eq!(
        register(&vm, &evt, NOTIFY_A).unwrap_err().errno(),
        libc::ENOTSUP
    );
    assert!(!fake.kinds().contains(&CallKind::Ioeventfd));
}

// E6.5: the registrations of three queues on two pages make no trap at
// all: one ioeventfd each.
#[test]
fn e6_5_registering_makes_no_trap() {
    let fake = FakeHsm::new();
    let vm = doorbell_vm(&fake);
    let queues = [NOTIFY_A, NOTIFY_A + NOTIFY_REGISTER, NOTIFY_B];
    let evts: Vec<_> = queues.iter().map(|_| Event::new().unwrap()).collect();
    for (evt, &queue) in evts.iter().zip(&queues) {
        register(&vm, evt, queue).unwrap();
    }
    let want: Vec<Call> = evts
        .iter()
        .zip(&queues)
        .map(|(evt, &queue)| ioeventfd_call(evt, queue, 0))
        .collect();
    assert_doorbell_calls(&doorbell_calls(&fake), &want);
    assert_eq!(bell_pages(&vm), [(NOTIFY_A, 2), (NOTIFY_B, 1)]);
}

// E6.6: a second registration for the same address -> Err (EEXIST, as
// KVM) with nothing asked of the HSM.
#[test]
fn e6_6_a_second_registration_fails() {
    let fake = FakeHsm::new();
    let vm = doorbell_vm(&fake);
    let registered_event = Event::new().unwrap();
    let other_event = Event::new().unwrap();
    register(&vm, &registered_event, NOTIFY_A).unwrap();
    let before = doorbell_calls(&fake).len();
    assert_eq!(
        register(&vm, &other_event, NOTIFY_A).unwrap_err().errno(),
        libc::EEXIST
    );
    assert_eq!(
        register(&vm, &registered_event, NOTIFY_A)
            .unwrap_err()
            .errno(),
        libc::EEXIST
    );
    assert_eq!(
        doorbell_calls(&fake).len(),
        before,
        "the HSM was asked again"
    );
}

// E6.6: an ioeventfd the HSM refuses is not kept, and the page stays a
// bell, so registering it again just assigns the ioeventfd.
#[test]
fn e6_6_a_refused_ioeventfd_leaves_no_half_state() {
    let fake = FakeHsm::new();
    let vm = doorbell_vm(&fake);
    let registered_event = Event::new().unwrap();
    let refused_event = Event::new().unwrap();
    register(&vm, &registered_event, NOTIFY_A).unwrap();
    let before = doorbell_calls(&fake).len();
    let second_ioeventfd = 1;
    fake.fail(CallKind::Ioeventfd, second_ioeventfd, EIO);
    assert!(register(&vm, &refused_event, NOTIFY_B).is_err());
    assert_doorbell_calls(
        &doorbell_calls(&fake)[before..],
        &[ioeventfd_call(&refused_event, NOTIFY_B, 0)],
    );
    assert_eq!(bell_pages(&vm), [(NOTIFY_A, 1), (NOTIFY_B, 0)]);
    let before = doorbell_calls(&fake).len();
    register(&vm, &refused_event, NOTIFY_B).unwrap();
    assert_doorbell_calls(
        &doorbell_calls(&fake)[before..],
        &[ioeventfd_call(&refused_event, NOTIFY_B, 0)],
    );
}

// E6.1: unregister_ioevent refuses what register_ioevent refuses: port
// I/O and a datamatch, with nothing asked of the HSM.
#[test]
fn e6_1_unregister_refuses_pio_and_a_datamatch() {
    let fake = FakeHsm::new();
    let vm = doorbell_vm(&fake);
    let evt = Event::new().unwrap();
    register(&vm, &evt, NOTIFY_A).unwrap();
    let before = doorbell_calls(&fake).len();
    for (addr, datamatch) in [
        (IoEventAddress::Pio(NOTIFY_A), Datamatch::AnyLength),
        (IoEventAddress::Mmio(NOTIFY_A), Datamatch::U32(Some(0))),
        (IoEventAddress::Mmio(NOTIFY_A), Datamatch::U32(None)),
    ] {
        assert_eq!(
            vm.unregister_ioevent(evt.try_clone().unwrap(), addr, datamatch)
                .unwrap_err()
                .errno(),
            libc::ENOTSUP
        );
    }
    assert_eq!(doorbell_calls(&fake).len(), before);
}

// Two Events that are one descriptor, for unregister_ioevent, which must
// be given an Event equal to the registered one. Event equality of two
// descriptors takes kcmp(2) (base SafeDescriptor::eq), which this host's
// seccomp filter refuses, so the pair shares a descriptor number instead,
// taken at or above `min_fd`: no other descriptor of the test process
// lands that high, so the pair's second close (unregister_ioevent drops
// both) closes nothing else.
fn one_descriptor_twice(min_fd: i32) -> (Event, Event) {
    let min_fd = min_fd.min(soft_descriptor_limit() - DESCRIPTOR_HEADROOM);
    let evt = Event::new().unwrap();
    // SAFETY: F_DUPFD_CLOEXEC on a descriptor this function owns.
    let fd = unsafe { libc::fcntl(evt.as_raw_descriptor(), libc::F_DUPFD_CLOEXEC, min_fd) };
    assert!(fd >= min_fd);
    // SAFETY: `fd` is a fresh descriptor; see above for its two owners.
    unsafe {
        (
            Event::from_raw_descriptor(fd),
            Event::from_raw_descriptor(fd),
        )
    }
}

// The descriptors `one_descriptor_twice` keeps free below the soft limit,
// for the test process's others.
const DESCRIPTOR_HEADROOM: i32 = 128;

// The soft limit on descriptors, which may be as low as 1024.
fn soft_descriptor_limit() -> i32 {
    let mut limit = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    // SAFETY: getrlimit writes the struct it is given.
    let ret = unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, &mut limit) };
    assert_eq!(ret, 0);
    limit.rlim_cur.min(i32::MAX as u64) as i32
}

// E6.7: unregister_ioevent deassigns exactly that HSM ioeventfd (same
// addr, len, flags + DEASSIGN), and the page stays a bell, also once its
// last ioeventfd is gone: a later write reaches the device through the
// drainer (E16).
//
// Another eventfd at a registered address: not found, nothing asked of
// the HSM.
#[test]
fn e6_7_another_eventfd_at_a_registered_address_is_not_found() {
    let fake = FakeHsm::new();
    let vm = doorbell_vm(&fake);
    let registered_event = Event::new().unwrap();
    register(&vm, &registered_event, NOTIFY_A).unwrap();
    let before = doorbell_calls(&fake).len();
    let other_event = Event::new().unwrap();
    assert_eq!(
        unregister(&vm, &other_event, NOTIFY_A).unwrap_err().errno(),
        libc::ENOENT
    );
    assert_eq!(doorbell_calls(&fake).len(), before);
}

// Unregistering deassigns both ioeventfds exactly, both pages stay bells,
// and the addresses are fully undone: no longer registered, and
// registering again assigns the ioeventfd again, with no trap. The pairs
// of one descriptor stay in this one test: a second test closing such a
// pair could close a descriptor this one took meanwhile.
#[test]
fn e6_7_unregister_deassigns_and_the_page_stays_a_bell() {
    // Far above the descriptors the test process holds, and apart.
    const HIGH_FD: i32 = 4000;
    const FD_GAP: i32 = 64;
    let mmio = IoEventAddress::Mmio;
    let any = Datamatch::AnyLength;
    let second_queue = NOTIFY_A + NOTIFY_REGISTER;

    let fake = FakeHsm::new();
    let vm = doorbell_vm(&fake);
    let (first_queue_event, first_queue_event_copy) = one_descriptor_twice(HIGH_FD);
    let second_queue_min_fd = first_queue_event.as_raw_descriptor() + FD_GAP;
    let (second_queue_event, second_queue_event_copy) = one_descriptor_twice(second_queue_min_fd);
    let deassign_first = ioeventfd_call(&first_queue_event, NOTIFY_A, ACRN_IOEVENTFD_FLAG_DEASSIGN);
    let deassign_second = ioeventfd_call(
        &second_queue_event,
        second_queue,
        ACRN_IOEVENTFD_FLAG_DEASSIGN,
    );
    vm.register_ioevent(first_queue_event, mmio(NOTIFY_A), any)
        .unwrap();
    vm.register_ioevent(second_queue_event, mmio(second_queue), any)
        .unwrap();
    let before = doorbell_calls(&fake).len();

    vm.unregister_ioevent(first_queue_event_copy, mmio(NOTIFY_A), any)
        .unwrap();
    vm.unregister_ioevent(second_queue_event_copy, mmio(second_queue), any)
        .unwrap();
    assert_doorbell_calls(
        &doorbell_calls(&fake)[before..],
        &[deassign_first, deassign_second],
    );
    assert_eq!(bell_pages(&vm), [(NOTIFY_A, 0), (NOTIFY_B, 0)]);

    let late_event = Event::new().unwrap();
    assert_eq!(
        unregister(&vm, &late_event, second_queue)
            .unwrap_err()
            .errno(),
        libc::ENOENT
    );
    let before = doorbell_calls(&fake).len();
    register(&vm, &late_event, NOTIFY_A).unwrap();
    assert_doorbell_calls(
        &doorbell_calls(&fake)[before..],
        &[ioeventfd_call(&late_event, NOTIFY_A, 0)],
    );
}

// E5.8: handle_mmio called with no request handed to this slot: no slot
// write, no NOTIFY, an Err.
#[test]
fn e5_8_handle_mmio_with_no_request_handed_writes_and_notifies_nothing() {
    let fake = FakeHsm::new();
    let vm = started(&fake, 1);
    let vcpu = Arc::new(vm.create_acrn_vcpu(0).unwrap());
    // A read request sits in slot 0, still PENDING (processed 0, never
    // handed), with marker bytes in its status and value.
    let mut slot = mmio_slot(DIR_READ, UART, 4, 0x1122_3344_5566_7788);
    slot[STATUS_BYTES].copy_from_slice(&[0x5a; 4]);
    for (offset, byte) in slot.iter().enumerate() {
        vm.shared.ioreqs.write(0, offset, *byte);
    }
    let serve = |vcpu: &super::AcrnVcpu| {
        let mut calls = 0;
        let ret = vcpu.handle_mmio(&mut |_| {
            calls += 1;
            Ok(())
        });
        (ret, calls)
    };
    let (ret, calls) = serve(&vcpu);
    assert!(ret.is_err());
    assert_eq!(calls, 0);
    assert_eq!(vm.shared.ioreqs.slot(0), slot);
    assert_eq!(fake.count(CallKind::NotifyRequestFinish), 0);

    // Once a handed request is served, a second call is refused the same
    // way: the hand-out was used up.
    fake.push_attach(Attach::Hand(vec![(0, mmio_slot(DIR_WRITE, UART, 1, 7))]));
    assert!(matches!(run_within(&vcpu), Ok(VcpuExit::Mmio)));
    assert_eq!(serve(&vcpu).1, 1);
    let served = vm.shared.ioreqs.slot(0);
    let (ret, calls) = serve(&vcpu);
    assert!(ret.is_err());
    assert_eq!(calls, 0);
    assert_eq!(vm.shared.ioreqs.slot(0), served);
    assert_eq!(fake.count(CallKind::NotifyRequestFinish), 1);
}

// A protobuf field as an independent decoder reads it (wire types 0 and
// 2 only, which nbl_vmm.VmConfig uses).
#[derive(Debug, PartialEq)]
enum Pb {
    Varint(u64),
    Bytes(Vec<u8>),
}

// The protobuf wire format, by hand: a key is the field number above 3
// bits of wire type; a varint carries 7 bits per byte, low first, with
// the top bit set on every byte but the last.
const WIRE_TYPE_BITS: u32 = 3;
const WIRE_TYPE_MASK: u64 = 0x7;
const WIRE_TYPE_VARINT: u64 = 0;
const WIRE_TYPE_LENGTH_DELIMITED: u64 = 2;
const VARINT_PAYLOAD_BITS: usize = 7;
const VARINT_PAYLOAD_MASK: u8 = 0x7f;
const VARINT_CONTINUES: u8 = 0x80;

// Takes one varint off the front of `bytes`.
fn pb_varint(bytes: &mut &[u8]) -> u64 {
    let mut value = 0u64;
    for shift in (0..u64::BITS).step_by(VARINT_PAYLOAD_BITS) {
        let (byte, rest) = bytes.split_first().expect("a varint cut short");
        *bytes = rest;
        value |= u64::from(byte & VARINT_PAYLOAD_MASK) << shift;
        if byte & VARINT_CONTINUES == 0 {
            return value;
        }
    }
    panic!("a varint longer than 10 bytes")
}

// The (field number, field) pairs of an encoded message, in order.
fn pb_fields(mut bytes: &[u8]) -> Vec<(u64, Pb)> {
    let mut fields = Vec::new();
    while !bytes.is_empty() {
        let key = pb_varint(&mut bytes);
        let field = match key & WIRE_TYPE_MASK {
            WIRE_TYPE_VARINT => Pb::Varint(pb_varint(&mut bytes)),
            WIRE_TYPE_LENGTH_DELIMITED => {
                let len = pb_varint(&mut bytes) as usize;
                let (payload, rest) = bytes.split_at(len);
                bytes = rest;
                Pb::Bytes(payload.to_vec())
            }
            wire_type => panic!("wire type {wire_type}"),
        };
        fields.push((key >> WIRE_TYPE_BITS, field));
    }
    fields
}

// Every field numbered `number`, in order.
fn pb_get(fields: &[(u64, Pb)], number: u64) -> Vec<&Pb> {
    fields
        .iter()
        .filter(|(field_number, _)| *field_number == number)
        .map(|(_, field)| field)
        .collect()
}

// The field numbers of nebula's vm_config.proto, as spec E11.1 lists
// them.
mod vm_config_proto {
    pub const VMID: u64 = 1;
    pub const NUM_CPUS: u64 = 2;
    pub const ENTRY: u64 = 4;
    pub const VGIC: u64 = 6;
    pub const MEM: u64 = 7;
    pub const EXTRA_PARAMS: u64 = 8;

    pub mod vgic {
        pub const GICD: u64 = 1;
        pub const GICR: u64 = 2;
        pub const HAS_ITS: u64 = 5;
        pub const ITS_PADDR: u64 = 6;
    }

    pub mod mem {
        pub const GPA: u64 = 1;
        pub const HPA: u64 = 2;
        pub const SIZE: u64 = 3;
        pub const IS_PHYSMEM: u64 = 5;
    }
}

// The one SET_VM_CONFIG call's encoded configuration.
fn vm_config_sent(fake: &FakeHsm) -> Vec<u8> {
    fake.calls()
        .into_iter()
        .find_map(|c| match c {
            Call::SetVmConfig(b) => Some(b),
            _ => None,
        })
        .unwrap()
}

// The submessage in field `n` of `fields`, which must be there once.
fn pb_message(fields: &[(u64, Pb)], n: u64) -> Vec<(u64, Pb)> {
    let [Pb::Bytes(message)] = pb_get(fields, n)[..] else {
        panic!("field {n}: {fields:x?}")
    };
    pb_fields(message)
}

// E10.7: VmConfig: extra_params[0] = fdt address; entry = payload entry;
// one VmemSpec with gpa_base = hpa_base = RAM base, size = RAM size,
// is_physmem; vgic = the irqchip's. Field numbers from vm_config.proto as
// E11.1 lists them; the vGIC of 2 vCPUs as E14.8 places it (GICD at
// 0x4000_0000 - 0x1_0000, GICR 2 x 0x2_0000 below it, no ITS).
#[test]
fn e10_7_the_vm_config_carries_entry_fdt_ram_and_the_vgic() {
    use vm_config_proto as field;
    let num_vcpus = 2;
    let fake = FakeHsm::new();
    let vm = configured(&fake, num_vcpus);
    start_configured(&vm).unwrap();
    let top = pb_fields(&vm_config_sent(&fake));
    assert_eq!(pb_get(&top, field::VMID), [&Pb::Varint(VMID as u64)]);
    assert_eq!(
        pb_get(&top, field::NUM_CPUS),
        [&Pb::Varint(num_vcpus as u64)]
    );
    assert_eq!(pb_get(&top, field::ENTRY), [&Pb::Varint(ENTRY)]);
    // extra_params, packed.
    let [Pb::Bytes(params)] = pb_get(&top, field::EXTRA_PARAMS)[..] else {
        panic!("extra_params: {top:x?}")
    };
    let mut params = &params[..];
    assert_eq!(pb_varint(&mut params), FDT_ADDR);
    // One memory region: the RAM, physical, gpa = hpa.
    let ram = pb_message(&top, field::MEM);
    assert_eq!(pb_get(&ram, field::mem::GPA), [&Pb::Varint(RAM_BASE)]);
    assert_eq!(pb_get(&ram, field::mem::HPA), [&Pb::Varint(RAM_BASE)]);
    assert_eq!(pb_get(&ram, field::mem::SIZE), [&Pb::Varint(RAM_SIZE)]);
    assert_eq!(pb_get(&ram, field::mem::IS_PHYSMEM), [&Pb::Varint(1)]);
    // The vGIC.
    let placed_vgic = pb_message(&top, field::VGIC);
    let gicd = GICD_END - GICD_SIZE;
    let gicr = gicd - num_vcpus as u64 * GICR_FRAME_SIZE;
    assert_eq!(pb_get(&placed_vgic, field::vgic::GICD), [&Pb::Varint(gicd)]);
    assert_eq!(pb_get(&placed_vgic, field::vgic::GICR), [&Pb::Varint(gicr)]);
    assert!(pb_get(&placed_vgic, field::vgic::HAS_ITS)
        .iter()
        .all(|v| **v == Pb::Varint(0)));
    assert!(pb_get(&placed_vgic, field::vgic::ITS_PADDR).is_empty());
}

// E13.1: num_vcpus in [1, 12], else refused before CREATE_VM.
#[test]
fn e13_1_a_vcpu_count_outside_1_to_12_is_refused_before_create_vm() {
    for n in [0usize, 13, 14, 16, 255, 1000] {
        let fake = FakeHsm::new();
        let hyp = Acrn::with_hsm(Box::new(fake.handle()));
        assert!(AcrnVm::new(&hyp, VMID, n, ram()).is_err(), "{n}");
        assert!(fake.calls().is_empty(), "{n}: {:?}", fake.kinds());
    }
    for n in [1usize, 12] {
        let fake = FakeHsm::new();
        let _vm = vm_on(&fake, n);
        assert!(matches!(
            fake.calls()[..],
            [Call::CreateVm { vcpu_num, .. }] if vcpu_num as usize == n
        ));
    }
}

// The mapping of this process that holds `addr`: (start, end, VmFlags),
// from /proc/self/smaps.
fn mapping_of(addr: u64) -> Option<(u64, u64, String)> {
    let smaps = std::fs::read_to_string("/proc/self/smaps").unwrap();
    let mut found = None;
    for line in smaps.lines() {
        if let Some(flags) = line.strip_prefix("VmFlags:") {
            if let Some((start, end)) = found {
                return Some((start, end, flags.trim().to_string()));
            }
            continue;
        }
        if let Some((start, end)) = smaps_mapping_range(line) {
            found = (start <= addr && addr < end).then_some((start, end));
        }
    }
    None
}

// The address range a mapping's first smaps line starts with
// ("start-end ..."); None for the lines after it.
fn smaps_mapping_range(line: &str) -> Option<(u64, u64)> {
    let range = line.split_whitespace().next().unwrap_or("");
    let (start, end) = range.split_once('-')?;
    let start = u64::from_str_radix(start, 16).ok()?;
    let end = u64::from_str_radix(end, 16).ok()?;
    Some((start, end))
}

// E13.4: the ioreq buffer is one page, page-aligned, MADV_DONTFORK, and
// unmapped only after DESTROY_VM.
#[test]
fn e13_4_the_ioreq_page_is_one_aligned_dontfork_page_kept_until_destroy_vm() {
    let fake = FakeHsm::new();
    let vm = vm_on(&fake, 1);
    let Call::CreateVm { ioreq_buf, .. } = fake.calls()[0] else {
        panic!("{:?}", fake.kinds())
    };
    assert_eq!(ioreq_buf % PAGE, 0);
    let (start, end, flags) = mapping_of(ioreq_buf).expect("the ioreq page is mapped");
    // MADV_DONTFORK sets VM_DONTCOPY, which smaps shows as "dc" (proc(5)).
    // The mapping may be wider than the page: the kernel merges it with an
    // adjacent one of the same flags (another test's ioreq page).
    assert!(
        flags.split_whitespace().any(|f| f == "dc"),
        "VmFlags: {flags}"
    );
    assert!(start <= ioreq_buf && ioreq_buf + PAGE <= end);
    let mapped_at_destroy = Arc::new(Mutex::new(None));
    {
        let mapped = mapped_at_destroy.clone();
        fake.on_destroy_vm(move || *mapped.lock().unwrap() = Some(mapping_of(ioreq_buf)));
    }
    drop(vm);
    let at_destroy = mapped_at_destroy.lock().unwrap().take();
    assert!(
        matches!(at_destroy, Some(Some((s, e, _))) if s <= ioreq_buf && ioreq_buf + PAGE <= e),
        "{at_destroy:x?}"
    );
}

// E13.3: the reserved fields of the uapi structs the backend sends are 0,
// and later calls name the vmid CREATE_VM returned (here 11, not the 2
// asked for): the VM configuration and NOTIFY.
const HSM_CHOSEN_VMID: u16 = 11;

// A started VM whose CREATE_VM answered HSM_CHOSEN_VMID, after a doorbell
// and one served request, so that it has made an IOEVENTFD and a NOTIFY.
fn vm_after_every_call_kind(fake: &FakeHsm) -> AcrnVm {
    fake.answer_create_vm(HSM_CHOSEN_VMID, 2);
    let vm = configured_with_virtio(fake, 2);
    start_configured(&vm).unwrap();
    let evt = Event::new().unwrap();
    register(&vm, &evt, NOTIFY_A).unwrap();
    let vcpu = Arc::new(vm.create_acrn_vcpu(0).unwrap());
    fake.push_attach(Attach::Hand(vec![(0, mmio_slot(DIR_WRITE, UART, 1, 1))]));
    assert!(matches!(run_within(&vcpu), Ok(VcpuExit::Mmio)));
    vcpu.handle_mmio(&mut |_| Ok(())).unwrap();
    vm
}

// What `fields` takes from each call it matches, in call order.
fn fields_of<T>(fake: &FakeHsm, fields: impl Fn(&Call) -> Option<T>) -> Vec<T> {
    fake.calls().iter().filter_map(fields).collect()
}

#[test]
fn e13_3_create_vm_asks_for_the_vmid_with_reserved_fields_zero() {
    let fake = FakeHsm::new();
    let _vm = vm_after_every_call_kind(&fake);
    let creates = fields_of(&fake, |call| match *call {
        Call::CreateVm {
            vmid,
            reserved0,
            reserved1,
            ..
        } => Some((vmid, reserved0, reserved1)),
        _ => None,
    });
    assert_eq!(creates, [(VMID, 0, 0)], "{:?}", fake.kinds());
}

#[test]
fn e13_3_notify_names_the_returned_vmid_with_reserved_zero() {
    let fake = FakeHsm::new();
    let _vm = vm_after_every_call_kind(&fake);
    let notifies = fields_of(&fake, |call| match *call {
        Call::NotifyRequestFinish { vmid, reserved, .. } => Some((vmid, reserved)),
        _ => None,
    });
    assert_eq!(notifies, [(HSM_CHOSEN_VMID, 0)], "{:?}", fake.kinds());
}

#[test]
fn e13_3_the_ioeventfd_reserved_field_is_zero() {
    let fake = FakeHsm::new();
    let _vm = vm_after_every_call_kind(&fake);
    let ioeventfd_reserved = fields_of(&fake, |call| match *call {
        Call::Ioeventfd { reserved, .. } => Some(reserved),
        _ => None,
    });
    assert_eq!(ioeventfd_reserved, [0], "{:?}", fake.kinds());
}

#[test]
fn e13_3_the_vm_config_names_the_returned_vmid() {
    let fake = FakeHsm::new();
    let _vm = vm_after_every_call_kind(&fake);
    let configs = fields_of(&fake, |call| match call {
        Call::SetVmConfig(config) => Some(pb_fields(config)),
        _ => None,
    });
    assert_eq!(configs.len(), 1, "{:?}", fake.kinds());
    assert_eq!(
        pb_get(&configs[0], vm_config_proto::VMID),
        [&Pb::Varint(HSM_CHOSEN_VMID as u64)]
    );
}

// E10.9: nebula serves PSCI on SMC only, so create_fdt makes the /psci
// conduit "smc", whatever arch's create_psci_node chose.
#[test]
fn e10_9_create_fdt_makes_the_psci_conduit_smc() {
    for conduit_arch_chose in ["hvc", "smc"] {
        let mut fdt = Fdt::new(&[]);
        let psci = fdt.root_mut().subnode_mut("psci").unwrap();
        psci.set_prop("method", conduit_arch_chose).unwrap();
        super::use_smc_for_psci(&mut fdt).unwrap();
        let psci = fdt.get_node("/psci").unwrap();
        assert_eq!(psci.get_prop::<String>("method").unwrap(), "smc");
    }
}
