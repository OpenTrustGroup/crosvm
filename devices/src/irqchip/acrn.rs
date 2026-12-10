// SPDX-License-Identifier: BSD-3-Clause

// Copyright 2026 Open Trust Group. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! OTG: the irqchip of a VM under nebula's HSM (`hypervisor::acrn`).
//!
//! nebula emulates the VM's GICv3, and an ITS for MSIs, itself. As with
//! GenieZone's in-kernel vGIC, the irqchip decides where (the layout
//! arch::aarch64 describes to the guest) and tells the VM, which hands it to
//! nebula. Interrupts reach the VM through the HSM's irqfds: each GSI routes
//! to a wired SPI, as KVM's default routing table has it, or to an ITS
//! device and event once a device routes it as an MSI.
//!
//! The HSM's irqfd has no level-triggered mode and no resample event, so a
//! level interrupt (PCI INTx) is registered as an edge one and its resample
//! event is never signalled. crosvm registers an INTx event for every PCI
//! device, whether or not the device uses it: run virtio-pci devices with
//! MSI-X only (`--disable-virtio-intx`), so that none does.

use std::collections::BTreeMap;
use std::sync::Arc;

use base::error;
use base::warn;
use base::Error;
use base::Event;
use base::Result;
use hypervisor::acrn::AcrnVm;
use hypervisor::acrn::AsyncWriter;
use hypervisor::acrn_core::irq;
use hypervisor::acrn_core::traps::Range;
use hypervisor::acrn_core::vgic;
#[cfg(target_arch = "aarch64")]
use hypervisor::DeviceKind;
use hypervisor::IrqRoute;
use hypervisor::IrqSource;
use hypervisor::IrqSourceChip;
use hypervisor::MPState;
use hypervisor::VcpuArch;
use libc::ENOTSUP;
use sync::Mutex;

use crate::Bus;
use crate::BusRange;
use crate::IrqChip;
#[cfg(target_arch = "aarch64")]
use crate::IrqChipAArch64;
use crate::IrqChipCap;
use crate::IrqEdgeEvent;
use crate::IrqEventIndex;
use crate::IrqEventSource;
use crate::IrqLevelEvent;
use crate::VcpuRunState;
#[cfg(target_arch = "aarch64")]
use crate::AARCH64_GIC_NR_SPIS;
// The host unit tests have no aarch64 irqchip to take it from: the value
// of irqchip/kvm/aarch64.rs (and of geniezone's and halla's copies).
#[cfg(not(target_arch = "aarch64"))]
const AARCH64_GIC_NR_SPIS: u32 = 32;

// What a GSI's route makes of an interrupt, for the HSM, as
// acrn_core::irq::msi_entry decides it (spec E14): a GIC pin as a wired SPI,
// an MSI the guest programmed for the ITS as an ITS event of the device's
// requester ID (as KVM_MSI_VALID_DEVID gives it). `its` is where the VM's
// ITS is, if it has one. Returns the irqfd's (msi_addr, msi_data).
fn irqfd_target(source: &IrqSource, its: Option<u64>) -> Result<(u64, u64)> {
    let source = match *source {
        IrqSource::Irqchip {
            chip: IrqSourceChip::Gic,
            pin,
        } => irq::Source::Gic { pin },
        IrqSource::Irqchip { .. } => irq::Source::OtherChip,
        #[cfg(target_arch = "aarch64")]
        IrqSource::Msi {
            address,
            data,
            pci_address,
        } => irq::Source::Msi {
            address,
            data,
            requester_id: pci_address.to_u32(),
        },
        // Only in the host unit tests: off aarch64 an MSI carries no
        // requester ID, so no ITS event can be named.
        #[cfg(not(target_arch = "aarch64"))]
        IrqSource::Msi { .. } => {
            error!("acrn: an MSI with no requester ID");
            return Err(Error::new(ENOTSUP));
        }
    };
    irq::msi_entry(source, its).map_err(|e| {
        error!("acrn: {}", e);
        Error::new(ENOTSUP)
    })
}

// A GIC pin, as KVM's default routing table routes GSI `pin` to it.
fn gic_pin(pin: u32) -> IrqSource {
    IrqSource::Irqchip {
        chip: IrqSourceChip::Gic,
        pin,
    }
}

// KVM's default routing table: GSI n is SPI n, for every SPI arch
// describes.
fn default_routes() -> BTreeMap<u32, IrqSource> {
    (0..AARCH64_GIC_NR_SPIS)
        .map(|pin| (pin, gic_pin(pin)))
        .collect()
}

// Bus ranges as acrn_core describes ranges.
fn acrn_ranges(bus_ranges: impl IntoIterator<Item = BusRange>) -> impl Iterator<Item = Range> {
    bus_ranges.into_iter().map(|range| Range {
        base: range.base,
        size: range.len,
    })
}

/// The irqchip of an `AcrnVm`: a GSI routing table and the irqfds the HSM
/// raises for it.
pub struct AcrnIrqChip {
    vm: Arc<AcrnVm>,
    // Where the VM's ITS is, if it has one.
    its: Option<u64>,
    routes: Mutex<BTreeMap<u32, IrqSource>>,
    // The events registered for each GSI, re-pointed when its route changes.
    events: Mutex<Vec<(u32, Event)>>,
}

impl AcrnIrqChip {
    /// Places the vGIC nebula is to emulate for `num_vcpus` vCPUs, with an
    /// ITS if `allow_vgic_its`, at the addresses arch::aarch64 describes.
    pub fn new(vm: Arc<AcrnVm>, num_vcpus: usize, allow_vgic_its: bool) -> Result<Self> {
        let vgic = vgic::place(num_vcpus, allow_vgic_its).map_err(|e| {
            error!("acrn: {}", e);
            Error::new(libc::EINVAL)
        })?;
        vm.set_vgic(vgic);
        Ok(AcrnIrqChip {
            vm,
            its: vgic.its_paddr,
            routes: Mutex::new(default_routes()),
            events: Mutex::new(Vec::new()),
        })
    }

    // Points every event of `gsi` at its current route, or at nothing if it
    // has none.
    fn repoint_events_of(&self, gsi: u32) -> Result<()> {
        let routes = self.routes.lock();
        for (_, event) in self.events.lock().iter().filter(|(g, _)| *g == gsi) {
            self.vm.unregister_irqfd(event)?;
            if let Some(source) = routes.get(&gsi) {
                let target = irqfd_target(source, self.its)?;
                self.vm.register_irqfd(event, target)?;
            }
        }
        Ok(())
    }

    // Replaces the whole routing table with `routes`; returns every GSI
    // whose route may have changed: those of the old table and the new.
    fn replace_routes(&self, routes: &[IrqRoute]) -> Vec<u32> {
        let mut table = self.routes.lock();
        let mut gsis: Vec<u32> = table.keys().copied().collect();
        *table = routes.iter().map(|r| (r.gsi, r.source)).collect();
        gsis.extend(table.keys().copied());
        gsis
    }

    // Points `trigger` at the route of `irq` and keeps it with that GSI.
    fn register_trigger(&self, irq: u32, trigger: &Event) -> Result<()> {
        let event = trigger.try_clone()?;
        if let Some(source) = self.routes.lock().get(&irq) {
            let target = irqfd_target(source, self.its)?;
            self.vm.register_irqfd(&event, target)?;
        }
        self.events.lock().push((irq, event));
        Ok(())
    }

    fn unregister_trigger(&self, irq: u32, trigger: &Event) -> Result<()> {
        self.events
            .lock()
            .retain(|(gsi, event)| !(*gsi == irq && event == trigger));
        self.vm.unregister_irqfd(trigger)
    }

    fn check_route(&self, route: &IrqRoute) -> Result<()> {
        irqfd_target(&route.source, self.its).map(|_| ())
    }
}

impl IrqChip for AcrnIrqChip {
    // nebula runs the vCPUs; there is nothing to track.
    fn add_vcpu(&self, _vcpu_id: usize, _vcpu: Arc<dyn VcpuArch>) -> Result<()> {
        Ok(())
    }

    fn register_edge_irq_event(
        &self,
        irq: u32,
        irq_event: &IrqEdgeEvent,
        _source: IrqEventSource,
    ) -> Result<Option<IrqEventIndex>> {
        self.register_trigger(irq, irq_event.get_trigger())?;
        Ok(None)
    }

    fn unregister_edge_irq_event(&self, irq: u32, irq_event: &IrqEdgeEvent) -> Result<()> {
        self.unregister_trigger(irq, irq_event.get_trigger())
    }

    fn register_level_irq_event(
        &self,
        irq: u32,
        irq_event: &IrqLevelEvent,
        _source: IrqEventSource,
    ) -> Result<Option<IrqEventIndex>> {
        // Edge-only: the HSM has no resample. See the module comment.
        warn!(
            "acrn: GSI {} is level-triggered, which the HSM raises as an edge",
            irq
        );
        self.register_trigger(irq, irq_event.get_trigger())?;
        Ok(None)
    }

    fn unregister_level_irq_event(&self, irq: u32, irq_event: &IrqLevelEvent) -> Result<()> {
        self.unregister_trigger(irq, irq_event.get_trigger())
    }

    fn route_irq(&self, route: IrqRoute) -> Result<()> {
        self.check_route(&route)?;
        let gsi = route.gsi;
        self.routes.lock().insert(gsi, route.source);
        self.repoint_events_of(gsi)
    }

    fn set_irq_routes(&self, routes: &[IrqRoute]) -> Result<()> {
        for route in routes {
            self.check_route(route)?;
        }
        for gsi in self.replace_routes(routes) {
            self.repoint_events_of(gsi)?;
        }
        Ok(())
    }

    /// The HSM watches the irqfds itself, so the main thread has nothing to
    /// wait for.
    fn irq_event_tokens(&self) -> Result<Vec<(IrqEventIndex, IrqEventSource, Event)>> {
        Ok(Vec::new())
    }

    fn service_irq(&self, _irq: u32, _level: bool) -> Result<()> {
        Err(Error::new(ENOTSUP))
    }

    fn service_irq_event(&self, _event_index: IrqEventIndex) -> Result<()> {
        Err(Error::new(ENOTSUP))
    }

    fn broadcast_eoi(&self, _vector: u8) -> Result<()> {
        Err(Error::new(ENOTSUP))
    }

    /// nebula injects every interrupt.
    fn inject_interrupts(&self, _vcpu: &dyn VcpuArch) -> Result<()> {
        Ok(())
    }

    fn halted(&self, _vcpu_id: usize) {}

    fn wait_until_runnable(&self, _vcpu: &dyn VcpuArch) -> Result<VcpuRunState> {
        // nebula blocks the vCPUs; the thread serving a vCPU's ioreqs can
        // always wait for the next one.
        Ok(VcpuRunState::Runnable)
    }

    fn kick_halted_vcpus(&self) {}

    fn get_mp_state(&self, _vcpu_id: usize) -> Result<MPState> {
        Err(Error::new(ENOTSUP))
    }

    fn set_mp_state(&self, _vcpu_id: usize, _state: &MPState) -> Result<()> {
        Err(Error::new(ENOTSUP))
    }

    /// Every device is on the buses: hands the VM their ranges, which
    /// nebula is to trap when it starts (spec E9a.2), and the MMIO bus, for
    /// doorbell writes. There is no port I/O on arm64; a second call is
    /// refused.
    fn finalize_devices(
        self: Arc<Self>,
        _resources: &mut resources::SystemAllocator,
        io_bus: &Bus,
        mmio_bus: &Bus,
    ) -> Result<()> {
        // acrn refuses port I/O ranges, which an arm64 VM has none of.
        let pio_range_count = io_bus.ranges().len();
        let mmio_ranges = acrn_ranges(mmio_bus.ranges());
        self.vm.set_served_mmio(pio_range_count, mmio_ranges)?;
        // Doorbell writes no ioeventfd took reach their device through the
        // bus (spec E16.7).
        let doorbell_bus = mmio_bus.clone();
        let write_to_bus: AsyncWriter = Box::new(move |addr, data| doorbell_bus.write(addr, data));
        self.vm.set_async_writer(write_to_bus);
        Ok(())
    }

    fn process_delayed_irq_events(&self) -> Result<()> {
        Ok(())
    }

    fn irq_delayed_event_token(&self) -> Result<Option<Event>> {
        Ok(None)
    }

    fn check_capability(&self, _c: IrqChipCap) -> bool {
        false
    }
}

#[cfg(target_arch = "aarch64")]
impl IrqChipAArch64 for AcrnIrqChip {
    fn get_vgic_version(&self) -> DeviceKind {
        DeviceKind::ArmVgicV3
    }

    fn has_vgic_its(&self) -> bool {
        self.its.is_some()
    }

    fn finalize(&self) -> Result<()> {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use hypervisor::acrn::fakes::Call;
    use hypervisor::acrn::fakes::FakeHsm;
    use hypervisor::acrn::Acrn;
    #[cfg(target_arch = "aarch64")]
    use resources::PciAddress;
    use vm_control::PlatformDeviceId;
    use vm_memory::GuestAddress;
    use vm_memory::GuestMemory;

    use super::*;

    // A device that is only an address range on a bus.
    struct Placeholder;

    impl crate::BusDevice for Placeholder {
        fn debug_label(&self) -> String {
            "placeholder".to_owned()
        }

        fn device_id(&self) -> vm_control::DeviceId {
            PlatformDeviceId::DebugConsole.into()
        }
    }

    impl crate::Suspendable for Placeholder {}

    // A bus of placeholder devices at `ranges` (base, length).
    fn bus_of(bus_type: crate::BusType, ranges: &[(u64, u64)]) -> Bus {
        let bus = Bus::new(bus_type);
        for &(base, len) in ranges {
            bus.insert(Arc::new(Mutex::new(Placeholder)), base, len)
                .unwrap();
        }
        bus
    }

    // finalize_devices takes an allocator, which acrn never uses: any will do.
    fn allocator() -> resources::SystemAllocator {
        use resources::AddressRange;
        resources::SystemAllocator::new(
            resources::SystemAllocatorConfig {
                io: None,
                low_mmio: AddressRange {
                    start: 0x2000_0000,
                    end: 0x2fff_ffff,
                },
                high_mmio: AddressRange {
                    start: 0x1_0000_0000,
                    end: 0x1_0fff_ffff,
                },
                platform_mmio: None,
                first_irq: 5,
            },
            None,
            &[],
        )
        .unwrap()
    }

    // E9a.2: AcrnIrqChip::finalize_devices forwards every mmio_bus range
    // unchanged; it refuses a non-empty io_bus (no PIO on arm64) and a
    // second call (the snapshot is taken once).
    #[test]
    fn e9a_2_finalize_devices_forwards_every_mmio_range_unchanged() {
        use hypervisor::acrn::fakes::served_mmio;
        use hypervisor::acrn_core::traps::Range as AcrnRange;

        // The RTC, a UART, the PCI CAM and two BARs, one of a size that
        // is no multiple of a page.
        let mmio = [
            (0x2000, 0x1000),
            (0x3f8, 8),
            (0x1_0000, 0x100_0000),
            (0x200_0000, 0x4000),
            (0x200_8000, 0x1001),
        ];
        let mut want: Vec<AcrnRange> = mmio
            .iter()
            .map(|&(base, size)| AcrnRange { base, size })
            .collect();
        want.sort_by_key(|r| r.base);
        let mmio_bus = bus_of(crate::BusType::Mmio, &mmio);
        let io_bus = bus_of(crate::BusType::Io, &[]);

        let fake = FakeHsm::new();
        let chip = Arc::new(chip_on(&fake));
        assert_eq!(served_mmio(&chip.vm), None);
        chip.clone()
            .finalize_devices(&mut allocator(), &io_bus, &mmio_bus)
            .unwrap();
        assert_eq!(served_mmio(&chip.vm), Some(want.clone()));
        // Once only, and the snapshot stays as it was.
        let more = bus_of(crate::BusType::Mmio, &[(0x300_0000, 0x1000)]);
        assert!(chip
            .clone()
            .finalize_devices(&mut allocator(), &io_bus, &more)
            .is_err());
        assert_eq!(served_mmio(&chip.vm), Some(want));

        // Port I/O on the bus: refused, nothing taken.
        let chip = Arc::new(chip_on(&FakeHsm::new()));
        let io_bus = bus_of(crate::BusType::Io, &[(0x3f8, 8)]);
        assert!(chip
            .clone()
            .finalize_devices(&mut allocator(), &io_bus, &mmio_bus)
            .is_err());
        assert_eq!(served_mmio(&chip.vm), None);
    }

    // An irqchip for one vCPU, no ITS, on a VM of the fake HSM.
    fn chip_on(fake: &FakeHsm) -> AcrnIrqChip {
        const VMID: u16 = 2;
        const NUM_VCPUS: usize = 1;
        const RAM: (GuestAddress, u64) = (GuestAddress(0x8000_0000), 0x40_0000);
        let acrn = Acrn::with_hsm(Box::new(fake.handle()));
        let guest_memory = GuestMemory::new(&[RAM]).unwrap();
        let vm = AcrnVm::new(&acrn, VMID, NUM_VCPUS, guest_memory).unwrap();
        let allow_vgic_its = false;
        AcrnIrqChip::new(Arc::new(vm), NUM_VCPUS, allow_vgic_its).unwrap()
    }

    fn irq_event_source() -> IrqEventSource {
        IrqEventSource {
            device_id: PlatformDeviceId::DebugConsole.into(),
            queue_id: 0,
            device_name: "test".to_owned(),
        }
    }

    // The HSM's irqfd calls so far: (fd, deassign, msi_addr, msi_data).
    fn irqfds(fake: &FakeHsm) -> Vec<(i32, bool, u64, u64)> {
        // ACRN_IRQFD_FLAG_DEASSIGN (uapi/acrn.h), written out here.
        const DEASSIGN_FLAG: u32 = 1;
        fake.calls()
            .into_iter()
            .filter_map(|c| match c {
                Call::Irqfd {
                    fd,
                    flags,
                    msi_addr,
                    msi_data,
                } => {
                    let deassign = flags & DEASSIGN_FLAG != 0;
                    Some((fd, deassign, msi_addr, msi_data))
                }
                _ => None,
            })
            .collect()
    }

    // What each eventfd raises after these calls, as the HSM keeps it: an
    // assign gives the eventfd its target, a deassign takes it away. An
    // eventfd assigned again before a deassign would be refused (the HSM
    // keeps one irqfd per eventfd), so that fails here.
    fn targets(calls: &[(i32, bool, u64, u64)]) -> BTreeMap<i32, (u64, u64)> {
        let mut targets = BTreeMap::new();
        for &(fd, deassign, addr, data) in calls {
            if deassign {
                targets.remove(&fd);
                continue;
            }
            let earlier = targets.insert(fd, (addr, data));
            assert!(earlier.is_none(), "fd {fd} assigned twice");
        }
        targets
    }

    // The msi_data of an irqfd that raises a wired SPI (uapi/acrn.h): all
    // ones. Its msi_addr is the SPI's INTID, 32 + the pin.
    const WIRED_SPI: u64 = u64::MAX;
    const FIRST_SPI_INTID: u64 = 32;

    // The HSM's (msi_addr, msi_data) for an irqfd raising SPI `pin`.
    fn wired_spi(pin: u64) -> (u64, u64) {
        (FIRST_SPI_INTID + pin, WIRED_SPI)
    }

    // E14.6: default table GSI n -> SPI n; set_irq_routes replaces all
    // routes; an event on a GSI with no route raises nothing; after a
    // route change every event of that GSI targets the new route.
    #[test]
    fn e14_6_gsi_routes_and_route_changes_repoint_every_event() {
        // The default table: GSI n is SPI n for the 32 SPIs arch describes
        // (AARCH64_GIC_NR_SPIS); past them, no route.
        const LAST_DEFAULT_GSI: u32 = 31;
        const FIRST_GSI_WITHOUT_ROUTE: u32 = 32;
        const GSI: u32 = 3;
        let fake = FakeHsm::new();
        let chip = chip_on(&fake);
        let first_event_of_gsi = IrqEdgeEvent::new().unwrap();
        let second_event_of_gsi = IrqEdgeEvent::new().unwrap();
        let last_default_gsi_event = IrqEdgeEvent::new().unwrap();
        let unrouted_gsi_event = IrqEdgeEvent::new().unwrap();
        chip.register_edge_irq_event(GSI, &first_event_of_gsi, irq_event_source())
            .unwrap();
        chip.register_edge_irq_event(GSI, &second_event_of_gsi, irq_event_source())
            .unwrap();
        chip.register_edge_irq_event(
            LAST_DEFAULT_GSI,
            &last_default_gsi_event,
            irq_event_source(),
        )
        .unwrap();
        chip.register_edge_irq_event(
            FIRST_GSI_WITHOUT_ROUTE,
            &unrouted_gsi_event,
            irq_event_source(),
        )
        .unwrap();
        let calls = irqfds(&fake);
        assert_eq!(calls.len(), 3, "{calls:x?}");
        let first_fd = calls[0].0;
        let second_fd = calls[1].0;
        let last_default_fd = calls[2].0;
        let last_default_spi = wired_spi(LAST_DEFAULT_GSI.into());
        assert_eq!(
            targets(&calls),
            BTreeMap::from([
                (first_fd, wired_spi(GSI.into())),
                (second_fd, wired_spi(GSI.into())),
                (last_default_fd, last_default_spi),
            ])
        );

        // One route changes: both events of GSI 3 follow it, GSI 31 stays.
        const NEW_PIN: u32 = 9;
        chip.route_irq(IrqRoute {
            gsi: GSI,
            source: gic_pin(NEW_PIN),
        })
        .unwrap();
        let calls = irqfds(&fake);
        assert_eq!(
            targets(&calls),
            BTreeMap::from([
                (first_fd, wired_spi(NEW_PIN.into())),
                (second_fd, wired_spi(NEW_PIN.into())),
                (last_default_fd, last_default_spi),
            ])
        );

        // The whole table is replaced: GSI 3 and 31 lose their routes and
        // raise nothing; GSI 32 gains one, and its event follows it.
        const PIN_OF_GSI_32: u32 = 10;
        chip.set_irq_routes(&[IrqRoute {
            gsi: FIRST_GSI_WITHOUT_ROUTE,
            source: gic_pin(PIN_OF_GSI_32),
        }])
        .unwrap();
        let calls = irqfds(&fake);
        let now = targets(&calls);
        assert_eq!(now.len(), 1, "{now:x?}");
        let (fd, target) = now.into_iter().next().unwrap();
        assert!(![first_fd, second_fd, last_default_fd].contains(&fd));
        assert_eq!(target, wired_spi(PIN_OF_GSI_32.into()));

        // An event registered on a GSI with no route raises nothing.
        let calls_before = irqfds(&fake).len();
        let late_event = IrqEdgeEvent::new().unwrap();
        chip.register_edge_irq_event(GSI, &late_event, irq_event_source())
            .unwrap();
        assert_eq!(irqfds(&fake).len(), calls_before);

        // A route the HSM cannot deliver is refused and changes nothing.
        let refused = IrqRoute {
            gsi: 32,
            source: IrqSource::Irqchip {
                chip: IrqSourceChip::Ioapic,
                pin: 0,
            },
        };
        assert!(chip.route_irq(refused).is_err());
        assert!(chip.set_irq_routes(&[refused]).is_err());
        assert_eq!(irqfds(&fake).len(), calls_before);
    }

    #[cfg(target_arch = "aarch64")]
    #[test]
    fn gsis_route_to_spis_and_msis_to_its_events() {
        const ITS: u64 = 0x4000_0000;
        // GITS_TRANSLATER, the ITS doorbell: ITS + 64 KiB + 0x40.
        const ITS_TRANSLATER: u64 = ITS + 0x1_0040;
        const EVENT_ID: u32 = 3;
        let its = Some(ITS);
        assert_eq!(irqfd_target(&gic_pin(0), its).unwrap(), wired_spi(0));
        let pci_address = PciAddress {
            bus: 0,
            dev: 2,
            func: 0,
        };
        // Bus 0, device 2, function 0: (2 << 3).
        let requester_id: u64 = 0x10;
        let msi = |address| IrqSource::Msi {
            address,
            data: EVENT_ID,
            pci_address,
        };
        assert_eq!(
            irqfd_target(&msi(ITS_TRANSLATER), its).unwrap(),
            (requester_id, EVENT_ID.into())
        );
        // Not the ITS doorbell (the start of its translation frame), or
        // no ITS: refused.
        let translation_frame = ITS + 0x1_0000;
        assert!(irqfd_target(&msi(translation_frame), its).is_err());
        assert!(irqfd_target(&msi(ITS_TRANSLATER), None).is_err());
        let ioapic_pin = IrqSource::Irqchip {
            chip: IrqSourceChip::Ioapic,
            pin: 0,
        };
        assert!(irqfd_target(&ioapic_pin, its).is_err());
    }
}
