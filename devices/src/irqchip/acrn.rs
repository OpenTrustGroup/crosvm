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
use crate::IrqChipAArch64;
use crate::IrqChipCap;
use crate::IrqEdgeEvent;
use crate::IrqEventIndex;
use crate::IrqEventSource;
use crate::IrqLevelEvent;
use crate::VcpuRunState;
use crate::AARCH64_GIC_NR_SPIS;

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
        IrqSource::Msi {
            address,
            data,
            pci_address,
        } => irq::Source::Msi {
            address,
            data,
            requester_id: pci_address.to_u32(),
        },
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
    use resources::PciAddress;

    use super::*;

    #[test]
    fn gsis_route_to_spis_and_msis_to_its_events() {
        let its = Some(0x4000_0000);
        assert_eq!(
            irqfd_target(
                &IrqSource::Irqchip {
                    chip: IrqSourceChip::Gic,
                    pin: 0,
                },
                its
            )
            .unwrap(),
            (32, u64::MAX)
        );
        let pci_address = PciAddress {
            bus: 0,
            dev: 2,
            func: 0,
        };
        let msi = |address| IrqSource::Msi {
            address,
            data: 3,
            pci_address,
        };
        assert_eq!(irqfd_target(&msi(0x4001_0040), its).unwrap(), (0x10, 3));
        // Not the ITS doorbell, or no ITS: refused.
        assert!(irqfd_target(&msi(0x4001_0000), its).is_err());
        assert!(irqfd_target(&msi(0x4001_0040), None).is_err());
        assert!(irqfd_target(
            &IrqSource::Irqchip {
                chip: IrqSourceChip::Ioapic,
                pin: 0,
            },
            its
        )
        .is_err());
    }
}
