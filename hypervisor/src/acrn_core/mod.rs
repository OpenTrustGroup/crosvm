// SPDX-License-Identifier: BSD-3-Clause

// Copyright 2026 Open Trust Group. All rights reserved.
// Use of this source code is governed by a BSD-style license that can be
// found in the LICENSE file.

//! OTG: the logic of `acrn` that decides on what the guest hands in,
//! kept free of the HSM, the bus and threads so that it builds and is
//! verified on any host: Kani proofs in each module, fuzz targets in
//! fuzz/fuzz_targets/acrn_*_fuzzer.rs, unit tests.

// The HSM's uapi/acrn.h, as bindgen renders it (acrn/acrn_sys/bindgen.sh).
// Built here, on every host, so that the layout acrn_core decides on is
// checked against the header itself rather than against numbers typed in
// by hand; acrn::acrn_sys re-exports it for the backend.
#[path = "../acrn/acrn_sys/bindings.rs"]
pub mod bindings;
pub mod fdt;
pub mod ioevent;
pub mod ioreq;
pub mod irq;
pub mod layout;
pub mod traps;
pub mod vgic;
pub mod vm_config;
