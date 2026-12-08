#!/usr/bin/env bash
# SPDX-License-Identifier: BSD-3-Clause

# Copyright 2026 Open Trust Group. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

# OTG: regenerate acrn_sys bindgen bindings from the uapi/acrn.h that
# nebula's SOS HSM driver builds with. That header is not the mainline
# include/uapi/linux/acrn.h: nebula's HSM adds VM configuration, MMIO trap,
# doorbell and other calls to it. Set HSM_UAPI_DIR to the directory that
# holds it, in the SOS kernel tree the HSM is built in.

set -euo pipefail
# assume in hypervisor/src/acrn/acrn_sys
cd "$(dirname "${BASH_SOURCE[0]}")/../../../.."

source tools/impl/bindgen-common.sh

# The header uses the kernel-internal u64 and the C uint32_t in a few
# structs; map them to the uapi types the rest of it uses. The output opens
# with the SPDX line every file in this repository carries.
{
echo "// SPDX-License-Identifier: BSD-3-Clause"
echo
bindgen_generate \
    --blocklist-item='__kernel.*' \
    --blocklist-item='__BITS_PER_LONG' \
    --blocklist-item='__FD_SETSIZE' \
    --blocklist-item='_?IOC.*' \
    "${HSM_UAPI_DIR:?set HSM_UAPI_DIR to the directory of the HSM uapi/acrn.h}/acrn.h" \
    -- \
    -isystem "${BINDGEN_LINUX_ARM64_HEADERS}/include" \
    -Du64=__u64 \
    -Duint32_t=__u32 \
    | replace_linux_int_types
} > hypervisor/src/acrn/acrn_sys/bindings.rs
