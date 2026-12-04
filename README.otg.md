<!-- SPDX-License-Identifier: BSD-3-Clause -->

<!-- Copyright 2026 Open Trust Group. All rights reserved. -->

# crosvm for nebula

Upstream crosvm, built in-tree as the SOS-side device model for the
nebula `/dev/acrn_hsm` evaluation (Jira OT-274). It is built for the
guest-linux toolchain and runs inside a nebula guest; see `BUILD.gn`.

* Upstream: https://chromium.googlesource.com/crosvm/crosvm
* Revision: `0e9c99daf64e6f5f57f416fa5cfb949f3199c48b` (2026-10-12),
  with `third_party/minijail` at `7845d89927a82dbdcdee6276837cd0978f69ba19`.
* License: BSD-3-Clause (`LICENSE`); minijail is BSD-3-Clause too.

OTG's commits sit on upstream's own history at that revision: every
local change is its own commit after it, and each source edit carries an
`OTG:` comment. `third_party/minijail` is upstream's submodule path; the
NORA-dev manifest checks out minijail there, at the commit the submodule
names (a jiri project, as jiri does not fetch submodules).
