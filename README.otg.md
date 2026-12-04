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

## Local changes

* crosvm links the real libminijail and libcap, which the guest sysroot
  (Arm GNU Toolchain glibc 2.36) does not have, built for the guest by GN:
  `otg/minijail` builds `libminijail.a` from `third_party/minijail` (its
  Makefile's core objects and defaults; the syscall and constant tables made
  as AOSP's Android.bp makes them), and `//third_party/libcap` builds
  `libcap.a`. `BUILD.gn` sets `MINIJAIL_DO_NOT_BUILD`, minijail-sys's switch
  for a libminijail its user provides, so that minijail-sys generates its
  bindings with bindgen and the tree's libclang and leaves the link to
  `BUILD.gn`; it runs no Makefile and needs no host pkg-config. `base` and
  `devices` call libcap directly.

## Vendored crates

crosvm's crates.io dependencies are not in this repository: the build takes
them from `//third_party/crosvm-crates/vendor` (open-ddk/crosvm-crates),
which that repository's `vendor.py` makes from a copy of this `Cargo.lock`
with cargo-vendor-filterer, limited to the two platforms the build uses. A
change to `Cargo.lock` lands together with a crosvm-crates change that
records the new lock and its crates; see that repository's README.

crosvm's own `vendor/` directory is upstream source, not vendored crates.
