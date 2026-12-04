#!/usr/bin/env python3
# SPDX-License-Identifier: BSD-3-Clause

# Copyright 2026 Open Trust Group. All rights reserved.
# Use of this source code is governed by a BSD-style license that can be
# found in the LICENSE file.

"""Makes minijail's libsyscalls.gen.c or libconstants.gen.c for GN.

minijail generates both tables from the target's headers: gen_syscalls.c and
gen_constants.c include them, and gen_syscalls.sh / gen_constants.sh turn the
preprocessed result into C. This takes the same two steps AOSP's Android.bp
takes (libminijail_gen_syscall_obj, then the libminijail_gen_syscall
genrule): preprocess with the target compiler, `-dD -E`, then run minijail's
script, unchanged, on that output (its INFILE OUTFILE form).

  gen_table.py --cc CLANG --cflag FLAG... --src MINIJAIL_DIR \
      --name syscalls|constants --output OUT --depfile DEP
"""

import argparse
import os
import subprocess
import sys


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--cc", required=True)
    p.add_argument("--cflag", action="append", default=[])
    p.add_argument("--src", required=True)
    p.add_argument("--name", required=True, choices=["syscalls", "constants"])
    p.add_argument("--output", required=True)
    p.add_argument("--depfile", required=True)
    args = p.parse_args()

    source = os.path.join(args.src, "gen_%s.c" % args.name)
    preprocessed = args.output + ".i"
    subprocess.run(
        [args.cc] + args.cflag + ["-dD", "-E", source, "-o", preprocessed,
                                  "-MD", "-MF", args.depfile, "-MT", args.output],
        check=True)
    subprocess.run(
        ["sh", os.path.join(args.src, "gen_%s.sh" % args.name), preprocessed,
         args.output],
        check=True)
    os.remove(preprocessed)


if __name__ == "__main__":
    sys.exit(main())
