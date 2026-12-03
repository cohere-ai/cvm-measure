# Copyright 2026 Cohere, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.

"""The OVMF builds the ported models were checked against.

The TD HOB, ``ovmf_init``, ``pcialloc``, the SMBIOS filter, ``kata_argv`` and
``cmdline`` reproduce one OVMF, one QEMU and one runtime-rs shim. On another
build they could still print plausible values that fail on real TDs, so any
other OVMF is refused. OVMF carries no precise version (only "EDK II"), so
builds are identified by sha384.

This is a correctness gate, not an integrity check. QEMU is not gated for now:
its builds are not reproducible, so one source gives a different sha384 per
release. It is to be gated by the QEMU source Kata's versions.yaml names.

The shim is not read by this tool. The models follow runtime-rs at
cohere-ai/kata-containers 389a3721; a shim change needs a live recheck.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

OVMF: dict[str, str] = {
    "795ae36b475559b7a70cc8ae679e7f4e0e910949f0eea6030bf62d1f13a906556ea038b15186316d930624474788b1a4": (
        "kata-static 4.4.0 OVMF.inteltdx.fd (edk2-stable202608 IntelTdxX64)"
    ),
}


class UnsupportedBuild(Exception):
    pass


def _check(path: Path, supported: dict[str, str], what: str) -> None:
    h = hashlib.sha384()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    if h.hexdigest() not in supported:
        raise UnsupportedBuild(
            f"unsupported {what} build {path} (sha384 {h.hexdigest()}); "
            "update cvm-measure with goldens for it"
        )


def check_ovmf(path: Path) -> None:
    _check(path, OVMF, "OVMF")
