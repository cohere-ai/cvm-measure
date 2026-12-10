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

"""The QEMU and OVMF builds the ported models were checked against.

The TD HOB, ``ovmf_init``, ``pcialloc``, the SMBIOS filter, ``kata_argv`` and
``cmdline`` reproduce the OVMF and QEMU builds below and one runtime-rs shim.
On another build they could still print plausible values that fail on real
TDs, so any other QEMU or OVMF is refused, and QEMU is checked before it is
run. The binaries carry no precise version (QEMU reports "11.0.0
(kata-static-tdx-experimental)", OVMF only "EDK II"), so builds are identified
by sha384.

The shim is not read by this tool. The models follow runtime-rs at
cohere-ai/kata-containers 389a3721, which kata-host-v4.4.0-cohere.2 builds
unchanged; a shim change needs a live recheck. kata-host-v4.4.0-cohere.3 changes
only how the shim loads its configuration (per-pod guests) and has not been
rechecked live.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

QEMU: dict[str, str] = {
    "e2583c6a7a3b88fb8cfaf607981c6fb8a7e573100132a1274bcfda982575da09e5c38e2b3febf16317fc9ca9bb34298e": (
        "kata-static 4.4.0 qemu-system-x86_64-tdx-experimental "
        "(confidential-containers/qemu gpu-tdx-20260430)"
    ),
    "87cd1efca4cb901896e4aa6d679c2396536920a78c8851adc9672605736d3a2040f56045613e09838f9154f919e959db": (
        "cohere-ai/kata-containers kata-host-v4.4.0-cohere.2 "
        "qemu-system-x86_64-tdx-experimental "
        "(confidential-containers/qemu 98b060da, the gpu-tdx-20260430 branch)"
    ),
    # The QEMU build is not reproducible: -cohere.3 builds the same source with
    # the same build files as -cohere.2, into a different binary.
    "d2ab950a39b9f960f8feba5e820a95683302978e48315e440240659c737cfb5ca38bd8b3d903601910aeae5903ed6198": (
        "cohere-ai/kata-containers kata-host-v4.4.0-cohere.3 "
        "qemu-system-x86_64-tdx-experimental "
        "(confidential-containers/qemu 98b060da, the gpu-tdx-20260430 branch)"
    ),
}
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


def check_qemu(path: Path) -> None:
    _check(path, QEMU, "QEMU")


def check_ovmf(path: Path) -> None:
    _check(path, OVMF, "OVMF")
