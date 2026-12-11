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

QEMU builds are not reproducible, so a host release that rebuilds an unchanged
QEMU gets a new sha384. Host releases from cohere-ai/kata-containers therefore
also record QEMU's binary, source and build files in
``share/cohere/qemu-build.json``, and the configured QEMU is accepted under any
sha384 if the record names it and its source is in ``QEMU_SOURCES``.
The record is only as trustworthy as the tree it sits in: verify the host
release's provenance before measuring it.

The shim is not read by this tool. The models follow runtime-rs at
cohere-ai/kata-containers 389a3721, which kata-host-v4.4.0-cohere.2 builds
unchanged; a shim change needs a live recheck. kata-host-v4.4.0-cohere.3 changes
only how the shim loads its configuration (per-pod guests), and -cohere.4 builds
the same shim source. TDs on -cohere.4 matched MRTD and RTMR[0] for 1, 2, 4
and 8 GPUs; host -cohere.3 has not been rechecked live.
"""

from __future__ import annotations

import hashlib
import json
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
# (url, commit, build_files_sha256) as qemu-build.json records them.
# build_files_sha256 is the sha256 of `git ls-tree -r <tag> --` over the files
# assemble-host.sh lists, at the host release's tag.
QEMU_SOURCES: dict[tuple[str, str, str], str] = {
    (
        "https://github.com/confidential-containers/qemu.git",
        "98b060da3a4f92b2a994ead5b16a87e783baf77c",
        "90c3b68d502ade30b22a56d0f3b9e42fe1ddb42d9b19dded2922010c00c2cd98",
    ): (
        "confidential-containers/qemu 98b060da (gpu-tdx-20260430), built as in "
        "cohere-ai/kata-containers kata-host-v4.4.0-cohere.2 to -cohere.4"
    ),
}
OVMF: dict[str, str] = {
    "795ae36b475559b7a70cc8ae679e7f4e0e910949f0eea6030bf62d1f13a906556ea038b15186316d930624474788b1a4": (
        "kata-static 4.4.0 OVMF.inteltdx.fd (edk2-stable202608 IntelTdxX64)"
    ),
}


class UnsupportedBuild(Exception):
    pass


def _sha384(path: Path) -> str:
    h = hashlib.sha384()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _check(path: Path, supported: dict[str, str], what: str) -> None:
    digest = _sha384(path)
    if digest not in supported:
        raise UnsupportedBuild(
            f"unsupported {what} build {path} (sha384 {digest}); "
            "update cvm-measure with goldens for it"
        )


def _recorded_build(record: Path) -> tuple[str, tuple[str, str, str]]:
    try:
        data = json.loads(record.read_text())
        binary = data["binary"]
        source = (data["url"], data["commit"], data["build_files_sha256"])
    except (OSError, ValueError, KeyError, TypeError) as e:
        raise UnsupportedBuild(f"unreadable QEMU build record {record}: {e}") from e
    if not all(isinstance(v, str) for v in (binary, *source)):
        raise UnsupportedBuild(
            f"unreadable QEMU build record {record}: non-string field"
        )
    return binary, source


def check_qemu(path: Path, record: Path, configured: str) -> None:
    """Accept QEMU by its sha384, or else by ``record``.

    ``configured`` is QEMU's path as the Kata configuration names it, and
    ``path`` where it resolves. The record describes one binary, so it accepts
    no other QEMU in the tree.
    """
    digest = _sha384(path)
    if digest in QEMU:
        return
    if not record.exists():
        raise UnsupportedBuild(
            f"unsupported QEMU build {path} (sha384 {digest}) and no build "
            "record; update cvm-measure with goldens for it"
        )
    binary, source = _recorded_build(record)
    if binary != configured:
        raise UnsupportedBuild(
            f"unsupported QEMU build {path}: {record} describes {binary}, "
            f"not the configured {configured}"
        )
    if source not in QEMU_SOURCES:
        url, commit, build_files = source
        raise UnsupportedBuild(
            f"unsupported QEMU build {path}: {record} names {url} {commit} "
            f"with build files {build_files}; update cvm-measure with goldens for it"
        )


def check_ovmf(path: Path) -> None:
    _check(path, OVMF, "OVMF")
