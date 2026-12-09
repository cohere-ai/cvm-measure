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
``cmdline`` reproduce the QEMU and OVMF below and one runtime-rs shim. On
another build they could still print plausible values that fail on real TDs,
so any other QEMU or OVMF is refused, and QEMU is checked before it is run.

This is a correctness gate, not an integrity check: it asks whether the models
follow this build, while the Kata release's provenance proves where the build
came from. So QEMU is identified by its source, the entry Kata's
``versions.yaml`` names in the release's tree. Its builds aren't reproducible,
so each Kata release would otherwise need a new binary hash for the same
QEMU. A binary swapped in a tree whose ``versions.yaml`` is unchanged is not
caught. OVMF carries no precise version (only "EDK II") and its build has
been byte-identical across Kata releases, so it is identified by sha384.

The shim is not read by this tool. The models follow runtime-rs at
cohere-ai/kata-containers 389a3721, which kata-host-v4.4.0-cohere.2 builds
unchanged; a shim change needs a live recheck.
"""

from __future__ import annotations

import hashlib
from pathlib import Path

# The QEMU binary Kata TDX runs, and the versions.yaml entry it is built from.
QEMU_BINARY = "qemu-system-x86_64-tdx-experimental"
QEMU_ENTRY = "qemu-tdx-experimental"
QEMU_SOURCES: dict[tuple[str, str], str] = {
    ("https://github.com/confidential-containers/qemu.git", "gpu-tdx-20260430"): (
        "the QEMU of kata-static 4.4.0 and of cohere-ai/kata-containers "
        "kata-host-v4.4.0-cohere.2 and -cohere.3 (commit 98b060da)"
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


def versions_entry(path: Path, name: str) -> dict[str, str]:
    """The scalar fields of one entry in Kata's versions.yaml.

    Read without a YAML parser, since this tool has no dependencies: the
    lines indented one level under the entry's ``name:`` line. Anything else
    yields an empty or partial entry, which the caller refuses.
    """
    lines = path.read_text().splitlines()
    starts = [i for i, line in enumerate(lines) if line.strip() == f"{name}:"]
    if len(starts) != 1:
        return {}
    start = lines[starts[0]]
    indent = len(start) - len(start.lstrip())
    fields: dict[str, str] = {}
    child_indent = None
    for line in lines[starts[0] + 1:]:
        if not line.strip():
            continue
        depth = len(line) - len(line.lstrip())
        if depth <= indent:
            break
        child_indent = child_indent or depth
        key, sep, value = line.strip().partition(":")
        if depth == child_indent and sep and value.strip():
            fields[key] = value.strip().strip("\"'")
    return fields


def check_qemu(path: Path, kata_dir: Path) -> None:
    if path.name != QEMU_BINARY:
        raise UnsupportedBuild(
            f"unsupported QEMU {path}: the models follow {QEMU_BINARY}"
        )
    versions = kata_dir / "versions.yaml"
    entry = versions_entry(versions, QEMU_ENTRY) if versions.is_file() else {}
    source = (entry.get("url", ""), entry.get("tag", ""))
    if source not in QEMU_SOURCES:
        raise UnsupportedBuild(
            f"unsupported QEMU source {source} for {path} ({versions} "
            f"{QEMU_ENTRY}); update cvm-measure with goldens for it"
        )


def check_ovmf(path: Path) -> None:
    _check(path, OVMF, "OVMF")
