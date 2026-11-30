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

"""Kata TDX registers against a live oke-us-phx-1-cc-prod pod VM.

Tests that read Kata release artifacts need KATA_TDX_ROOT set to a directory
holding the extracted kata-static 4.4.0 tarball (the ``opt/kata`` tree), which
covers MRTD and RTMR[0]. The full-register test also needs the kernel and
rootfs rebuilt for the 620 driver extracted over it, and skips otherwise.
Tests that run its QEMU need a
linux/amd64 host, or KATA_TDX_QEMU_WRAPPER set to a command prefix that runs
the binary at the same path, for example
``docker run --rm -i --platform linux/amd64 -v /data/kata:/data/kata:ro ubuntu:24.04``.
"""

from __future__ import annotations

import hashlib
import json
import os
import platform as host
import shlex
import shutil
import struct
import sys
from pathlib import Path
from typing import Any

import pytest

from cvm_measure.kata_tdx import pcialloc, qemu, tdhob
from cvm_measure.kata_tdx.platform import Platform, load_platform

from .conftest import FIXTURES_DIR

REPO = Path(__file__).parent.parent
PLATFORM = REPO / "platforms" / "oci-bm-gpu-b200-emr-c06f2.json"
GOLDEN = json.loads((FIXTURES_DIR / "golden" / "kata-tdx-oci-b200.json").read_text())
SHAPES = GOLDEN["shapes"]
RELEASE_CONFIG = "opt/kata/share/defaults/kata-containers/runtime-rs/configuration-qemu-nvidia-gpu-tdx-runtime-rs.toml"
OVMF = "opt/kata/share/ovmf/OVMF.inteltdx.fd"
QEMU = "opt/kata/bin/qemu-system-x86_64-tdx-experimental"
KERNEL = "opt/kata/share/kata-containers/vmlinuz-6.18.62-211-nvidia-gpu"
B200_HOLE64_END = {
    0: 0x3840_0002_0000,
    1: 0x3880_0002_0000,
    2: 0x38F8_0002_0000,
    4: 0x39E8_0002_0000,
    8: 0x3BC0_0602_0000,
}

needs_tomllib = pytest.mark.skipif(
    sys.version_info < (3, 11), reason="tomllib needs Python 3.11"
)


def _shape_id(shape: dict[str, Any]) -> str:
    return f"{shape['gpus']}gpu-{shape['vcpus']}cpu"


@pytest.fixture(scope="module")
def platform() -> Platform:
    return load_platform(PLATFORM)


def _matches_golden(root: Path, rel: str) -> bool:
    digest = GOLDEN["artifacts_sha384"][rel]
    return hashlib.sha384((root / rel).read_bytes()).hexdigest() == digest


@pytest.fixture(scope="module")
def kata_root() -> Path:
    """The kata-static release: OVMF and QEMU, which MRTD and RTMR[0] depend on."""
    root = os.environ.get("KATA_TDX_ROOT", "")
    if not root:
        pytest.skip("KATA_TDX_ROOT is not set")
    path = Path(root)
    for rel in (OVMF, QEMU):
        if not _matches_golden(path, rel):
            pytest.fail(
                f"{path / rel} is not the artifact the golden values were measured with"
            )
    return path


@pytest.fixture(scope="module")
def nvidia_620_kernel(kata_root: Path) -> None:
    """RTMR[1] and RTMR[2] need the kernel and rootfs rebuilt for the 620 driver."""
    if not _matches_golden(kata_root, KERNEL):
        pytest.skip(f"{KERNEL} is the release's, not the 620-driver rebuild")


@pytest.fixture(scope="module")
def qemu_wrapper() -> list[str]:
    wrapper = shlex.split(os.environ.get("KATA_TDX_QEMU_WRAPPER", ""))
    if not wrapper and (sys.platform != "linux" or host.machine() != "x86_64"):
        pytest.skip("Kata's QEMU needs linux/amd64 or KATA_TDX_QEMU_WRAPPER")
    return wrapper


@pytest.fixture(scope="module")
def kata_config(kata_root: Path, tmp_path_factory: pytest.TempPathFactory) -> Path:
    if sys.version_info < (3, 11):
        pytest.skip("tomllib needs Python 3.11")
    cfg_dir = tmp_path_factory.mktemp("kata-config")
    config = cfg_dir / "configuration.toml"
    shutil.copy(kata_root / RELEASE_CONFIG, config)
    shutil.copytree(FIXTURES_DIR / "kata-tdx" / "config.d", cfg_dir / "config.d")
    return config


# -- No artifacts needed ---------------------------------------------------------


class TestPlatform:
    def test_b200(self, platform: Platform) -> None:
        assert platform.cpuid_1_eax == 0xC06F2
        assert platform.gpu_bars == (256 << 30, 64 << 20, 32 << 20)

    def test_rejects_non_power_of_two_bar(self, tmp_path: Path) -> None:
        data = json.loads(PLATFORM.read_text())
        data["gpu_bars"] = ["3GiB"]
        (tmp_path / "p.json").write_text(json.dumps(data))
        with pytest.raises(ValueError, match="power of two"):
            load_platform(tmp_path / "p.json")


class TestE820:
    def test_split_above_lowmem(self) -> None:
        assert tdhob.q35_e820_ram(396032 << 20) == [
            (0, 2 << 30),
            (4 << 30, (396032 << 20) - (2 << 30)),
        ]

    def test_small_guest(self) -> None:
        assert tdhob.q35_e820_ram(2 << 30) == [(0, 2 << 30)]


@pytest.mark.parametrize("shape", SHAPES, ids=_shape_id)
def test_hole64(shape: dict[str, Any], platform: Platform) -> None:
    bits = pcialloc.ovmf_phys_bits(platform.phys_bits, platform.guest_phys_bits)
    assert bits == 46
    ram = shape["memory_mib"] << 20
    base, size = pcialloc.mmio64_window(
        bits, max(a + n for a, n in tdhob.q35_e820_ram(ram))
    )
    ports = [list(platform.gpu_bars) if i < shape["gpus"] else [] for i in range(8)]
    assert pcialloc.root_bus_mem64(
        window_base=base,
        window_size=size,
        root_ports=ports,
        root_bus_bars=[16 << 10] * 8,
    ) == (
        0x3800_0000_0000,
        B200_HOLE64_END[shape["gpus"]],
    )


def test_golden_mrconfigid() -> None:
    from cvm_measure.tdx.initdata import compute_digest

    initdata = FIXTURES_DIR / "initdata" / GOLDEN["initdata"]
    assert compute_digest(initdata).hex() == GOLDEN["mrconfigid"]


def test_phys_bits_capped_by_guest_phys_bits() -> None:
    assert pcialloc.ovmf_phys_bits(52, 40) == 40
    assert pcialloc.ovmf_phys_bits(52, 0, page_1g=False) == 40


@needs_tomllib
class TestCmdline:
    def _config(self, tmp_path: Path, extra: str = "") -> Path:
        mbr = bytearray(512)
        struct.pack_into("<I", mbr, 440, 0x409EA605)
        for i in range(2):
            mbr[446 + 16 * i + 4] = 0x83
            struct.pack_into("<II", mbr, 446 + 16 * i + 8, 2048 * (i + 1), 2048)
        mbr[510:512] = b"\x55\xaa"
        (tmp_path / "rootfs.img").write_bytes(bytes(mbr))
        config = tmp_path / "configuration.toml"
        config.write_text(
            '[hypervisor.qemu]\npath = "/opt/kata/qemu"\nfirmware = "/opt/kata/ovmf.fd"\nkernel = "/opt/kata/vmlinuz"\n'
            'image = "/opt/kata/rootfs.img"\nrootfs_type = "erofs"\nvm_rootfs_driver = "virtio-blk-pci"\n'
            'kernel_params = "pci=realloc"\ndisable_guest_selinux = true\n'
            'kernel_verity_params = "root_hash=ab,salt=cd,data_blocks=8,data_block_size=4096,hash_block_size=4096"\n'
            "[agent.kata]\nlaunch_process_timeout = 15\n" + extra
        )
        return config

    def test_runtime_rs_order(self, tmp_path: Path) -> None:
        from cvm_measure.kata_tdx.cmdline import kernel_cmdline
        from cvm_measure.kata_tdx.config import load_config

        cfg = load_config(self._config(tmp_path), kata_dir=tmp_path)
        assert kernel_cmdline(cfg) == (
            "reboot=k panic=1 systemd.unit=kata-containers.target systemd.mask=systemd-networkd.service "
            "systemd.mask=systemd-networkd.socket "
            'dm-mod.create="dm-verity,,,ro,0 64 verity 1 PARTUUID=409ea605-01 PARTUUID=409ea605-02 4096 4096 8 '
            '0 sha256 ab cd" root=/dev/dm-0 rootflags=ro rootfstype=erofs '
            "dm-mod.waitfor=PARTUUID=409ea605-01,PARTUUID=409ea605-02 "
            "agent.cdh_api_timeout=50 agent.launch_process_timeout=15 pci=realloc selinux=0 console=hvc0"
        )

    def test_drop_in_overrides(self, tmp_path: Path) -> None:
        from cvm_measure.kata_tdx.cmdline import kernel_cmdline
        from cvm_measure.kata_tdx.config import load_config

        config = self._config(tmp_path)
        (tmp_path / "config.d").mkdir()
        (tmp_path / "config.d" / "50-x.toml").write_text(
            '[hypervisor.qemu]\nkernel_params = "nvrc.smi.srs=1"\n'
        )
        cfg = load_config(config, kata_dir=tmp_path)
        cmdline = kernel_cmdline(cfg)
        assert " nvrc.smi.srs=1 selinux=0 " in cmdline
        assert "pci=realloc" not in cmdline
        assert cfg.drop_ins == (tmp_path / "config.d" / "50-x.toml",)

    def test_extension_verity_params(self, tmp_path: Path) -> None:
        from cvm_measure.kata_tdx.cmdline import kernel_cmdline
        from cvm_measure.kata_tdx.config import load_config

        config = self._config(
            tmp_path,
            "[[hypervisor.qemu.guest_extension_images]]\n"
            'name = "gpu"\npath = "/opt/kata/gpu.img"\n'
            'verity_params = "root_hash=ef,salt=01,data_blocks=4,data_block_size=4096,hash_block_size=4096"\n',
        )
        assert kernel_cmdline(load_config(config, kata_dir=tmp_path)).endswith(
            " selinux=0 kata.extension.gpu.verity_params=root_hash=ef,salt=01,"
            "data_blocks=4,data_block_size=4096,hash_block_size=4096 console=hvc0"
        )

    @pytest.mark.parametrize("path", ["/usr/bin/qemu", "/opt/kata/../etc/qemu"])
    def test_artifact_outside_opt_kata(self, tmp_path: Path, path: str) -> None:
        from cvm_measure.kata_tdx.config import load_config

        config = self._config(tmp_path)
        config.write_text(
            config.read_text().replace('path = "/opt/kata/qemu"', f'path = "{path}"')
        )
        with pytest.raises(ValueError, match="/opt/kata"):
            load_config(config, kata_dir=tmp_path)

    def test_initrd_unsupported(self, tmp_path: Path) -> None:
        from cvm_measure.kata_tdx.cmdline import kernel_cmdline
        from cvm_measure.kata_tdx.config import load_config

        config = self._config(tmp_path)
        config.write_text(
            config.read_text().replace(
                'image = "/opt/kata/rootfs.img"',
                'image = "/opt/kata/rootfs.img"\ninitrd = "/opt/kata/initrd"',
            )
        )
        with pytest.raises(NotImplementedError):
            kernel_cmdline(load_config(config, kata_dir=tmp_path))


# -- Kata release artifacts ------------------------------------------------------


@pytest.mark.parametrize("shape", SHAPES, ids=_shape_id)
def test_rtmr0_events(
    shape: dict[str, Any],
    kata_config: Path,
    kata_root: Path,
    platform: Platform,
    qemu_wrapper: list[str],
) -> None:
    from cvm_measure.kata_tdx.config import load_config
    from cvm_measure.kata_tdx.registers import Guest, rtmr0_digests

    cfg = load_config(kata_config, kata_dir=kata_root / "opt/kata")
    digests = rtmr0_digests(
        cfg,
        platform,
        Guest(shape["vcpus"], shape["memory_mib"], shape["gpus"]),
        Path(cfg.firmware).read_bytes(),
        qemu_wrapper,
    )
    measured = dict(zip(RTMR0_EVENTS, (d.hex() for d in digests)))
    assert {n: measured[n] for n in shape["events"]} == shape["events"]


# Memory on both sides of q35's 2.75 GiB lowmem rule, and past one 2 TiB SMBIOS DIMM.
@pytest.mark.parametrize(
    "memory_mib", [2048, 2815, 2816, 4097, 4608, (2 << 20) + 512, 3 << 20]
)
def test_e820_matches_qemu(
    memory_mib: int,
    kata_config: Path,
    kata_root: Path,
    platform: Platform,
    qemu_wrapper: list[str],
) -> None:
    from cvm_measure.kata_tdx.config import load_config
    from cvm_measure.kata_tdx.registers import Guest

    cfg = load_config(kata_config, kata_dir=kata_root / "opt/kata")
    raw = qemu.read_fw_cfg(
        cfg,
        Guest(vcpus=4, memory_mib=memory_mib, gpus=1),
        hole64=(0x3800_0000_0000, B200_HOLE64_END[1]),
        phys_bits=46,
        names=(qemu.E820,),
        wrapper=qemu_wrapper,
    )[qemu.E820]
    entries = (struct.unpack_from("<QQI", raw, o) for o in range(0, len(raw), 20))
    assert tdhob.q35_e820_ram(memory_mib << 20) == [
        (addr, length) for addr, length, kind in entries if kind == 1
    ]


def test_smbios_30_entry_point_unmodelled(
    kata_config: Path, kata_root: Path, platform: Platform, qemu_wrapper: list[str]
) -> None:
    from cvm_measure.kata_tdx.config import load_config
    from cvm_measure.kata_tdx.registers import Guest, rtmr0_digests

    cfg = load_config(kata_config, kata_dir=kata_root / "opt/kata")
    with pytest.raises(NotImplementedError, match="SMBIOS 3.0"):
        rtmr0_digests(
            cfg,
            platform,
            Guest(vcpus=255, memory_mib=8192, gpus=1),
            Path(cfg.firmware).read_bytes(),
            qemu_wrapper,
        )


@pytest.mark.parametrize("shape", SHAPES, ids=_shape_id)
def test_registers(
    shape: dict[str, Any],
    kata_config: Path,
    kata_root: Path,
    nvidia_620_kernel: None,
    platform: Platform,
    qemu_wrapper: list[str],
) -> None:
    from cvm_measure.kata_tdx.config import load_config
    from cvm_measure.kata_tdx.registers import Guest, compute

    regs = compute(
        load_config(kata_config, kata_dir=kata_root / "opt/kata"),
        platform,
        Guest(shape["vcpus"], shape["memory_mib"], shape["gpus"]),
        initdata=FIXTURES_DIR / "initdata" / GOLDEN["initdata"],
        qemu_wrapper=qemu_wrapper,
    )
    assert regs.as_dict() == {
        "mrtd": GOLDEN["mrtd"],
        "mrconfigid": GOLDEN["mrconfigid"],
        "rtmr0": shape["rtmr0"],
        "rtmr1": GOLDEN["rtmr1"],
        "rtmr2": GOLDEN["rtmr2"],
        "rtmr3": "00" * 48,
    }


RTMR0_EVENTS = (
    "tdx_table",
    "cfv",
    "boot_menu",
    "bootorder",
    "SecureBoot",
    "PK",
    "KEK",
    "db",
    "dbx",
    "separator",
    "table_loader",
    "rsdp",
    "acpi_tables",
    "smbios",
    "BootOrder",
    "Boot0000",
)
ACPI_EVENTS = {"table_loader", "rsdp", "acpi_tables"}


@pytest.mark.parametrize(
    ("guest_change", "platform_change", "allowed", "required"),
    [
        # SmbiosMeasurementDxe blanks the type 4 core and thread counts.
        ({"vcpus": 8}, {}, ACPI_EVENTS, {"acpi_tables"}),
        (
            {"memory_mib": 8192},
            {},
            ACPI_EVENTS | {"tdx_table", "smbios"},
            {"tdx_table", "smbios"},
        ),
        # Crossing q35's 2.75 GiB rule moves the 32-bit PCI hole in the DSDT.
        (
            {"memory_mib": 2560},
            {},
            ACPI_EVENTS | {"tdx_table", "smbios"},
            {"tdx_table", "smbios", "acpi_tables"},
        ),
        ({"gpus": 2}, {}, ACPI_EVENTS, {"acpi_tables"}),
        ({}, {"cpuid_1_eax": 0xC06F3}, {"smbios"}, {"smbios"}),
        (
            {},
            {"gpu_bars": (128 << 30, 64 << 20, 32 << 20)},
            ACPI_EVENTS,
            {"acpi_tables"},
        ),
    ],
    ids=["vcpus", "memory", "lowmem-rule", "gpus", "cpuid", "gpu-bars"],
)
def test_input_changes_only_its_events(
    guest_change: dict[str, int],
    platform_change: dict[str, Any],
    allowed: set[str],
    required: set[str],
    kata_config: Path,
    kata_root: Path,
    platform: Platform,
    qemu_wrapper: list[str],
) -> None:
    from dataclasses import replace

    from cvm_measure.kata_tdx.config import load_config
    from cvm_measure.kata_tdx.registers import Guest, rtmr0_digests

    cfg = load_config(kata_config, kata_dir=kata_root / "opt/kata")
    firmware = Path(cfg.firmware).read_bytes()
    base = Guest(vcpus=3, memory_mib=4608, gpus=1)
    before = rtmr0_digests(cfg, platform, base, firmware, qemu_wrapper)
    after = rtmr0_digests(
        cfg,
        replace(platform, **platform_change),
        replace(base, **guest_change),
        firmware,
        qemu_wrapper,
    )
    assert len(before) == len(after) == len(RTMR0_EVENTS)
    changed = {n for n, a, b in zip(RTMR0_EVENTS, before, after) if a != b}
    assert required <= changed <= allowed


def test_cli(
    kata_config: Path,
    kata_root: Path,
    qemu_wrapper: list[str],
    capsys: pytest.CaptureFixture[str],
) -> None:
    from cvm_measure.cli import main

    shape = SHAPES[0]
    main(
        [
            "kata-tdx",
            "--kata-config",
            str(kata_config),
            "--kata-dir",
            str(kata_root / "opt/kata"),
            "--platform",
            str(PLATFORM),
            "--vcpus",
            str(shape["vcpus"]),
            "--memory-mib",
            str(shape["memory_mib"]),
            "--gpus",
            str(shape["gpus"]),
            "--initdata",
            str(FIXTURES_DIR / "initdata" / GOLDEN["initdata"]),
            "--qemu-wrapper",
            shlex.join(qemu_wrapper),
            "--output-format",
            "json",
        ]
    )
    out = json.loads(capsys.readouterr().out)
    assert out["rtmr0"] == shape["rtmr0"]
    assert out["mrconfigid"] == GOLDEN["mrconfigid"]
