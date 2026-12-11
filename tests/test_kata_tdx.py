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

``fixtures/kata-tdx/live`` holds the CCEL and TD quote of probe pods, the quote
cut to its header and TD report. They booted an earlier hand-built release
whose RTMR[1] and RTMR[2] inputs are the golden's ``live`` values; the rest of
the golden is the tagged host and guest releases. The live tests, the RTMR[1]
and RTMR[2] recipes, and the command line from ``fixtures/kata-tdx``'s
configuration and drop-ins need no artifacts.

Every guest in the golden's ``guests`` is checked against the same host: tests
that build a Kata configuration run once per guest, from the host's
``fixtures/kata-tdx/config.d`` and the guest's ``fixtures/kata-tdx/guests/<name>``.

Tests that read Kata release artifacts need KATA_TDX_ROOT set to a directory
holding the golden's host release with every guest installed, as
``.github/scripts/fetch-kata-releases.sh`` builds it (the ``opt/kata`` tree). Tests that run its QEMU need a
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
from cvm_measure.kata_tdx.registers import rtmr1_digests, rtmr2_digests
from cvm_measure.tcg import EV_EVENT_TAG, TPM_ALG_SHA384
from cvm_measure.tdx.ccel import ParsedEventLog, parse_event_log
from cvm_measure.tdx.rtmr import replay_digests, replay_event_log

from .conftest import FIXTURES_DIR

REPO = Path(__file__).parent.parent
PLATFORM = REPO / "platforms" / "oci-bm-gpu-b200-emr-c06f2.json"
GOLDEN = json.loads((FIXTURES_DIR / "golden" / "kata-tdx-oci-b200.json").read_text())
SHAPES = GOLDEN["shapes"]
GUESTS = GOLDEN["guests"]
LIVE_RELEASE = GOLDEN["live"]
LIVE = FIXTURES_DIR / "kata-tdx" / "live"
CAPTURES = json.loads((LIVE / "captures.json").read_text())
GUEST_FIXTURES = FIXTURES_DIR / "kata-tdx" / "guests"
GUEST_DROP_IN = "60-cohere-guest.toml"
# TD report offsets after the 48-byte quote header (TDX DCAP quote v4).
_QUOTE_HEADER = 48
_TD_REPORT = {"mrtd": 136, "mrconfigid": 184, "rtmr0": 328, "rtmr1": 376, "rtmr2": 424}
RUNTIME_DIR = "opt/kata/share/defaults/kata-containers/runtimes/kata-qemu-nvidia-gpu-tdx-runtime-rs"
RELEASE_CONFIG = "configuration-kata-qemu-nvidia-gpu-tdx-runtime-rs.toml"
OVMF = "opt/kata/share/ovmf/OVMF.inteltdx.fd"
QEMU = "opt/kata/bin/qemu-system-x86_64-tdx-experimental"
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


def _guest_id(guest: dict[str, Any]) -> str:
    return str(guest["name"])


def _guest_artifacts(guest: dict[str, Any]) -> dict[str, str]:
    (kernel,) = guest["artifacts_sha384"]
    assert kernel.startswith("opt/kata/share/kata-containers/guests/")
    return dict(guest["artifacts_sha384"])


def _capture_id(capture: dict[str, Any]) -> str:
    return str(capture["name"])


def _golden_shape(capture: dict[str, Any]) -> dict[str, Any]:
    key = (capture["gpus"], capture["vcpus"], capture["memory_mib"])
    return next(s for s in SHAPES if (s["gpus"], s["vcpus"], s["memory_mib"]) == key)


def _ccel(capture: dict[str, Any]) -> ParsedEventLog:
    return parse_event_log((LIVE / f"{capture['name']}.ccel").read_bytes())


def _sha384_events(log: ParsedEventLog, rtmr: int) -> list[str]:
    return [e.digests[TPM_ALG_SHA384].hex() for e in log.events_for_rtmr(rtmr)]


@pytest.fixture(scope="module")
def platform() -> Platform:
    return load_platform(PLATFORM)


@pytest.fixture(scope="module")
def kata_root() -> Path:
    """The host release with every guest: OVMF, QEMU and each guest's kernel."""
    root = os.environ.get("KATA_TDX_ROOT", "")
    if not root:
        pytest.skip("KATA_TDX_ROOT is not set")
    path = Path(root)
    artifacts = dict(GOLDEN["artifacts_sha384"])
    assert set(artifacts) == {OVMF, QEMU}
    for guest in GUESTS:
        artifacts.update(_guest_artifacts(guest))
    for rel, digest in artifacts.items():
        if hashlib.sha384((path / rel).read_bytes()).hexdigest() != digest:
            pytest.fail(
                f"{path / rel} is not the artifact the golden values were measured with"
            )
    return path


@pytest.fixture(scope="module")
def qemu_wrapper() -> list[str]:
    wrapper = shlex.split(os.environ.get("KATA_TDX_QEMU_WRAPPER", ""))
    if not wrapper and (sys.platform != "linux" or host.machine() != "x86_64"):
        pytest.skip("Kata's QEMU needs linux/amd64 or KATA_TDX_QEMU_WRAPPER")
    return wrapper


@pytest.fixture(scope="module", params=GUESTS, ids=_guest_id)
def guest(request: pytest.FixtureRequest) -> dict[str, Any]:
    return dict(request.param)


@pytest.fixture(scope="module")
def kata_config(
    guest: dict[str, Any], tmp_path_factory: pytest.TempPathFactory
) -> Path:
    """The host's configuration and drop-ins, plus the guest's drop-in."""
    if sys.version_info < (3, 11):
        pytest.skip("tomllib needs Python 3.11")
    cfg_dir = tmp_path_factory.mktemp("kata-config")
    config = cfg_dir / RELEASE_CONFIG
    shutil.copy(FIXTURES_DIR / "kata-tdx" / RELEASE_CONFIG, config)
    shutil.copytree(FIXTURES_DIR / "kata-tdx" / "config.d", cfg_dir / "config.d")
    assert not (cfg_dir / "config.d" / GUEST_DROP_IN).exists()
    shutil.copy(GUEST_FIXTURES / guest["name"] / GUEST_DROP_IN, cfg_dir / "config.d")
    return config


def test_guest_fixtures_match_golden() -> None:
    assert sorted(p.name for p in GUEST_FIXTURES.iterdir()) == sorted(
        g["name"] for g in GUESTS
    )
    for g in GUESTS:
        assert sorted(p.name for p in (GUEST_FIXTURES / g["name"]).iterdir()) == [
            GUEST_DROP_IN,
            "rootfs-mbr.bin",
        ]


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


@pytest.mark.parametrize(
    "release", [*GUESTS, LIVE_RELEASE], ids=[*map(_guest_id, GUESTS), "live"]
)
def test_golden_rtmr1_recipe(release: dict[str, Any]) -> None:
    kernel = bytes.fromhex(release["kernel_pe_sha384"])
    assert replay_digests(rtmr1_digests(kernel)).hex() == release["rtmr1"]


@pytest.mark.parametrize(
    "release", [*GUESTS, LIVE_RELEASE], ids=[*map(_guest_id, GUESTS), "live"]
)
def test_golden_rtmr2_recipe(release: dict[str, Any]) -> None:
    assert replay_digests(rtmr2_digests(release["cmdline"])).hex() == release["rtmr2"]


class TestLiveCapture:
    @pytest.mark.parametrize("capture", CAPTURES, ids=_capture_id)
    def test_quote_matches_golden(self, capture: dict[str, Any]) -> None:
        body = (LIVE / f"{capture['name']}.td-quote-body").read_bytes()[_QUOTE_HEADER:]
        report = {k: body[o : o + 48].hex() for k, o in _TD_REPORT.items()}
        assert report == {
            "mrtd": GOLDEN["mrtd"],
            "mrconfigid": GOLDEN["mrconfigid"],
            "rtmr0": _golden_shape(capture)["rtmr0"],
            "rtmr1": LIVE_RELEASE["rtmr1"],
            "rtmr2": LIVE_RELEASE["rtmr2"],
        }

    @pytest.mark.parametrize("capture", CAPTURES, ids=_capture_id)
    def test_ccel_replays_to_quote(self, capture: dict[str, Any]) -> None:
        body = (LIVE / f"{capture['name']}.td-quote-body").read_bytes()[_QUOTE_HEADER:]
        replayed = replay_event_log(_ccel(capture))
        for i in range(3):
            o = _TD_REPORT[f"rtmr{i}"]
            assert replayed[i] == body[o : o + 48]

    @pytest.mark.parametrize("capture", CAPTURES, ids=_capture_id)
    def test_ccel_events(self, capture: dict[str, Any]) -> None:
        log = _ccel(capture)
        rtmr0 = dict(zip(RTMR0_EVENTS, _sha384_events(log, 0)))
        shape = _golden_shape(capture)
        assert len(log.events_for_rtmr(0)) == len(RTMR0_EVENTS)
        assert {n: rtmr0[n] for n in shape["events"]} == shape["events"]
        kernel = bytes.fromhex(LIVE_RELEASE["kernel_pe_sha384"])
        assert _sha384_events(log, 1) == [d.hex() for d in rtmr1_digests(kernel)]
        (load_options,) = log.events_for_rtmr(2)
        assert load_options.event_type == EV_EVENT_TAG
        assert load_options.event_data.endswith(b"LOADED_IMAGE::LoadOptions\0")
        assert _sha384_events(log, 2) == [
            d.hex() for d in rtmr2_digests(LIVE_RELEASE["cmdline"])
        ]

    def test_cpuid_same_on_every_node(self) -> None:
        """One 2-vCPU probe per B200 node: CPUID reaches RTMR[0] through SMBIOS."""
        per_node = [c for c in CAPTURES if c["name"].startswith("0gpu-2cpu-")]
        assert len(per_node) == 3
        smbios = RTMR0_EVENTS.index("smbios")
        assert len({_sha384_events(_ccel(c), 0)[smbios] for c in per_node}) == 1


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


@pytest.mark.parametrize("capture", CAPTURES, ids=_capture_id)
def test_rtmr0_events_match_live_ccel(
    capture: dict[str, Any],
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
        Guest(capture["vcpus"], capture["memory_mib"], capture["gpus"]),
        Path(cfg.firmware).read_bytes(),
        qemu_wrapper,
    )
    assert [d.hex() for d in digests] == _sha384_events(_ccel(capture), 0)


def test_cmdline_from_release_config(
    guest: dict[str, Any], kata_config: Path, tmp_path: Path
) -> None:
    """RTMR[2] from the release configuration and drop-ins, with the rootfs's MBR."""
    from cvm_measure.kata_tdx.cmdline import kernel_cmdline
    from cvm_measure.kata_tdx.config import load_config

    cfg = load_config(kata_config, kata_dir=tmp_path)
    cfg.image.parent.mkdir(parents=True)
    cfg.image.write_bytes(
        (GUEST_FIXTURES / guest["name"] / "rootfs-mbr.bin").read_bytes()
    )
    assert kernel_cmdline(cfg) == guest["cmdline"]


def test_release_matches_fixtures(
    guest: dict[str, Any], kata_config: Path, kata_root: Path
) -> None:
    from cvm_measure.kata_tdx.config import load_config
    from cvm_measure.tdx.pe import pe_authenticode_digest

    runtime = kata_root / RUNTIME_DIR
    fixtures = FIXTURES_DIR / "kata-tdx"
    assert kata_config.read_bytes() == (runtime / RELEASE_CONFIG).read_bytes()
    host_drop_ins = sorted(p.name for p in (runtime / "config.d").iterdir())
    assert host_drop_ins == sorted(p.name for p in (fixtures / "config.d").iterdir())
    for name in host_drop_ins:
        assert (fixtures / "config.d" / name).read_bytes() == (
            runtime / "config.d" / name
        ).read_bytes()
    assert (GUEST_FIXTURES / guest["name"] / GUEST_DROP_IN).read_bytes() == (
        kata_root / "guests" / guest["name"] / GUEST_DROP_IN
    ).read_bytes()
    cfg = load_config(kata_config, kata_dir=kata_root / "opt/kata")
    assert f"opt/kata/{cfg.kernel.relative_to(kata_root / 'opt/kata')}" in (
        _guest_artifacts(guest)
    )
    kernel = pe_authenticode_digest(cfg.kernel.read_bytes(), "sha384")
    assert kernel.hex() == guest["kernel_pe_sha384"]
    mbr = (GUEST_FIXTURES / guest["name"] / "rootfs-mbr.bin").read_bytes()
    with cfg.image.open("rb") as f:
        assert f.read(512)[440:] == mbr[440:]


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
    guest: dict[str, Any],
    kata_config: Path,
    kata_root: Path,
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
        "rtmr1": guest["rtmr1"],
        "rtmr2": guest["rtmr2"],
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
