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

"""cvm_measure.kata_tdx -- Kata Containers pod VMs on Intel TDX.

Public API:
    compute()        -- compute MRTD, MRCONFIGID and RTMR[0-3] for one VM size
    Guest            -- the VM size Kata gives QEMU and its GPU count
    load_config()    -- load a Kata runtime-rs configuration and its drop-ins
    load_platform()  -- load a host facts file from platforms/
"""

from __future__ import annotations

from .builds import UnsupportedBuild
from .config import KataConfig, load_config
from .platform import Platform, load_platform
from .registers import Guest, KataTdxRegisters, compute

__all__ = [
    "Guest",
    "KataConfig",
    "KataTdxRegisters",
    "Platform",
    "UnsupportedBuild",
    "compute",
    "load_config",
    "load_platform",
]
