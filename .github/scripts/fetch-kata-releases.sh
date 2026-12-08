#!/usr/bin/env bash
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

# Usage: fetch-kata-releases.sh <dir>
#
# Installs the Kata TDX golden's host release, with its guest, under <dir> the
# way a node has them, for KATA_TDX_ROOT. Both are public ghcr.io artifacts
# pulled by the digests in the golden file. Needs oras, jq and zstd.
set -euo pipefail

dest="$1"
golden="$(cd "$(dirname "$0")/../.." && pwd)/tests/fixtures/golden/kata-tdx-oci-b200.json"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

# oras checks every file against the pinned manifest and refuses file names
# that leave the output directory.
oras pull "$(jq -r .host_release "${golden}")" -o "${work}/host"
oras pull "$(jq -r .guest_release "${golden}")" -o "${work}/guest"

mkdir -p "${dest}"
zstd -dc "${work}/host/kata-host.tar.zst" | tar -x -C "${dest}"

guest="${work}/guest"
install_dir="$(jq -r .install_dir "${guest}/guest.json")"
config_d="$(jq -r .config_d "${guest}/guest.json")"
drop_in="$(jq -r .drop_in "${guest}/guest.json")"
for p in "${install_dir}" "${config_d}"; do
	[[ "${p}" == /opt/kata/* && "/${p}/" != */../* ]] || {
		echo "guest.json: ${p} is not under /opt/kata" >&2
		exit 1
	}
done
[[ "${drop_in}" != */* ]] || {
	echo "guest.json: drop_in ${drop_in} is not a file name" >&2
	exit 1
}
mkdir -p "${dest}${install_dir}" "${dest}${config_d}"
mv "${guest}/${drop_in}" "${dest}${config_d}/"
rm "${guest}/guest.json"
cp "${guest}"/* "${dest}${install_dir}/"
