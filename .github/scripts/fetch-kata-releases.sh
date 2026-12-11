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

# Usage: fetch-kata-releases.sh [--refresh-fixtures] <dir>
#
# Installs the Kata TDX golden's host release under <dir> the way a node has
# it, for KATA_TDX_ROOT, and every guest release in the golden's "guests" in
# its own install directory, as the host's guest fetcher does for a pod that
# names it. A guest's drop-in goes to <dir>/guests/<name>/ instead of the
# host's config.d, since every guest ships one under the same name. <dir> must
# be new or empty, so no file of an earlier release is left in the tree. All
# are public ghcr.io artifacts pulled by the digests in the golden file, and
# each guest's NVIDIA driver annotation must match the golden. Needs oras, jq
# and zstd.
#
# --refresh-fixtures then replaces the copies in tests/fixtures/kata-tdx that
# the artifact-free tests read: the base configuration and the host's config.d
# drop-ins, and for each guest its drop-in and the root image's first 512 bytes.
set -euo pipefail

refresh=false
if [[ "${1:-}" == --refresh-fixtures ]]; then
	refresh=true
	shift
fi
dest="$1"
if [[ -e "${dest}" && -n "$(ls -A -- "${dest}")" ]]; then
	echo "${dest} is not empty" >&2
	exit 1
fi
repo="$(cd "$(dirname "$0")/../.." && pwd)"
golden="${repo}/tests/fixtures/golden/kata-tdx-oci-b200.json"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

# oras checks every file against the pinned manifest and refuses file names
# that leave the output directory.
oras pull "$(jq -r .host_release "${golden}")" -o "${work}/host"
mkdir -p "${dest}"
zstd -dc "${work}/host/kata-host.tar.zst" | tar -x -C "${dest}"
fixtures="${repo}/tests/fixtures/kata-tdx"

jq -r '.guests[] | [.name, .release, .nvidia_driver] | @tsv' "${golden}" |
	while IFS=$'\t' read -r name ref driver; do
		[[ "${name}" =~ ^[A-Za-z0-9._-]+$ ]] || {
			echo "golden: guest name ${name} is not a plain name" >&2
			exit 1
		}
		annotated="$(oras manifest fetch "${ref}" | jq -r '.annotations["com.cohere.nvidia.driver"]')"
		[[ "${annotated}" == "${driver}" ]] || {
			echo "${name}: driver ${annotated}, golden says ${driver}" >&2
			exit 1
		}
		guest="${work}/guests/${name}"
		oras pull "${ref}" -o "${guest}"
		install_dir="$(jq -r .install_dir "${guest}/guest.json")"
		config_d="$(jq -r .config_d "${guest}/guest.json")"
		drop_in="$(jq -r .drop_in "${guest}/guest.json")"
		runtime="$(jq -r .runtime "${guest}/guest.json")"
		for p in "${install_dir}" "${config_d}"; do
			[[ "${p}" == /opt/kata/* && "/${p}/" != */../* ]] || {
				echo "${name}: guest.json: ${p} is not under /opt/kata" >&2
				exit 1
			}
		done
		[[ "${drop_in}" != */* ]] || {
			echo "${name}: guest.json: drop_in ${drop_in} is not a file name" >&2
			exit 1
		}
		[[ ! -e "${dest}${install_dir}" ]] || {
			echo "${name}: ${install_dir} is already installed" >&2
			exit 1
		}
		mkdir -p "${dest}${install_dir}" "${dest}/guests/${name}"
		mv "${guest}/${drop_in}" "${dest}/guests/${name}/"
		rm "${guest}/guest.json"
		cp "${guest}"/* "${dest}${install_dir}/"
		if "${refresh}"; then
			rm -rf "${fixtures}/guests/${name}"
			mkdir -p "${fixtures}/guests/${name}"
			cp "${dest}/guests/${name}/${drop_in}" "${fixtures}/guests/${name}/"
			head -c 512 "${dest}${install_dir}/kata-containers-nvidia.img" > "${fixtures}/guests/${name}/rootfs-mbr.bin"
		fi
		if [[ -e "${work}/runtime" ]]; then
			read -r first_runtime first_config_d < "${work}/runtime"
			[[ "${runtime} ${config_d}" == "${first_runtime} ${first_config_d}" ]] || {
				echo "${name}: guest.json: runtime ${runtime} and config_d ${config_d}, other guests have ${first_runtime} and ${first_config_d}" >&2
				exit 1
			}
		else
			echo "${runtime} ${config_d}" > "${work}/runtime"
		fi
	done

if "${refresh}"; then
	read -r runtime config_d < "${work}/runtime"
	cp "${dest}$(dirname "${config_d}")/configuration-${runtime}.toml" "${fixtures}/"
	rm -f "${fixtures}"/config.d/*.toml
	cp "${dest}${config_d}"/*.toml "${fixtures}/config.d/"
fi
