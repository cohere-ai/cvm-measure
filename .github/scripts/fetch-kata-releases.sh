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
# pulled by the digests in the golden file. Needs curl, jq, sha256sum and zstd.
set -euo pipefail

dest="$1"
golden="$(cd "$(dirname "$0")/../.." && pwd)/tests/fixtures/golden/kata-tdx-oci-b200.json"
work="$(mktemp -d)"
trap 'rm -rf "${work}"' EXIT

# pull <ghcr.io/owner/name@sha256:...> <dir>: every layer, named by its title.
pull() {
	local ref="$1" out="$2" repo digest token
	repo="${ref#ghcr.io/}"
	repo="${repo%@*}"
	digest="${ref#*@}"
	token="$(curl -fsS "https://ghcr.io/token?scope=repository:${repo}:pull" | jq -r .token)"
	mkdir -p "${out}"
	curl -fsS -H "Authorization: Bearer ${token}" \
		-H "Accept: application/vnd.oci.image.manifest.v1+json" \
		-o "${work}/manifest.json" "https://ghcr.io/v2/${repo}/manifests/${digest}"
	echo "${digest#sha256:}  ${work}/manifest.json" | sha256sum -c -
	jq -r '.layers[] | "\(.digest) \(.annotations["org.opencontainers.image.title"])"' \
		"${work}/manifest.json" | while read -r layer title; do
		[[ "${title}" =~ ^[A-Za-z0-9._-]+$ ]] || {
			echo "${ref}: unexpected layer title ${title}" >&2
			exit 1
		}
		curl -fsSL -H "Authorization: Bearer ${token}" -o "${out}/${title}" \
			"https://ghcr.io/v2/${repo}/blobs/${layer}"
		echo "${layer#sha256:}  ${out}/${title}" | sha256sum -c -
	done
}

# under_opt_kata <path>: fails unless <path> is absolute, under /opt/kata and has no "..".
under_opt_kata() {
	[[ "$1" == /opt/kata/* && "/$1/" != */../* ]] || {
		echo "guest.json: $1 is not under /opt/kata" >&2
		exit 1
	}
}

pull "$(jq -r .host_release "${golden}")" "${work}/host"
pull "$(jq -r .guest_release "${golden}")" "${work}/guest"

mkdir -p "${dest}"
zstd -dc "${work}/host/kata-host.tar.zst" | tar -x -C "${dest}"

guest_json="${work}/guest/guest.json"
install_dir="$(jq -r .install_dir "${guest_json}")"
config_d="$(jq -r .config_d "${guest_json}")"
drop_in="$(jq -r .drop_in "${guest_json}")"
under_opt_kata "${install_dir}"
under_opt_kata "${config_d}"
mkdir -p "${dest}${install_dir}" "${dest}${config_d}"
jq -r '.files_sha256 | keys[]' "${guest_json}" | while read -r name; do
	if [[ "${name}" == "${drop_in}" ]]; then
		cp "${work}/guest/${name}" "${dest}${config_d}/"
	else
		cp "${work}/guest/${name}" "${dest}${install_dir}/"
	fi
done
