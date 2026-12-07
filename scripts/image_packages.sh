#!/usr/bin/env bash
# Print the operating-system packages installed in a built image, for scripts/build_sbom.py:
# a "#os <distribution> <version>" line, then name, version, architecture, source package and
# dpkg status, tab-separated. The container runs without network and only reads its own package
# database. Debian-based images only.
set -euo pipefail
image=${1:?usage: image_packages.sh IMAGE}
docker run --rm --network none --user 0 --entrypoint sh "$image" -c '
  . /etc/os-release
  echo "#os $ID $VERSION_ID"
  dpkg-query -W -f "\${Package}\t\${Version}\t\${Architecture}\t\${source:Package}\t\${db:Status-Abbrev}\n"'
