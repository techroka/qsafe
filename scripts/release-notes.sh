#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Techroka Authors
#
# Prints the CHANGELOG.md section for a release tag, for the GitHub release
# notes. Fails if the section is missing or empty, so a tag cannot ship
# without a changelog entry.
#
# usage: scripts/release-notes.sh v0.1.0
set -euo pipefail
cd "$(dirname "$0")/.."

tag="${1:?usage: scripts/release-notes.sh vX.Y.Z}"
version="${tag#v}"

notes="$(awk -v v="$version" '
  /^## \[/ { if (found) exit; found = index($0, "## [" v "]") == 1; next }
  /^\[[^]]+\]: / { if (found) exit }
  found { print }
' CHANGELOG.md | sed -e '/./,$!d' | sed -e ':a' -e '/^\n*$/{$d;N;ba' -e '}')"

if [ -z "$notes" ]; then
  echo "CHANGELOG.md has no entry for $version; add a \"## [$version] - YYYY-MM-DD\" section" >&2
  exit 1
fi
printf '%s\n' "$notes"
