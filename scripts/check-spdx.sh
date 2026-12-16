#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Techroka Authors
#
# Fails, listing the files, if any source file we own lacks the two-line SPDX
# header (in the language's comment syntax, within the first 10 lines):
#   SPDX-License-Identifier: Apache-2.0
#   Copyright <year> The Techroka Authors
#
# Files checked: git-tracked plus untracked-but-not-ignored files
# (git ls-files --cached --others --exclude-standard) with a source extension.
# Skipped: JSON, lockfiles, markdown, LICENSE/NOTICE, testdata/ fixtures and
# generated output.
set -euo pipefail
cd "$(dirname "$0")/.."

is_source() {
  case "$1" in
    testdata/* | */testdata/* | */node_modules/* | node_modules/* | web/dist/* | .cache/*) return 1 ;;
  esac
  case "$1" in
    *.go | *.ts | *.tsx | *.js | *.jsx | *.mjs | *.cjs | *.sh | *.bash | *.py | *.sql | *.yml | *.yaml) return 0 ;;
  esac
  case "$(basename "$1")" in
    Makefile | *.mk | Dockerfile | Dockerfile.* | *.Dockerfile | Containerfile) return 0 ;;
  esac
  return 1
}

missing=()
checked=0
while IFS= read -r -d '' f; do
  [ -f "$f" ] || continue # deleted in the working tree
  is_source "$f" || continue
  checked=$((checked + 1))
  head_lines="$(head -n 10 "$f")"
  if ! grep -Eq 'SPDX-License-Identifier: Apache-2\.0$' <<<"$head_lines" ||
    ! grep -Eq 'Copyright [0-9]{4}(-[0-9]{4})? The Techroka Authors$' <<<"$head_lines"; then
    missing+=("$f")
  fi
done < <(git ls-files -z --cached --others --exclude-standard | sort -zu)

if [ "${#missing[@]}" -gt 0 ]; then
  echo "SPDX header missing in ${#missing[@]} of $checked source file(s):"
  printf '  %s\n' "${missing[@]}"
  echo "Add these two lines (in the file's comment syntax) at the top, after any shebang:"
  echo "  SPDX-License-Identifier: Apache-2.0"
  echo "  Copyright 2026 The Techroka Authors"
  exit 1
fi
echo "spdx ok ($checked source files)"
