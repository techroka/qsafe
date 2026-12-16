#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Copyright 2026 The Techroka Authors
#
# Developer Certificate of Origin check (https://developercertificate.org).
# Every non-merge commit in the given git range must carry a trailer
#   Signed-off-by: <author name> <author email>
# that matches the commit's author (as added by `git commit -s`).
#
# usage: scripts/check-dco.sh BASE..HEAD
#   e.g. scripts/check-dco.sh origin/main..HEAD
set -euo pipefail

if [ $# -ne 1 ] || [ -z "$1" ]; then
  echo "usage: $0 <git range, e.g. origin/main..HEAD>" >&2
  exit 2
fi
range="$1"

commits="$(git rev-list --no-merges --reverse "$range")"
if [ -z "$commits" ]; then
  echo "dco: no commits in $range"
  exit 0
fi

bad=0
total=0
while IFS= read -r c; do
  total=$((total + 1))
  author="$(git log -1 --format='%an <%ae>' "$c")"
  subject="$(git log -1 --format='%s' "$c")"
  # Compare trailers case-insensitively on the email part by lowercasing both.
  want="Signed-off-by: $author"
  if git log -1 --format='%B' "$c" | tr -d '\r' | sed 's/[[:space:]]*$//' |
    awk -v want="$want" '
      function norm(s,  i) { i = index(s, "<"); return i ? substr(s, 1, i - 1) tolower(substr(s, i)) : s }
      norm($0) == norm(want) { found = 1 }
      END { exit found ? 0 : 1 }'; then
    echo "ok       ${c:0:12} $subject"
  else
    echo "MISSING  ${c:0:12} $subject"
    echo "         expected trailer: $want"
    bad=$((bad + 1))
  fi
done <<<"$commits"

if [ "$bad" -gt 0 ]; then
  echo
  echo "dco: $bad of $total commit(s) in $range lack a matching Signed-off-by trailer."
  echo "Sign off with 'git commit -s' (fix existing commits with 'git rebase --signoff <base>')."
  echo "See CONTRIBUTING.md and https://developercertificate.org"
  exit 1
fi
echo "dco ok ($total commit(s) in $range)"
