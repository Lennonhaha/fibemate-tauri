#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-only
# Verify that every commit in a range carries a Signed-off-by trailer whose
# email matches the commit author or committer (internal same-identity rule),
# with an exception for Dependabot's standard noreply author and support sign-off.
set -euo pipefail

is_dependabot_author() {
  [[ "$1" =~ ^([0-9]+\+)?dependabot\[bot\]@users\.noreply\.github\.com$ ]]
}

check_commit() {
  local commit="$1"
  local trailers author committer line email ok=0 bad=0
  trailers=$(git log -1 --format='%(trailers:key=Signed-off-by,valueonly)' "$commit" | tr -d '\r')
  author=$(git log -1 --format='%ae' "$commit")
  committer=$(git log -1 --format='%ce' "$commit")
  if [ -z "$trailers" ]; then
    echo "❌ Commit ${commit:0:12} is missing Signed-off-by"
    git log -1 --format='   %s' "$commit"
    return 1
  fi
  while IFS= read -r line; do
    [ -n "$line" ] || continue
    email=$(printf '%s\n' "$line" | sed -n 's/.*<\([^>]*\)>.*/\1/p')
    if [ -z "$email" ]; then
      echo "❌ Commit ${commit:0:12} has a malformed Signed-off-by: $line"
      bad=1
      continue
    fi
    if [ "$email" = "$author" ] || [ "$email" = "$committer" ]; then
      ok=1
    elif [ "$email" = "support@github.com" ] && is_dependabot_author "$author"; then
      ok=1
    else
      echo "❌ Commit ${commit:0:12} sign-off <$email> does not match author <$author> or committer <$committer>"
      git log -1 --format='   %s' "$commit"
      bad=1
    fi
  done <<< "$trailers"
  if [ "$ok" -ne 1 ] || [ "$bad" -ne 0 ]; then
    return 1
  fi
  return 0
}

check_range() {
  local base="$1"
  local head="$2"
  local commit total=0 failed=0
  while IFS= read -r commit; do
    [ -n "$commit" ] || continue
    total=$((total + 1))
    if ! check_commit "$commit"; then
      failed=$((failed + 1))
    fi
  done < <(git rev-list "$base..$head")
  if [ "$failed" -ne 0 ]; then
    echo ""
    echo "Every commit must be signed off by its author or committer:"
    echo "  git config user.email research@fibemate.net"
    echo "  git commit -s   (or:  git commit --signoff)"
    echo "See CONTRIBUTING.md -> Developer Certificate of Origin."
    return 1
  fi
  echo "✅ All $total commits carry Signed-off-by matching author or committer"
  return 0
}

self_test() {
  local tmp base prev failures=0 cases=0
  tmp=$(mktemp -d)
  trap 'rm -rf "$tmp"' EXIT
  git -C "$tmp" init -q
  git -C "$tmp" config user.name "DCO Self Test"
  git -C "$tmp" config user.email "base@example.com"
  git -C "$tmp" commit -q --allow-empty -m "base"
  base=$(git -C "$tmp" rev-parse HEAD)
  prev=$base
  cd "$tmp"

  run_case() {
    local name="$1" expect="$2" author="$3" committer="$4" trailer="${5:-}" extra_trailer="${6:-}"
    local cur status trailer_block=""
    local commit_args=(-m "$name")
    if [ -n "$trailer" ]; then
      trailer_block="Signed-off-by: $trailer"
    fi
    if [ -n "$extra_trailer" ]; then
      trailer_block+=$'\n'"Signed-off-by: $extra_trailer"
    fi
    if [ -n "$trailer_block" ]; then
      commit_args+=(-m "$trailer_block")
    fi
    GIT_AUTHOR_NAME="DCO Self Test" GIT_AUTHOR_EMAIL="$author" \
    GIT_COMMITTER_NAME="DCO Self Test" GIT_COMMITTER_EMAIL="$committer" \
    git -c commit.gpgsign=false commit -q --allow-empty "${commit_args[@]}"
    cur=$(git rev-parse HEAD)
    if check_range "$prev" "$cur" >/dev/null 2>&1; then status=0; else status=1; fi
    prev=$cur
    cases=$((cases + 1))
    if [ "$status" -eq "$expect" ]; then
      echo "  PASS $name (exit $status)"
    else
      failures=$((failures + 1))
      echo "  FAIL $name (expected exit $expect, got $status)"
    fi
  }

  echo "DCO checker self-test"
  run_case "matching author with squash-like committer" 0 "author@example.com" "noreply@github.com" "Test <author@example.com>"
  run_case "matching committer" 0 "author@example.com" "committer@example.com" "Test <committer@example.com>"
  run_case "sign-off email differs from author and committer" 1 "qq@example.com" "noreply@github.com" "Test <research@example.com>"
  run_case "missing sign-off" 1 "author@example.com" "noreply@github.com" ""
  run_case "malformed sign-off email" 1 "author@example.com" "noreply@github.com" "Test"
  run_case "dependabot standard sign-off" 0 "49699333+dependabot[bot]@users.noreply.github.com" "maintainer@example.com" "dependabot[bot] <support@github.com>"
  run_case "dependabot alternate numeric id sign-off" 0 "12345678+dependabot[bot]@users.noreply.github.com" "maintainer@example.com" "dependabot[bot] <support@github.com>"
  run_case "support sign-off with human author" 1 "author@example.com" "maintainer@example.com" "dependabot[bot] <support@github.com>"
  run_case "dependabot author with non-support sign-off" 1 "49699333+dependabot[bot]@users.noreply.github.com" "maintainer@example.com" "dependabot[bot] <other@example.com>"
  run_case "multiple sign-offs with one mismatch" 1 "987654321+dependabot[bot]@users.noreply.github.com" "maintainer@example.com" "dependabot[bot] <support@github.com>" "Mismatch <mismatch@example.com>"
  run_case "dependabot author with maintainer committer sign-off" 0 "49699333+dependabot[bot]@users.noreply.github.com" "maintainer@example.com" "Maintainer <maintainer@example.com>"
  cd - >/dev/null || true
  rm -rf "$tmp"
  trap - EXIT
  if [ "$failures" -ne 0 ]; then
    echo "$((cases - failures))/$cases cases passed"
    return 1
  fi
  echo "$cases/$cases cases passed"
  return 0
}

main() {
  if [ "${1:-}" = "--self-test" ]; then
    self_test
    return $?
  fi
  local base="${BASE_SHA:-${1:-}}"
  local head="${HEAD_SHA:-${2:-}}"
  if [ -z "$base" ] || [ -z "$head" ]; then
    echo "usage: BASE_SHA=<sha> HEAD_SHA=<sha> $0 | $0 --self-test" >&2
    return 2
  fi
  check_range "$base" "$head"
}

main "$@"
