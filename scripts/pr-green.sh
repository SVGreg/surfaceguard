#!/usr/bin/env bash
#
# pr-green.sh — wait for a pull request's checks, then exit 0 only if every one
# of them passed or was skipped. This is the gate in front of `gh pr merge`:
#
#   scripts/pr-green.sh <pr> && gh pr merge <pr> --squash --delete-branch
#
# `gh pr checks` cannot be that gate. It counts a cancelled check as neither
# passed nor failed, so gh 2.45 prints "fail" for it and still exits 0. A job
# that never got a runner ends up cancelled, and PR #481 was merged over one.
# So `gh pr checks` is used here only to wait, and the decision is made from the
# conclusions GitHub recorded.
#
# Anything not known to be good refuses: a conclusion this script has never
# heard of, a check still running, no checks at all, or a failed API call.
#
# Exit codes: 0 every check passed or was skipped · 1 do not merge · 3 usage.

set -euo pipefail

if [ $# -ne 1 ] || [ -z "$1" ]; then
  echo "usage: scripts/pr-green.sh <pr-number>" >&2
  exit 3
fi
pr=$1

# Exit status ignored on purpose, see above.
gh pr checks "$pr" --watch --fail-fast || true

# A check run has status + conclusion; a commit status has only state.
if ! results=$(gh pr view "$pr" --json statusCheckRollup --jq '
  .statusCheckRollup[]
  | if .__typename == "StatusContext" then [.state, .context]
    elif .status == "COMPLETED" then [.conclusion, .name]
    else [.status, .name] end
  | @tsv'); then
  echo "pr-green: could not read the checks of #$pr; do not merge" >&2
  exit 1
fi

if [ -z "$results" ]; then
  echo "pr-green: #$pr has no checks yet; do not merge" >&2
  exit 1
fi

bad=$(printf '%s\n' "$results" | awk -F'\t' '$1 != "SUCCESS" && $1 != "SKIPPED"')
if [ -n "$bad" ]; then
  echo "pr-green: #$pr is not green; do not merge:" >&2
  printf '%s\n' "$bad" >&2
  exit 1
fi

echo "pr-green: #$pr is green ($(printf '%s\n' "$results" | wc -l | tr -d ' ') checks)"
