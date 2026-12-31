#!/usr/bin/env bash
# Save what secubot did in a repository before: its branches, PRs, issues and suppressions.
#   usage: GH_TOKEN=... scripts/fetch-state.sh owner/name DIRECTORY
set -euo pipefail
repo="${1:?usage: fetch-state.sh owner/name DIRECTORY}"
out="${2:?usage: fetch-state.sh owner/name DIRECTORY}"
mkdir -p "$out"
gh api --paginate "repos/$repo/git/matching-refs/heads/secfix/" --jq '.[].ref' \
  | jq -R . | jq -s . > "$out/branches.json"
gh pr list --repo "$repo" --state all --limit 1000 \
  --json number,title,headRefName,state,closedAt,mergedAt,url \
  --jq '[.[] | select(.headRefName | startswith("secfix/"))]' > "$out/pulls.json"
gh issue list --repo "$repo" --state all --limit 500 --search "secfix in:title" \
  --json number,title,state,stateReason,closedAt,url,comments > "$out/issues.json"
gh api "repos/$repo/contents/suppressions.yml?ref=secfix-state" \
  -H "Accept: application/vnd.github.raw" > "$out/suppressions.yml" 2>/dev/null \
  || rm -f "$out/suppressions.yml"
jq length "$out/branches.json" "$out/pulls.json" "$out/issues.json"
