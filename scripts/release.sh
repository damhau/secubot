#!/usr/bin/env bash
# Cut a release: stamp the reusable workflows' default secubot-ref with the tag's commit,
# commit, tag vX.Y.Z and move the major tag (v1). Callers pin `@v1` (or a full SHA).
#   usage: scripts/release.sh 1.2.0
set -euo pipefail
version="${1:?usage: release.sh X.Y.Z}"
[[ "$version" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]] || { echo "bad version: $version" >&2; exit 1; }
major="v${version%%.*}"
workflows=(.github/workflows/secfix.yml .github/workflows/central.yml)

git diff --quiet && git diff --cached --quiet || { echo "working tree not clean" >&2; exit 1; }
# The reusable workflows check secubot itself out at `secubot-ref`. Point the default at the
# release tag so `uses: org/secubot/.github/workflows/secfix.yml@v1` runs matching code.
sed -i -E "/secubot-ref:/,/default:/ s|(default: ).*|\\1\"v${version}\"|" "${workflows[@]}"
sed -i -E "s/^version = \".*\"/version = \"${version}\"/" pyproject.toml
uv lock --quiet
git add "${workflows[@]}" pyproject.toml uv.lock
git commit -q -m "release v${version}"
git tag -a "v${version}" -m "secubot v${version}"
git tag -fa "$major" -m "secubot ${major} -> v${version}"
echo "tagged v${version} and ${major}. Push with:"
echo "  git push origin HEAD v${version} && git push -f origin ${major}"
