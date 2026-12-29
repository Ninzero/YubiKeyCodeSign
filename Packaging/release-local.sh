#!/bin/bash
set -euo pipefail

fail() {
    echo "$*" >&2
    exit 1
}

tag=${1:-}
mode=${2:-}
[[ $tag =~ ^v[0-9]+\.[0-9]+\.[0-9]+$ && $# -le 2 && ( -z $mode || $mode == --publish ) ]] ||
    fail "Usage: $0 vMAJOR.MINOR.PATCH [--publish]"
[[ $(uname -m) == arm64 ]] || fail "Run on an Apple silicon Mac."
cd "$(dirname "$0")/.."

repo=$(gh repo view --json nameWithOwner --jq .nameWithOwner)
commit=$(git rev-parse --verify "refs/tags/$tag^{commit}")
check_tag() {
    local remote base
    remote=$(gh api "repos/$repo/commits/refs/tags/$tag" --jq .sha)
    [[ $remote == "$commit" ]] || fail "Local and remote $tag differ."
    base=$(gh api "repos/$repo/compare/$commit...main?per_page=1" --jq .merge_base_commit.sha)
    [[ $base == "$commit" ]] || fail "$tag is not on main."
}
check_tag

# Match the build number of the original tag run, even after a manual test run.
run=$(gh run list --repo "$repo" --workflow release.yml --event push --commit "$commit" \
    --json headBranch,number,status --jq "first(.[] | select(.headBranch == \"$tag\")) | [.number, .status] | @tsv")
read -r number status <<< "$run"
[[ $number =~ ^[0-9]+$ ]] || fail "No release workflow run found for $tag."
if [[ $mode == --publish ]]; then
    [[ $status == completed ]] || fail "The release run is still active. Wait for it or cancel it first."
    if gh release view "$tag" --repo "$repo" >/dev/null 2>&1; then fail "Release $tag already exists."; fi
fi

# Build the tag in isolation, leaving the current checkout and its local files untouched.
out=$(mktemp -d "${TMPDIR:-/tmp}/yksign-release.XXXXXXXX")
mkdir "$out/src"
trap 'rm -rf -- "$out/src"' EXIT
git archive "$commit" | tar -xf - -C "$out/src"
version=${tag#v}
(
    cd "$out/src"
    plist=Resources/Info.plist
    base=$(plutil -extract CFBundleVersion raw "$plist")
    plutil -replace CFBundleShortVersionString -string "$version" "$plist"
    plutil -replace CFBundleVersion -string "$((base + number))" "$plist"
    swift build --build-tests --disable-automatic-resolution
    NSUnbufferedIO=YES swift test --skip-build --disable-automatic-resolution
    ./build.sh --dmg "$out"
)
dmg="$out/YubiKeyCodeSign-$version-arm64.dmg"
shasum -a 256 "$dmg"
if [[ $mode == --publish ]]; then
    check_tag
    gh release create "$tag" "$dmg" --repo "$repo" --verify-tag \
        --title "YubiKeyCodeSign $version" --generate-notes \
        --notes "适用于 macOS 13 及以上的 Apple 芯片 Mac。应用采用 ad hoc 签名，尚未经过 Apple 公证。"
fi
