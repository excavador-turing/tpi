#!/usr/bin/env bash
# The Mac files of a release that went out without them (mac-files.yaml).
#
#   mac_files.sh look       prints "tag=vX.Y.Z" if that release lacks one
#   mac_files.sh add DIR    uploads the missing ones from DIR
#
# TAG names the release; empty is the newest one. MAX_AGE_DAYS, if set, makes
# `look` leave older releases alone. A file that is already in the release is
# never replaced: somebody may have checked its sum.
set -euo pipefail

files=(tpi-aarch64-apple-darwin.tar.gz tpi-x86_64-apple-darwin.tar.gz)
repo=${GITHUB_REPOSITORY:?}

view() { gh release view ${TAG:+"$TAG"} --repo "$repo" --json "$1" --jq "$2"; }

missing() {
    local have f
    have=$(view assets '.assets[].name')
    for f in "${files[@]}"; do
        grep -qxF "$f" <<<"$have" || echo "$f"
    done
}

look() {
    local tag lacks days
    tag=$(view tagName .tagName)
    lacks=$(missing)
    if [ -z "$lacks" ]; then
        echo "$tag has both Mac files" >&2
        return
    fi
    echo "$tag lacks:" $lacks >&2
    days=$(view publishedAt '(now - (.publishedAt | fromdate)) / 86400 | floor')
    if [ -n "${MAX_AGE_DAYS:-}" ] && [ "$days" -ge "$MAX_AGE_DAYS" ]; then
        echo "$tag is $days days old; start this by hand if it still matters" >&2
        return
    fi
    echo "tag=$tag"
}

add() {
    local dir=$1 lacks f work
    : "${TAG:?}"
    lacks=$(missing)
    [ -n "$lacks" ] || { echo "nothing is missing"; return; }
    work=$(mktemp -d)
    gh release download "$TAG" --repo "$repo" --pattern SHA256SUMS --dir "$work"
    for f in $lacks; do
        [ -s "$dir/$f" ] || { echo "::error::$dir/$f is not here"; exit 1; }
        (cd "$dir" && sha256sum "./$f") >>"$work/SHA256SUMS"
    done
    sort -k2 -o "$work/SHA256SUMS" "$work/SHA256SUMS"
    cat "$work/SHA256SUMS"
    # The files first: a sum for a file that is not there yet looks like damage.
    for f in $lacks; do
        gh release upload "$TAG" "$dir/$f" --repo "$repo"
    done
    gh release upload "$TAG" "$work/SHA256SUMS" --repo "$repo" --clobber
}

case "${1:-}" in
    look) look ;;
    add) add "${2:?a directory}" ;;
    *) sed -n '2,10p' "$0" >&2; exit 2 ;;
esac
