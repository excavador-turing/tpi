#!/usr/bin/env bash
# Tests mac_files.sh against a `gh` that keeps a release in a directory.
set -euo pipefail
here=$(cd "$(dirname "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
mkdir "$tmp/bin" "$tmp/new"
cat >"$tmp/bin/gh" <<'GH'
#!/usr/bin/env bash
set -euo pipefail
[ "$1" = release ] || exit 9
what=$2; shift 2
case "$what" in
    view)
        while [ "$1" != --jq ]; do shift; done
        files=$(cd "$REL" && for f in *; do printf '{"name":"%s"},' "$f"; done)
        printf '{"tagName":"v9.9.9","publishedAt":"%s","assets":[%s]}' \
            "$(date -u -d "$AGE days ago" +%FT%TZ)" "${files%,}" | jq -r "$2" ;;
    download)
        while [ "$1" != --dir ]; do shift; done
        cp "$REL/SHA256SUMS" "$2/" ;;
    upload)
        name=$(basename "$2")
        [ ! -e "$REL/$name" ] || [[ " $* " = *" --clobber "* ]] || { echo "$name exists" >&2; exit 1; }
        cp "$2" "$REL/$name" ;;
    *) exit 9 ;;
esac
GH
chmod +x "$tmp/bin/gh"
export PATH="$tmp/bin:$PATH" GITHUB_REPOSITORY=a/b AGE=1
arm=tpi-aarch64-apple-darwin.tar.gz intel=tpi-x86_64-apple-darwin.tar.gz
echo arm-new >"$tmp/new/$arm"; echo intel-new >"$tmp/new/$intel"

release() { # NAME...: a release with these files and their sums
    REL=$(mktemp -d "$tmp/rel.XXXX"); export REL
    local f
    for f in "$@"; do echo "$f" >"$REL/$f"; done
    (cd "$REL" && sha256sum ./* >"$tmp/sums" && mv "$tmp/sums" SHA256SUMS)
}
n=0
is() { # WHAT GOT WANT
    [ "$2" = "$3" ] || { echo "FAIL $1: got '$2', want '$3'"; exit 1; }
    n=$((n + 1)); echo "ok $1"
}
look() { "$here/mac_files.sh" look 2>/dev/null; }
sums() { (cd "$REL" && sha256sum --quiet --strict -c SHA256SUMS && wc -l <SHA256SUMS); }

release tpi.exe "$arm" "$intel"
is "nothing is missing" "$(look)" ""
is "nothing to add" "$(TAG=v9.9.9 "$here/mac_files.sh" add "$tmp/new")" "nothing is missing"

release tpi.exe "$arm"
is "one is missing" "$(look)" "tag=v9.9.9"
is "too old for the schedule" "$(AGE=20 MAX_AGE_DAYS=14 look)" ""
is "young enough" "$(AGE=13 MAX_AGE_DAYS=14 look)" "tag=v9.9.9"
is "old, by hand" "$(AGE=20 MAX_AGE_DAYS='' look)" "tag=v9.9.9"
TAG=v9.9.9 "$here/mac_files.sh" add "$tmp/new" >/dev/null
is "the missing one is added" "$(cat "$REL/$intel")" intel-new
is "the one that was there stays" "$(cat "$REL/$arm")" "$arm"
is "every file has a good sum" "$(sums)" 3
is "then nothing is missing" "$(look)" ""

release tpi.exe
TAG=v9.9.9 "$here/mac_files.sh" add "$tmp/new" >/dev/null
is "both are added" "$(cat "$REL/$arm" "$REL/$intel" | tr '\n' ' ')" "arm-new intel-new "
is "sums for both" "$(sums)" 3

release tpi.exe
mkdir "$tmp/half"; cp "$tmp/new/$arm" "$tmp/half/"
if TAG=v9.9.9 "$here/mac_files.sh" add "$tmp/half" >/dev/null; then got=yes; else got=no; fi
is "half a build adds nothing" "$got $(ls "$REL" | wc -l)" "no 2"
echo "$n checks passed"
