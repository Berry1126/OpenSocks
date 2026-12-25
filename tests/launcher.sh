#!/bin/sh
set -eu
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
sed 's|^dir=/tmp/opensocks$|dir="$work/cache"|' \
    openwrt/opensocks-minimal/files/usr/lib/opensocks/launcher.sh > "$work/launcher"
grep -q '^dir="\$work/cache"$' "$work/launcher"
printf '#!/bin/sh\necho "started $1"\n' | gzip -c > "$work/binary.gz"
digest="$(sha256sum "$work/binary.gz" | awk '{print $1}')"
echo test > "$work/key"
uname() { echo mipsel; }
uci() {
    case "$*" in
        *get*feed_key) echo "$work/key";;
        *get*feed_url) echo https://example.invalid;;
        *get*binary_url) echo https://example.invalid/opensocks-linux-mipsle.gz;;
        *get*binary_sha256) printf '%064d\n' 0;;
        *) echo "$*" >> "$work/writes";;
    esac
}
wget() {
    while [ "$1" != -O ]; do shift; done
    case "$3" in
        */Packages)
            echo request >> "$work/requests"
            [ "$attempt" -gt 0 ] || return 1
            printf 'Package: opensocks-minimal\nX-OpenSocks-Binary-SHA256-mipsle: %s\nX-OpenSocks-Binary-URL-mipsle: %s\n' \
                "$digest" "https://example.invalid/opensocks-linux-mipsle.gz" > "$2";;
        */Packages.sig) echo fake > "$2";;
        */opensocks-linux-mipsle.gz) cp "$work/binary.gz" "$2";;
        *) exit 80;;
    esac
}
usign() { [ "$attempt" -gt 1 ]; }
sleep() {
    [ "$1" = 30 ] || exit 81
    attempt=$((attempt+1))
    [ "$attempt" -le 2 ] || exit 82
    [ ! -e "$work/writes" ] || exit 83
}
# First attempt offline, second invalid signature, third verified.
attempt=0
( set +e; . "$work/launcher" ) > "$work/result"
grep -qx 'started --daemon' "$work/result"
[ "$(wc -l < "$work/requests")" -eq 3 ]
grep -qx "set opensocks.settings.binary_sha256=$digest" "$work/writes"
echo 'Launcher metadata recovery passed'
