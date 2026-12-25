#!/bin/sh
# Pass the release directory so we exercise the generated all-arch IPK.
set -eu
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
tar -xzOf "$1"/opensocks-minimal_*_all.ipk data.tar.gz |
    tar -xzOf - ./etc/uci-defaults/99-opensocks-enable > "$work/defaults"
sed 's|^/etc/init.d/opensocks enable|enable_service|' "$work/defaults" > "$work/run"
grep -q '^enable_service' "$work/run"
sh -n "$work/run"
uname() { echo aarch64; }
enable_service() { return "$enable_rc"; }
uci() {
    case "$*" in
        *get*feed_url) echo "$test_feed";;
        *get*binary_url) echo "$test_url";;
        *get*binary_sha256) echo "$test_sha";;
        *) echo "$*" >> "$work/writes"; return "$write_rc";;
    esac
}
run_defaults() { ( set +e; . "$work/run" ); }
test_feed=https://example.invalid
test_url="$test_feed/opensocks-linux-arm64.gz"
test_sha="$(printf '%064d' 1)"
enable_rc=0
write_rc=0
run_defaults
[ ! -e "$work/writes" ]
test_feed=''
test_url=''
test_sha=''
run_defaults
grep -q '^set opensocks.settings.binary_url=.*/opensocks-linux-arm64.gz$' "$work/writes"
grep -qx 'commit opensocks' "$work/writes"
write_rc=1
if run_defaults; then echo 'UCI failure ignored'; exit 1; fi
if ( . contrib/ax23v/files/etc/uci-defaults/98-luci-lang-ja ); then exit 1; fi
write_rc=0
enable_rc=1
if run_defaults; then echo 'Enable failure ignored'; exit 1; fi
echo 'IPK defaults passed'
