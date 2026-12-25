#!/bin/sh
set -u

dir=/tmp/opensocks
program="$dir/opensocks"
archive="$dir/opensocks.gz"
default_feed="@FEED_BASE@"
default_feed_key_fp="@FEED_KEY_FP@"
feed="$(uci -q get opensocks.settings.feed_url)"
if [ -z "$feed" ]; then
	case "$default_feed" in
		''|@*@) ;;
		*) feed="$default_feed" ;;
	esac
fi
feed="${feed%/}"
feed_key="$(uci -q get opensocks.settings.feed_key)"
if [ -z "$feed_key" ]; then
	case "$default_feed_key_fp" in
		''|@*@) ;;
		*)
			if [ -s "/etc/opensocks/keys/$default_feed_key_fp" ]; then
				feed_key="/etc/opensocks/keys/$default_feed_key_fp"
			else
				feed_key="/etc/opkg/keys/$default_feed_key_fp"
			fi
			;;
	esac
fi

read_elf_endian_byte() {
	if command -v hexdump >/dev/null 2>&1; then
		hexdump -s 5 -n 1 -e '1/1 "%u"' /bin/busybox 2>/dev/null | tr -d ' \n'
	elif command -v od >/dev/null 2>&1; then
		od -An -j 5 -N 1 -tu1 /bin/busybox 2>/dev/null | tr -d ' \n'
	else
		return 1
	fi
}

detect_binary_suffix() {
	case "$(uname -m)" in
		mipsel) printf '%s\n' mipsle ;;
		mips)
			# Some little-endian OpenWrt kernels report only "mips". Read the
			# ELF EI_DATA byte via BusyBox hexdump (enabled by default in OpenWrt)
			# instead of od, which is often omitted in standard BusyBox builds.
			elf_data="$(read_elf_endian_byte)"
			case "$elf_data" in
				1) printf '%s\n' mipsle ;;
				2) printf '%s\n' mips ;;
				*) return 1 ;;
			esac
			;;
		mips64el) printf '%s\n' mips64le ;;
		mips64) printf '%s\n' mips64 ;;
		aarch64|arm64) printf '%s\n' arm64 ;;
		armv7l|arm) printf '%s\n' arm ;;
		armv6l) printf '%s\n' arm6 ;;
		x86_64|amd64) printf '%s\n' amd64 ;;
		i386|i486|i586|i686) printf '%s\n' 386 ;;
		*) return 1 ;;
	esac
}

package_field() {
	field="$1"
	awk -v wanted="$field: " '
		BEGIN { RS=""; FS="\n" }
		$0 ~ /(^|\n)Package: opensocks-minimal(\n|$)/ {
			for (i = 1; i <= NF; i++)
				if (index($i, wanted) == 1) {
					print substr($i, length(wanted) + 1)
					exit
				}
		}
	' "$dir/Packages"
}

valid_binary_url() {
	url_val="$1"
	sha_val="$2"
	expected_val="$3"
	[ "$url_val" = "$feed/by-sha/$sha_val/$expected_val" ] || [ "$url_val" = "$feed/$expected_val" ]
}

refresh_release_metadata() {
	command -v usign >/dev/null 2>&1 || return 1
	[ -n "$feed_key" ] && [ -s "$feed_key" ] || return 1
	suffix="$binary_suffix"
	rm -f "$dir/Packages.new" "$dir/Packages.sig.new"
	wget -q -t 1 -T 30 -O "$dir/Packages.new" "$feed/Packages" || {
		rm -f "$dir/Packages.new" "$dir/Packages.sig.new"
		return 1
	}
	wget -q -t 1 -T 30 -O "$dir/Packages.sig.new" "$feed/Packages.sig" || {
		rm -f "$dir/Packages.new" "$dir/Packages.sig.new"
		return 1
	}
	usign -V -m "$dir/Packages.new" -p "$feed_key" -x "$dir/Packages.sig.new" >/dev/null 2>&1 || {
		rm -f "$dir/Packages.new" "$dir/Packages.sig.new"
		return 1
	}
	mv "$dir/Packages.new" "$dir/Packages" || return 1
	mv "$dir/Packages.sig.new" "$dir/Packages.sig" || return 1

	# Prefer architecture-specific metadata. Only mipsle may use the legacy
	# fields because releases before multi-architecture support were mipsle-only.
	new_sha="$(package_field "X-OpenSocks-Binary-SHA256-${suffix}")"
	new_url="$(package_field "X-OpenSocks-Binary-URL-${suffix}")"
	if { [ ${#new_sha} -ne 64 ] || [ -z "$new_url" ]; } && [ "$suffix" = "mipsle" ]; then
		new_sha="$(package_field X-OpenSocks-Binary-SHA256)"
		new_url="$(package_field X-OpenSocks-Binary-URL)"
	fi
	[ ${#new_sha} -eq 64 ] || return 1
	case "$new_sha" in *[!0-9a-f]*) return 1;; esac
	expected_name="opensocks-linux-${suffix}.gz"
	if ! valid_binary_url "$new_url" "$new_sha" "$expected_name"; then
		return 1
	fi
	if [ "$sha" != "$new_sha" ] || [ "$url" != "$new_url" ]; then
		uci set opensocks.settings.binary_sha256="$new_sha" &&
			uci set opensocks.settings.binary_url="$new_url" &&
			uci commit opensocks ||
			echo "OpenSocks could not persist verified release metadata" >&2
	fi
	# Always use the signed pair together, including on read-only overlays.
	sha="$new_sha"
	url="$new_url"
}

download_and_verify() {
	[ -n "$url" ] && [ ${#sha} -eq 64 ] || return 1
	case "$sha" in *[!0-9a-f]*) return 1;; esac
	valid_binary_url "$url" "$sha" "opensocks-linux-${binary_suffix}.gz" || {
		echo "OpenSocks binary URL does not match the configured feed and architecture" >&2
		return 1
	}
	if [ ! -s "$archive" ] || [ "$(sha256sum "$archive" | awk '{print $1}')" != "$sha" ]; then
		rm -f "$archive.part"
		wget -q -t 1 -T 30 -O "$archive.part" "$url" || return 1
		[ "$(sha256sum "$archive.part" | awk '{print $1}')" = "$sha" ] || return 1
		mv "$archive.part" "$archive" || return 1
	fi
	# Only launch the bytes unpacked from the verified archive.
	rm -f "$program.new"
	gzip -dc "$archive" > "$program.new" || return 1
	[ -s "$program.new" ] && chmod 0755 "$program.new" && mv "$program.new" "$program"
}

mkdir -p "$dir" || exit 1
binary_suffix="$(detect_binary_suffix)" || {
	echo "OpenSocks does not support CPU architecture: $(uname -m)" >&2
	exit 1
}
sha="$(uci -q get opensocks.settings.binary_sha256)"
url="$(uci -q get opensocks.settings.binary_url)"
while :; do
	# WAN or the system clock may not be ready at boot. Refresh on every
	# retry so a moving releases/latest URL cannot pin an obsolete hash.
	refresh_release_metadata || true
	download_and_verify && break
	echo "OpenSocks download or verification failed; retrying in 30 seconds" >&2
	sleep 30
done
exec "$program" --daemon
