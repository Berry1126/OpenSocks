# Changelog

## 0.2.21

### OpenWrt settings, routing and traffic fixes

- Preserve multiline domain and IPv4 CIDR lists. Report UCI write and commit failures before restarting a working connection.
- Keep edits made while LuCI is saving, preserve the disabled free-server preference for VIP accounts and report malformed settings requests.
- Respect manual disconnects during queued recovery and keep automatic recovery available after a failed settings restart. Prevent the mobile API from competing with the control API for port 9092.
- Relearn DNS routes after reconnecting. Match subdomains of user-specified domains, honor IPv4 exclusions for UDP on port 443 and support custom service groups without the default game counter.
- Ignore outdated domain downloads after settings change and reject oversized lists. Keep traffic responses consistent while service counters update.

Update both the daemon and LuCI to receive all fixes. If the control API uses port 9092, set a different mobile port to keep mobile access enabled.

## 0.2.20

### OpenWrt startup and LuCI fixes

- Retry signed metadata after an offline boot or a release change. Check the compressed daemon against the trusted SHA-256 before extracting it, even when cached.
- Preserve custom feeds and matching binary settings on upgrade. Report failed configuration writes and service enablement so first boot can retry.
- Preserve session 2 and 3 server choices while the server list loads and while editing the session count. Avoid overlapping status and traffic requests and pause polling on hidden tabs.
- Return a JSON timeout error before the uHTTPd CGI deadline on long operations.
- Add optional Archer AX23V JP helpers under contrib/ax23v with factory input checks, IPv6-aware port instructions and retryable Japanese LuCI defaults.

Install the updated LuCI package and, for download-on-boot installations, the updated minimal package. The daemon auto-update alone does not replace the launcher or web UI. The release assets are OpenWrt packages and feed files. The AX23V helpers are included in the source archive.

## 0.2.19

### End-to-end Shadowsocks probing & watchdog fixes

- Replaced plain TCP health checks in `probeConnectionHealth()` with `probeShadowsocksEndpoint()` (`ss_probe.go`), verifying real CFB handshake + HTTP response on every active session slot instead of passing when only one slot accepts TCP SYN.
- Hardened `autoRouteWatchdog()` with a minimum inbound byte threshold (`8 KiB` for probe skip, `4 KiB` for stall reset, never skip when `probeFailures > 0`, and trigger recovery at `64 KiB` outbound / `< 4 KiB` inbound over 30s) so 40-byte TCP RST packets cannot reset failure or stall counters.

## 0.2.18

### Connection stability & multi-session fixes

- Fixed false-positive `probeConnectionHealth()` disconnects in multi-session mode (6s upstream timeout, only fail when all upstream slots are unreachable for 3 consecutive checks, and skip upstream dial probes while inbound traffic is actively flowing).
- Set `autokick=0` in `reauthenticate()` when `session_count > 1` so renewing the primary session does not kick secondary sessions on Transocks.
- Made external China domain list refresh asynchronous in `setupRedirect()` so connecting and routing recovery never block on remote HTTP downloads.

## 0.2.17

### Connection reliability & health recovery

- Replaced raw `Signal(0)` process checks with continuously reaped `managedProc` handles (`cmd.Wait()` goroutine + `done` channel) so exited `ss-redir` children never linger as Linux zombies reporting false "connected" state.
- Added pre-start partial-process cleanup and 150ms startup liveness checks to prevent `address already in use` errors and silent immediate exits.
- Added periodic local listener + upstream server TCP health probes, 30-second one-way blackhole stall detection (`>= 64 KiB` outbound with `0 B` inbound), automatic orphaned `nftables` teardown when the engine is down, and manual-disconnect tracking so `autoRouteWatchdog` does not fight explicit disconnects.

## 0.2.16

### OpenWrt packaging & auto-update fixes

- Fixed `launcher.sh` `@FEED_KEY_FP@` / `@FEED_BASE@` placeholder guard so `sed`-substituted builds resolve the bundled `usign` public key and `feed_url` properly instead of skipping signature-verified boot updates.
- Added `/etc/uci-defaults/99-opensocks-enable` to both `opensocks` and `opensocks-minimal` so firmware-embedded (`IPKG_INSTROOT`) builds automatically enable the service and initialize architecture-matching binary settings on first boot.
- Installed the `usign` public key (`f225461a3a90de97`) into both `/etc/opensocks/keys/` (for OpenWrt 25.12+) and `/etc/opkg/keys/` with dual-path lookup in `launcher.sh`.

## 0.2.15

### Memory & routing accuracy

- Replaced the string-map China domain matcher with a streaming FNV-1a 64-bit sorted hash table (`[]uint64`, ~850 KiB for 108k domains with zero heap pointers or raw `/tmp` file retention).
- Removed blind `.cn` wildcard matching in passive DNS learning so Cloudflare/foreign-hosted `.cn` domains are not routed or leaked into `domain4` unless explicitly listed.
- Added 24-hour automatic refresh for both `china_ip_list.txt` and external China domain lists.

### Signed automatic updates

- Generated an Ed25519 OpenWrt `usign` repository key (`f225461a3a90de97`), configured signed `Packages` / `SHA256SUMS` releases, bundled the public key into `opensocks-minimal`, and pointed `feed_url` to `releases/latest/download` for boot-time automatic updates.

## 0.2.14

### Bug fixes & reliability

- Fixed Go daemon concurrency races (`c.api` pointer updates, `engine` line metadata reads, and `disconnect` synchronization), partial `POST /settings` overwrites, and mobile API route isolation (`/mobile/pairing` and `/setup` restricted to localhost).
- Fixed `Set-Cookie` parsing via `resp.Cookies()`, traffic sampler `dt <= 0` / failed-read guards, `20013` retry detection, port-aware latency cache keys, bounded `engine.stop()` timeouts, and SOCKS5 dialer deadline/validation + upload byte accounting.
- Fixed Flutter mobile speedtest polling deadlock on job error, `PairPage` HTTP client leak, and `refreshUntilSettled()` timeout feedback.

### OpenWrt & standalone builds

- Added BusyBox `hexdump` (with `od` fallback) for MIPS ELF endianness detection in `opensocks-minimal` (`#3`).
- Aligned GitHub Actions workflow, `build-release.sh`, `sync-opkg-release.sh`, and documentation with standalone GitHub Releases builds and optional opkg signing keys.

### Performance & configurable rules

- Added mtime/size-based caching for UCI settings and LAN interface detection, 3-second integration state caching, single-command `nft list counters` collection, adaptive traffic sampling, O(labels) hash-map DNS matching, deduplicated parallel DNS resolution, HTTP connection pooling, and pooled/zero-copy speedtest buffers.
- Externalized China domain lists (`china_domains_url`), service groups, direct CIDRs, and encrypted DNS lists into embedded `default_rules.json` with `/etc/opensocks/rules.json` override support.

## 0.2.13

### OpenWrt platforms

- Merged multi-architecture OpenWrt package support contributed by [@haotian-lu-prog](https://github.com/haotian-lu-prog) in [#2](https://github.com/NarYuki/OpenSocks/pull/2).
- Fixed minimal-package CPU detection on little-endian MIPS routers whose kernel reports the generic `mips` architecture name.
- Continued to reject binaries whose CPU architecture or byte order does not match the router.

## 0.2.12

### OpenWrt platforms

- Added signed daemon and full-package builds for mipsel and arm64 routers.
- Added package architecture aliases for stock OpenWrt and GL.iNet arm64 firmware.
- Made the minimal package select only a verified binary matching the router CPU.
- Kept existing mipsel minimal installations compatible with the previous release metadata.

### Release delivery

- Added multi-architecture assets to the signed opkg feed synchronization.
- Skipped synchronization when the same release is already active to prevent duplicate downloads and storage growth.

## 0.2.11

### Session servers

- Added independent server selection for the second and third sessions in LuCI and the mobile client.
- Kept every additional session linked to the main server by default while allowing either session to be pinned separately.
- Preserved per-session server selections across service and router restarts.
- Excluded and accounted for every active VPN server address when sessions use different endpoints.

## 0.2.10

### Smart routing

- Captured LAN DNS through the router so changing service subdomains are learned automatically.
- Added all `.cn` domains and every known Chinese-service subdomain to the live Smart routing set.
- Prevented encrypted-DNS and IPv6 paths from bypassing the observable IPv4 Smart route.
- Routed and classified Honor of Kings battle servers that are supplied as direct overseas IP addresses.

### Controls

- Applied mobile routing and session selections immediately when an item is tapped and removed the extra Apply button.
- Preserved unsaved LuCI settings while status information refreshes in the background.

## 0.2.9

### Routing controls

- Fixed the mobile routing sheet dropping Smart/Full China and Single/Dual/Triple changes while restoring the native navigation bar.
- Kept the routing operation active after the sheet closes so authentication, network configuration, interface processing, completion, and errors remain visible on the main screen.
- Fixed the LuCI proxy omitting `session_count` from settings requests.
- Prevented LuCI status polling from replacing edited routing values while a settings request is running.
- Kept the selected routing and session modes after service and full-router restarts.

## 0.2.8

### Multi-session UDP routing

- Enabled UDP forwarding on every active session in Dual and Triple modes.
- Added symmetric flow hashing so each UDP flow remains pinned to one session while separate flows are distributed across the available sessions.
- Kept the same policy-routing mark on every UDP slot so all selected flows use the existing TPROXY route safely.

## 0.2.7

### Mobile interface

- Unified Smart/Full China routing and Single/Dual/Triple session selection in one routing-mode sheet.
- Displayed the selected routing mode and session mode together on the home routing card.
- Applied both selections in one network reconfiguration and removed the duplicate session selector from Settings.

## 0.2.6

### Multi-session routing

- Added Single, Dual, and Triple session modes as supported operating modes in LuCI and the mobile client.
- Kept Single mode as the default for new installations while preserving the selected mode across service and router restarts.
- Connected every active session to the selected Transocks line and distributed new China-bound TCP flows across two or three isolated routes with nftables.
- Added active-session reporting to the control API and mode-aware status indicators to LuCI and the mobile client.
- Preserved compatibility with installations that previously enabled the dual-session setting.

### Speed testing

- Automatically selected the speed-test stream count for each session mode.
- Added three-session speed-test pooling with six internal transfer streams in Triple mode.
- Improved the China-route benchmark connection pool, idle-connection cleanup, progress update frequency, and memory reclamation on low-memory routers.
- Expanded Ookla endpoint selection and improved failure handling for SpeedTest.cn and external mainland test servers.

### Traffic and routing

- Expanded China-service classification and corrected service names in the traffic ranking.
- Improved DNS observation and dynamic service-address tracking for subdomains and short-lived endpoints.
- Added balanced two-way and three-way nftables TCP dispatch while retaining the primary session for UDP routing.
- Paused background traffic sampling and route recovery during speed tests to reduce CPU and memory contention.

### Reliability

- Added isolated persistent state for each active session and made multi-session login and connection setup failure-safe.
- Improved connection retry behavior for transient Transocks authentication failures.

## 0.2.2

### Security

- Added request-body, header-size, connection-concurrency, and HTTP timeout limits to the control servers.
- Serialized shared Transocks API state and connection operations to prevent concurrent session and configuration corruption.
- Pinned GitHub Actions, the LuCI build source, and the China IPv4 route list to verified immutable revisions or SHA-256 hashes.
- Added response-size limits and persistent connection management to the mobile client.
- Updated `flutter_secure_storage` and raised the supported Android API floor required by the newer secure-storage backend.

### Performance

- Replaced repeated per-setting UCI process launches with one snapshot read and one commit per settings update.
- Attached a classic BPF filter to the DNS observer so unrelated LAN frames are discarded in the kernel.
- Added 30-minute expiry to learned domain and service IPs, plus bounded daemon-side caches.
- Reduced persistent traffic writes from every five minutes to every fifteen minutes while preserving one-second in-memory statistics.
- Stopped hidden mobile tabs from polling traffic and prevented overlapping polling requests.
- Limited LuCI log reads to the latest 128 KiB and added 512 KiB log rotation.

### Reliability

- Added HTTP client/server timeouts and bounded concurrent request handling.
- Fixed races in API authentication state, settings refresh, and server switching.
- Corrected JSON error response headers.
- Rejected invalid China route data before applying nftables rules.
- Fixed immutable `by-sha` opkg URLs on HTTP servers that reject symbolic links.

### Distribution

- Published signed full, minimal, and LuCI packages through GitHub Releases and `rel.n4t.su`.
