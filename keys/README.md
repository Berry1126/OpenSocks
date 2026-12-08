# OpenSocks opkg signing key

`f225461a3a90de97` is the OpenSocks repository public usign key. Install it under `/etc/opensocks/keys/` (OpenWrt 25.12+ / `apk`) or `/etc/opkg/keys/` (`opkg`):

```sh
mkdir -p /etc/opensocks/keys /etc/opkg/keys
wget -O /etc/opensocks/keys/f225461a3a90de97 https://github.com/Berry1126/OpenSocks/releases/latest/download/f225461a3a90de97
cp /etc/opensocks/keys/f225461a3a90de97 /etc/opkg/keys/f225461a3a90de97
```

The matching secret key is never stored in this repository. GitHub Actions
loads it from the `OPKG_SIGNING_KEY` repository secret to sign `Packages` and `SHA256SUMS`.
