# OpenSocks opkg signing key

`f225461a3a90de97` is the OpenSocks repository public usign key. Install it as:

```sh
wget -O /etc/opkg/keys/f225461a3a90de97 https://github.com/Berry1126/OpenSocks/releases/latest/download/f225461a3a90de97
```

The matching secret key is never stored in this repository. GitHub Actions
loads it from the `OPKG_SIGNING_KEY` repository secret to sign `Packages` and `SHA256SUMS`.
