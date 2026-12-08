<p align="center">
  <img src="assets/opensocks-icon-monochrome.png" alt="OpenSocks" width="192">
</p>

<h1 align="center">OpenSocks for OpenWrt</h1>

<p align="center">
  <a href="README.md">中文</a> | <a href="README.en.md">English</a> | <a href="README.ja.md">日本語</a>
</p>

OpenSocksはTransocks（穿梭）の中国向け回国回線サービスをOpenWrtから利用するためのオープンソースクライアントで、LuCI管理画面とスマホ操作アプリを提供します。サーバー回線の利用にはTransocksアカウントが必要です。大規模な統合プロキシコアを使わず、`shadowsocks-libev`とnftablesで動作します。本プロジェクトは独立実装であり、Transocks公式クライアントではありません。

## 主な機能

- スマート：中国サービスはTransocks中国回線、X・YouTube・Google等は元のWAN回線
- フル中国回線：LAN/Wi-Fiの公開先TCP/UDPをすべてTransocks中国回線へ転送
- TCP REDIRECTとUDP TPROXY
- 選択サーバー固定、セッション更新、経路の自動復元
- Ping順サーバー一覧、接続履歴、再接続
- 中国サービス別通信量、リアルタイム速度、累積通信量
- 中国国内Ookla／SpeedTest.cn測定
- LuCI／Android／iOSの中国語・英語・日本語対応
- **容量の少ない端末向け:** 約1.8KBのminimalランチャーが実行ファイルを`/tmp`へ自動展開し、再起動後も自動復旧

## インストール

[GitHub Releases](https://github.com/Berry1126/OpenSocks/releases/latest)から IPK を直接ダウンロードしてインストールするか、GitHub Releases 上の opkg フィードを利用してインストールできます。

```sh
# GitHub Releases から直接インストールする場合の例（例: aarch64_cortex-a53）
opkg update
opkg install ./opensocks_<version>_<arch>.ipk ./luci-app-opensocks_<version>_all.ipk
# または軽量版（opensocks-minimal）+ LuCI
opkg install ./opensocks-minimal_<version>_all.ipk ./luci-app-opensocks_<version>_all.ipk
```

独自にビルドして配布パッケージを生成する場合:

```sh
./tools/build-release.sh
```

完全版パッケージは複数 CPU アーキテクチャ向けに公開されます（例: `mipsel_24kc`、`aarch64_cortex-a53`、`aarch64_cortex-a53_neon-vfpv4`）。`opensocks-minimal` は `all` のまま、`uname -m` に応じた daemon バイナリを選択します。

- [日本語 Wiki](https://github.com/NarYuki/OpenSocks/wiki/Home-ja)
- [English Wiki](https://github.com/NarYuki/OpenSocks/wiki/Home-en)
- [中文 Wiki](https://github.com/NarYuki/OpenSocks/wiki)

スマホアプリは、Android版を[最新Release](https://github.com/Berry1126/OpenSocks/releases/latest)から、iOS版を[TestFlight](https://testflight.apple.com/join/eT82PtM1)からインストールできます。

## 開発時の確認

```sh
cd openwrt/opensocks/src
go test ./...
go vet ./...

cd ../../../mobile
flutter analyze
flutter test
```

ライセンスはGPL-3.0-or-laterです。詳細は[LICENSE](LICENSE)を参照してください。
