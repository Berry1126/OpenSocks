# Archer AX23V JP 用の補助ファイル

このスクリプトは OpenWrt 25.12.6 の AX23 v1 公式 factory の SHA-256 を既定値とし、SafeLoader MD5、機種、パーティション構成も確認します。ほかのバージョンを扱う場合は、公式チェックサムで照合した SHA-256 を -ExpectedSha256 に指定します。入力と出力は別のファイルにしてください。実機書き込みは未検証です。

PowerShell で `.\patch-ax23v.ps1 -InFile .\factory.bin -OutFile .\patched.bin` を実行します。SupportList に AX23V JP を追加します。ポート配置と OpenSocks パッケージは変更されません。日本語 LuCI を含むイメージでは files/ を OpenWrt のビルドツリーに重ねると初回に日本語を設定します。

### 通常版のポート変更例

AX23V JP に AX23 v1 の標準 DTS を使う場合のみ対象です。DTS で WAN を PHY0 に移したカスタム版には適用しないでください。版を切り替える場合はポート変更を引き継がず、設定をバックアップしてから再構成してください。

LAN2 または LAN3 から接続し、上流ケーブルを外して実行してください。既定の DHCP 構成を前提とします。VLAN や独自のブリッジを使用している場合は設定を個別に確認してください。

```sh
(
    set -e
    [ "$(uci -q get network.@device[0].name)" = br-lan ]
    [ "$(uci -q get network.@device[0].ports)" = 'lan1 lan2 lan3 lan4' ]
    [ "$(uci -q get network.wan.device)" = wan ]
    [ "$(uci -q get network.wan.proto)" = dhcp ]
    [ -z "$(uci changes network)" ]
    uci del_list network.@device[0].ports='lan1'
    uci add_list network.@device[0].ports='wan'
    uci set network.wan.device='lan1'
    if [ "$(uci -q get network.wan6.device)" = wan ]; then
        uci set network.wan6.device='lan1'
    fi
    uci commit network
    /etc/init.d/network restart
)
```

IPv6 が `@wan` を参照している場合はそのまま追従します。適用後は筐体の WAN に上流をつなぎ、IPv4 と IPv6 の両方を確認してください。
