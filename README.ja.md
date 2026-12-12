# ios-usb-ncm

**Windows 11 と iOS / iPadOS を USB 3.2 ケーブル 1 本で直接 IPv4 接続する、MIT ライセンスのセットアップウィザード・CLI・ミニ DHCP・自動再接続サービスです。**

[English README](README.md)

Windows 11 標準の `UsbNcm.sys` を使い、USB-Ethernet 変換アダプタや ICS（インターネット共有）なしで `100.64.99.1/30` <-> `100.64.99.2/30` のポイントツーポイント接続を確立します。ミニ DHCP は Option 3（デフォルトゲートウェイ）と Option 6（DNS）を返さないため、Windows 側と iOS / iPadOS 側の普段のインターネット経路へ影響しません。

## 主な特徴

- **単一バイナリの純 Rust 実装**: `iphlpapi.dll` / `advapi32.dll` / `cfgmgr32.dll` を直接呼び出し、Python や外部ランタイムを必要としません。
- **Windows 11 特有の不具合をすべて自動処理**:
  - `AppleMobileDeviceProcess.exe` の一時停止による PnP 再起動拒否（Event ID 225）回避
  - `EnumeratorClass = 02 00 00` 設定と `AppleLowerFilter` 解除、`OriginalConfigurationValue` の安全な自動復帰
  - `UsbNcm.sys` の送信ストール要因となるオフロード（`LSOv2` / `Checksum Offload` / `RSC` / `USO`）の一括無効化
  - `LinkSpeed == 0 bps` のゾンビ状態からの自動復旧
- **UAC なしのオンデマンド起動＆AltStore / iTunes 共存**: ネイティブ Windows サービス（`ios-usb-ncm`）は既定で **`on-demand`** モードで動作します。起動時やケーブル差し込み時に USB を勝手に乗っ取らないため、普段の AltStore / iTunes / Apple Devices と干渉しません（物理抜線時も自動でセッション解除）。使うときだけ通常権限で `ios-usb-ncm ensure --json`、終わったら `ios-usb-ncm release --json` で UAC なしに通常 USB（`usbmuxd`）へ戻せます（常時自動接続が必要な場合は `--mode auto` も選択可）。
- **厳格なライセンス分離（100% MIT）**: 本リポジトリに LGPL の `libusb-win32` ソースやバイナリは含めません。`setup` 実行時に公式アーカイブの SHA-256 と Authenticode 署名（`libusb0.cat`）を検証して取得し、実行時は `LoadLibraryW` で動的ロードします。

## クイックスタート

1. **ビルド**（Windows 11、Rust 1.85+ / Edition 2024）:
   ```powershell
   cargo build --release
   ```

2. **初回セットアップ**（iPhone / iPad のロックを解除して USB 接続し、管理者権限で 1 回のみ実行）:
   ```powershell
   ios-usb-ncm.exe setup --install-service
   ```
   引数なしで `ios-usb-ncm.exe` を起動すると、対話メニュー型のウィザードが開きます。

3. **接続と解除（サービス登録後は UAC 不要）**:
   ```powershell
   ios-usb-ncm.exe ensure --json    # オンデマンドで CDC-NCM を有効化
   ios-usb-ncm.exe status
   ios-usb-ncm.exe release --json   # AltStore / iTunes 用に通常 USB へ即時復帰
   ```
   接続が完了すると、Windows 側が `100.64.99.1`、iOS / iPadOS 側が `100.64.99.2` で到達可能になります。

## 主なコマンド

- `ios-usb-ncm`: 対話メニューウィザードを起動
- `ios-usb-ncm setup [--pid HEX] [--libusb-dir PATH] [--install-service] [--mode on-demand|auto]`: 初回セットアップ（管理者権限）
- `ios-usb-ncm connect [--pid HEX] [--safe-index N] [--ncm-index N] [--dhcp-timeout S] [--json]`: 手動での 1 回接続（管理者権限）
- `ios-usb-ncm status [--json]`: 読み取り専用の状態確認（管理者権限不要、サブプロセス起動なし）
- `ios-usb-ncm ensure [--json] [--timeout S]`: 接続済みなら即座に成功を返し、未接続ならサービスを起動要求（サービス稼働中は UAC 不要）
- `ios-usb-ncm release [--timeout S] [--json]`: CDC-NCM を終了し、AltStore / iTunes 用の通常 Apple USB（`usbmuxd`）へ復帰（サービス稼働中は UAC 不要）
- `ios-usb-ncm pause [--json]` / `resume [--timeout S] [--json]`: バックグラウンド自動再接続の一時停止・再開（UAC 不要）
- `ios-usb-ncm dhcp [--timeout S] [--continuous]`: 単体のポイントツーポイントミニ DHCP サーバー
- `ios-usb-ncm install-service [--mode on-demand|auto]` / `uninstall-service`: Windows サービスの登録・削除（管理者権限、既定 `on-demand`）
- `ios-usb-ncm uninstall [--keep-data]`: レジストリ・フィルタドライバ・PTP・サービスをすべて初期状態へ原状復帰（管理者権限）

## 外部連携用 JSON 契約（`state.json` / `--json`）

状態は `%ProgramData%\ios-usb-ncm\state.json` へアトミックに保存され、`status --json` / `ensure --json` / `release --json` も同じ `schema_version = 1` 形式で出力します（`service_mode`, `service_active`, `service_paused` を含みます）。秘密情報は含まれません。

`link_state` は以下の 4 値です。

- `"ready"`: アダプタ稼働、静的 IP 設定済み、ICMP 到達確認済み
- `"degraded_zero_speed"`: アダプタは Up だが疎通不可（`0 bps` ゾンビ状態または IP 未設定）
- `"disconnected"`: CDC-NCM 未接続（ケーブル未接続または通常モード）
- `"setup_required"`: Apple USB デバイスを検出したが初回 `setup` 未実施

## 原状復帰（アンインストール）

設定したフィルタ・レジストリ・ファイアウォール規則・サービスをすべて削除し、Windows と iTunes の標準状態へ戻すには管理者権限で以下を実行します。

```powershell
ios-usb-ncm.exe uninstall
```

## ライセンス

MIT License（[LICENSE](LICENSE) を参照してください）。
