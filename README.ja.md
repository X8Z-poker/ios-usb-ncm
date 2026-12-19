# ios-usb-ncm

**Windows 11 と iOS / iPadOS を USB ケーブルで IPv4 接続する、実験的な MIT ライセンスのセットアップ補助ツール・CLI・ミニ DHCP・Windows サービスです。**

[English README](README.md)

> [!IMPORTANT]
> - **実験的コード・人間による未監査**: 本ツールは AI コーディングエージェントを用いて作成した実験的な MIT ライセンス実装です。人間によるコードレビューおよびセキュリティ監査は行われていません。サポートや継続的なメンテナンスの保証はなく、現状のまま（AS IS）提供されます。
> - **検証範囲の限定**: 動作確認は作者の Windows 11 + iPad Air M3 環境のみで実施しています。他の Windows 11 ビルド、USB コントローラ、iOS / iPadOS 機種での動作は未検証です。
> - **管理者権限によるシステム変更**: `setup`、`connect`、`install-service`、`uninstall` は管理者権限を必要とし、Windows レジストリの変更、USB フィルタドライバ（外部からダウンロードする `libusb-win32`）の導入、ファイアウォール規則の変更、および `LocalSystem` 権限の Windows サービス登録を行います。自己責任でご利用ください。

`ios-usb-ncm` は、Windows 11 標準の `UsbNcm.sys` ドライバを使い、USB-Ethernet 変換アダプタや ICS（インターネット共有）を使わずに `100.64.99.1/30` <-> `100.64.99.2/30` のポイントツーポイント IPv4 接続を試みる実験的補助ツールです。ミニ DHCP は Option 3（デフォルトゲートウェイ）と Option 6（DNS）を返さないため、Windows 側と iOS / iPadOS 側の既存のインターネット経路（Wi-Fi や有線 LAN）へ既定ルートや DNS を追加しません。

## 主な特徴と仕組み

- **単一バイナリの Rust 実装**: `std` / `anyhow` / `clap` / `serde` / `serde_json` を使用し、状態確認と制御通知には `iphlpapi.dll` / `advapi32.dll` / `cfgmgr32.dll` / `shell32.dll` を直接呼び出します。状態変更の工程では Windows 標準コマンド（`pnputil.exe`, `netsh.exe`, `powershell.exe`, `curl.exe`, `tar.exe`, `icacls.exe`, `taskkill.exe`）を呼び出します。
- **Windows 11 環境で確認された `UsbNcm.sys` 手順の自動化**: 作者のテスト環境で `UsbNcm.sys` を疎通させるために必要だった以下の手順を自動化しています。
  - `AppleMobileDeviceProcess.exe` を一時停止したうえで `pnputil /restart-device` を実行し、オープンハンドルによる PnP 再起動拒否（Event ID 225）を回避する試み
  - 複合デバイスの `EnumeratorClass = 02 00 00` 設定、`LowerFilters` からの `AppleLowerFilter` 削除、および `OriginalConfigurationValue` を安全なインデックス（既定 `2`）へ戻す処理
  - テスト環境で送信ストール要因となった `UsbNcm.sys` のオフロード設定（`LSOv2` / `Checksum Offload` / `RSC` / `USO`）の無効化
  - `LinkSpeed == 0 bps` 状態になった際のアダプタ再起動または再切替による復旧の試み
- **オンデマンド動作と非管理者での起動・解除通知**: Windows サービス（`ios-usb-ncm`、`LocalSystem`、ACL を保護した `%ProgramData%\ios-usb-ncm\ios-usb-ncm.exe` へ配置）は既定で **`on-demand`** モードで動作します。起動時やケーブル接続時に自動で USB モード切替を行わないため、通常の AltStore / iTunes / Apple Devices の利用と共存しやすく、物理抜線時にはアクティブ状態を解除します。サービス稼働中は、SDDL で制限した名前付きカーネルイベント（`Global\ios-usb-ncm-{wake,release,pause}`）を通じて通常権限から UAC なしで `ensure` や `release` を要求できます（常時自動接続向けの `--mode auto` も選択可）。
  - **`release` に関する重要な制限**: `ios-usb-ncm release` を実行すると CDC-NCM セッションを終了して構成状態を元に戻しますが、**iTunes / Apple Devices / AltStore（`usbmuxd`）へ制御が自動では戻りません。iTunes や AltStore にデバイスを再認識させるには、USB ケーブルを物理的に抜き差しする必要があります。**
- **ライセンス分離（MIT / LGPL）**: 本リポジトリに LGPL の `libusb-win32` ソースやバイナリは含めません。`setup` 実行時に公式アーカイブの SHA-256 と Authenticode 署名（`libusb0.cat`）を検証して取得（または `--libusb-dir` でローカル指定）し、検出した Apple USB デバイスに対してのみフィルタを導入して、実行時は SHA-256 検証後に `LoadLibraryW` で `libusb0.dll` を動的ロードします。
- **サブプロセスなしの読み取り専用状態確認**: `status --json` は `GetAdaptersAddresses`、`cfgmgr32`、レジストリ直接読み取り、`IcmpSendEcho` を使い、外部プロセスを起動せずに状態を返します。

## 既知の制限事項

- **`release` 後に iTunes / AltStore へ戻すには物理的な抜き差しが必要**: `ios-usb-ncm release` を実行すると、CDC-NCM セッションを停止し、`OriginalConfigurationValue` を `safe_config_index`（既定 `2`）へ戻して PnP デバイスを再起動し、`Apple Mobile Device Service` があれば起動を試みます。しかし、**これだけでは iTunes / Apple Devices / AltStore（`usbmuxd`）へ制御が自動的に戻りません。iTunes や AltStore に再認識させるには、USB ケーブルを物理的に抜き差ししてください。**
- **限定的な検証環境**: 作者の Windows 11 + iPad Air M3 環境のみで動作確認しています。他の Windows バージョン、USB ホストコントローラ、iPhone / iPad 機種での動作は未検証です。
- **コード監査・サポートなし**: AI コーディングエージェントにより作成されており、人間によるコードレビューやセキュリティ監査は実施していません。現状のまま提供されます。
- **Apple PTP（`MI_00`）の無効化**: `config.json` の既定値（`disable_ptp = true`）では、`connect` 時に Apple PTP（`MI_00`、WPD クラス）インスタンスを無効化します。`uninstall` 時は無効化された Apple PTP ノードの再有効化を試みます。

## クイックスタート

1. **ビルド**（Windows 11、Rust 1.85+ / Edition 2024）:
   ```powershell
   cargo build --release
   ```

2. **初回セットアップ**（iPhone / iPad のロックを解除して USB 接続し、管理者権限で 1 回実行）:
   ```powershell
   ios-usb-ncm.exe setup --install-service
   ```
   引数なしで `ios-usb-ncm.exe` を起動すると、対話メニュー型のコンソールウィザードが開きます。

3. **接続と解除（サービス稼働中は UAC プロンプトなし）**:
   ```powershell
   ios-usb-ncm.exe ensure --json    # オンデマンドで CDC-NCM を有効化
   ios-usb-ncm.exe status
   ios-usb-ncm.exe release --json   # CDC-NCM を終了し構成状態を戻す
   ```
   接続が完了すると、Windows 側が `100.64.99.1`、iOS / iPadOS 側が `100.64.99.2` として構成されます。

   > **`release` 実行時の注意**: `ios-usb-ncm release` は CDC-NCM セッションを停止して構成状態を元に戻しますが、**iTunes / Apple Devices / AltStore（`usbmuxd`）へ制御が自動では戻りません。iTunes / AltStore に再認識させるには、USB ケーブルを物理的に抜き差しする必要があります。**

## 主なコマンド

- `ios-usb-ncm`: 対話メニューウィザードを起動
- `ios-usb-ncm setup [--pid HEX] [--libusb-dir PATH] [--install-service] [--mode on-demand|auto]`: 初回セットアップ（管理者権限）
- `ios-usb-ncm connect [--pid HEX] [--safe-index N] [--ncm-index N] [--dhcp-timeout S] [--json]`: 手動での 1 回接続（管理者権限）
- `ios-usb-ncm status [--json]`: 読み取り専用の状態確認（管理者権限不要、サブプロセス起動なし）
- `ios-usb-ncm ensure [--json] [--timeout S]`: 準備済みならそのまま返し、未接続なら稼働中のサービスへ有効化を要求（サービス稼働中は UAC 不要）
- `ios-usb-ncm release [--timeout S] [--json]`: CDC-NCM を終了し構成状態を元に戻す（サービス稼働中は UAC 不要）。**ただし、iTunes / AltStore（`usbmuxd`）へ再認識させるには USB ケーブルの物理的な抜き差しが別途必要です。**
- `ios-usb-ncm pause [--json]` / `resume [--timeout S] [--json]`: バックグラウンド自動再接続の一時停止・再開（サービス稼働中は UAC 不要）
- `ios-usb-ncm dhcp [--timeout S] [--continuous]`: 単体のポイントツーポイントミニ DHCP サーバー
- `ios-usb-ncm install-service [--bin-path PATH] [--mode on-demand|auto] [--no-start]` / `uninstall-service`: Windows サービスの登録・削除（管理者権限、既定 `on-demand`）
- `ios-usb-ncm uninstall [--keep-data]`: 作成したレジストリ設定・フィルタドライバ・ファイアウォール規則・PTP 設定・サービスの取り消しを試行（管理者権限、非 Apple デバイスが `libusb0` を利用中の場合は `libusb0` を維持）

## 外部連携用 JSON 契約（`state.json` / `--json`）

状態は `%ProgramData%\ios-usb-ncm\state.json` へアトミックに保存され、`status --json` / `connect --json` / `ensure --json` / `release --json` / `pause --json` / `resume --json` も同じ `schema_version = 1` 形式で出力します（`service_mode`, `service_active`, `service_paused` を含みます）。秘密情報は含まれません。

`link_state` は以下の 4 値です。

- `"ready"`: アダプタ稼働、静的 IP 設定済み、ICMP 到達確認済み
- `"degraded_zero_speed"`: アダプタは Up だが疎通不可（`0 bps` 状態または IP 未設定）
- `"disconnected"`: CDC-NCM 未接続（ケーブル未接続または通常モード）
- `"setup_required"`: Apple USB デバイスを検出したが初回 `setup` 未実施

## トラブルシューティング

- **`setup` でデバイスが検出されない**: iPhone / iPad のロックを解除し、プロンプトが出たら **信頼** をタップしてください。また、USB-C ケーブルが充電専用ではなくデータ通信に対応しているか確認してください。
- **オフライン環境でのセットアップ**: 展開済みの `libusb-win32-bin-1.4.0.2` ディレクトリをローカルに配置し、`setup --libusb-dir <PATH>` を指定します。この場合も `bin\libusb0.cat` の Authenticode 検証は実行されます。
- **サブネットの変更**: `%ProgramData%\ios-usb-ncm\config.json` を編集し（例: 別の RFC 6598 `/30` や RFC 5737 テスト用アドレス `192.0.2.1/30` <-> `192.0.2.2/30`）、サービスを再起動します。

## アンインストール

`ios-usb-ncm` が追加したフィルタ・レジストリ・ファイアウォール規則・PTP 無効化設定・サービスを削除して元の状態への復帰を試みるには、管理者権限で以下を実行します。

```powershell
ios-usb-ncm.exe uninstall
```

## ライセンス

MIT License（[LICENSE](LICENSE) を参照してください）。

外部ランタイム依存: `libusb-win32`（LGPL）は本リポジトリに含まれていません。`setup` 実行時に公式リリースアーカイブから SHA-256 と Authenticode 署名を検証したうえで取得し、実行時に動的ロードします。
