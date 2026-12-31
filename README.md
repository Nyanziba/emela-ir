# emela-ir

[emela-selfhost](https://github.com/Nyanziba/emela-selfhost) の最適化と検証を、コンパイラ全体の再ビルドから切り離して試せる Emela プロジェクトです。[Emela IR DRAFT 05.6](https://github.com/Nyanziba/emela/pull/15) のうち、現在の Core で表現できる処理から実装しています。

## 公式 Emela v0.30.0 で実行する

[公式 v0.30.0](https://github.com/emela-lang/emela/releases/tag/v0.30.0) と C コンパイラを用意し、リポジトリのルートで実行します。公式版では公式の標準ライブラリを使います。

```sh
emela --version
emela check .
emela build .
target/emela/native/main balanced
emela test . --target native
```

両方のコンパイラが解釈できる `native` を [Pome.toml](Pome.toml) の既定にしました。[IrBytes](src/ir_bytes.emel) は両方で公開されているバイト操作だけを使います。

## selfhost でテストを回す

Node.js 24 とシェルがあれば、同梱のコンパイラと標準ライブラリで動きます。macOS arm64 または Linux arm64・x86_64 では次のコマンドを使えます。

```sh
git clone https://github.com/Nyanziba/emela-ir.git
cd emela-ir
bin/test
```

- `bin/test` は selfhost の `asm` を使い、ホスト用の実行ファイルを生成します。
- `bin/test js` は Node.js で、`bin/test wasm` は Wasmtime でテストを実行します。
- すでに互換性のあるネイティブコンパイラがあれば `EMELAC=/path/to/emelac bin/test` で使えます。

テストのビルドには `--opt-profile dev` を使います。テスト内では各プロファイルを個別に指定して最適化を検証します。標準ライブラリには、このリポジトリの `lib/` を明示的に渡します。

## 最適化の前後を見る

```sh
mkdir -p build
node seed/emelac.mjs build . --target asm --lib ./lib -o build/emela-ir
build/emela-ir dev
build/emela-ir balanced
```

この CLI は `List.fold(List.range(0, n), from: 0, f: |s, x| s + x)` の Core を組み立て、実際のパスを通して呼び出しとループを数えます。例の IR は Linux arm64 を想定し、CLI 自身はホスト向けにコンパイルします。

| プロファイル | 変換後の List 呼び出し | ループ | 検証済みの標準関数の契約 |
| --- | ---: | ---: | ---: |
| dev | 2 | 0 | 0 |
| balanced | 0 | 1 | 2 |

## 実装の入口

[IrPipeline.run](src/ir_pipeline.emel) は型が確定した `Core.Program` を受け取ります。ループ融合、書き換え、検証、インライン化、配列の所有権処理を順に行います。返すメタデータと証明はインライン化前の検証時点のものです。

| 変更したい処理 | 読み始めるファイル |
| --- | --- |
| プロファイルとコード増加の上限 | [OptPolicy](src/opt_policy.emel) |
| ループ融合とライブラリ呼び出しの最適化 | [IrFusion](src/ir_fusion.emel)・[IrOpt](src/ir_opt.emel) |
| 標準関数の契約と依存先の変更 | [IrContract](src/ir_contract.emel)・[IrFacts](src/ir_facts.emel) |
| 検証と最適化の診断 | [IrVerify](src/ir_verify.emel)・[IrMeta](src/ir_meta.emel) |
| 型の表現とバッファ範囲の証明 | [IrRepr](src/ir_repr.emel)・[IrBuffer](src/ir_buffer.emel) |

`IrFacts` は §2.4 の `VerifiedStdContract` を扱います。採用した計画の依存先を記録し、補助関数や特殊化した関数が変わると `invalidate` で関連する証明を失効させます。検証時には関数本体を照合し直します。採用済みの計画に `Refuted` または `Unknown` が残ると検証に失敗します。

`IrBuffer` は、定数で範囲が決まるスカラー要素について、ガード、配置、容量、アクセス権を再検証します。空範囲ではアドレスを作りません。現時点では独立した検証モジュールです。全17種類の事実、機械層の別名解析、バッファ証明を使った高速命令の生成は未完です。

## コンパイラとの結合テスト

DRAFT 05.6 のパスが揃った `emela-selfhost` の作業ツリーが別途必要です。公開版の古い `main` には該当の処理がありません。単体テストと CLI の実行にはこの作業ツリーは不要です。

```sh
bin/integration ../emela-selfhost
bin/integration --target js ../emela-selfhost
```

一時ディレクトリで selfhost のコンパイラにこのリポジトリのモジュールを組み込み、ホスト用に再ビルドします。接続箇所が変わっていれば停止します。[11本のプログラム](tests/programs) を対象に、新しいコンパイラの `dev` と `balanced` を同梱コンパイラの `dev` と比較します。検査項目は標準出力、標準エラー、終了コード、配列の最適化を見送った理由です。意図したゼロ除算のケースは終了コード 101 を要求します。

## Owl と emela-ai

`--selfhost` 対応版の [Emela Owl](https://github.com/Nyanziba/emela-owl) では、信頼するツールチェーンのルートを指定します。最初の `.` にある `seed/emelac.mjs` を実行するため、内容を確認済みのディレクトリを使ってください。

```sh
emela-owl --selfhost . --review --complexity --json --limit 5 .
../emela-ai/api List.fold --hint
```

Owl は selfhost でコンパイルし、構文から判定できる EL005 と EL407 を検査します。JSON の `selfhost.syntax_skipped` で解析できなかったファイルを確認できます。[emela-ai](https://github.com/Nyanziba/emela-ai) の API ヒントは公式版との違いがあるため、最終確認には同梱の `lib/` と `bin/test` を使います。

## ソースの由来

初期の Core、最適化パス、補助モジュール、テスト入力、`seed/emelac.mjs` と `lib/` は [emela-selfhost](https://github.com/Nyanziba/emela-selfhost) の作業ツリーから取り込みました。基点は `f6e27c3` で、同コミット後の未コミット変更を含みます。標準ライブラリに付属する [Apache](lib/APACHE-LICENSE.txt) と [Unicode](lib/UNICODE-LICENSE.txt) の通知を同梱しています。
