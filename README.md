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

[IrPipeline.run](src/ir_pipeline.emel) は型が確定した `Core.Program` を受け取ります。ループ融合と書き換えを検証し、ゼロ充填の採否を決めます。インライン化と配列の所有権処理の後、残ったゼロ充填の証明を再検証してバックエンドへ渡します。返すメタデータと標準関数の証明はインライン化前の記録です。

| 変更したい処理 | 読み始めるファイル |
| --- | --- |
| プロファイルとコード増加の上限 | [OptPolicy](src/opt_policy.emel) |
| ループ融合とライブラリ呼び出しの最適化 | [IrFusion](src/ir_fusion.emel)・[IrOpt](src/ir_opt.emel) |
| 標準関数の契約と依存先の変更 | [IrContract](src/ir_contract.emel)・[IrFacts](src/ir_facts.emel) |
| 検証と最適化の診断 | [IrVerify](src/ir_verify.emel)・[IrMeta](src/ir_meta.emel) |
| 型の表現とバッファ範囲の証明 | [IrRepr](src/ir_repr.emel)・[IrBuffer](src/ir_buffer.emel) |

`IrFacts` は §2.4 の `VerifiedStdContract` を扱います。採用した計画の依存先を記録し、補助関数や特殊化した関数が変わると `invalidate` で関連する証明を失効させます。検証時には関数本体を照合し直します。採用済みの計画に `Refuted` または `Unknown` が残ると検証に失敗します。

`IrBuffer` は、定数で範囲が決まるスカラー要素について、ガード、配置、容量、アクセス権を再検証します。空範囲ではアドレスを作りません。

### Array.repeat のゼロ充填

[IrBulkFill](src/ir_bulk_fill.emel) は、たとえば `Array.repeat(0, 7)` のように、型が `Int`、値がゼロ、個数が正の定数と確認できる呼び出しを扱います。[Mono](src/mono.emel) で標準宣言の型が `(A, Int) -> Array[A]` と一致する場合に要素型を保持します。標準関数の本体と特殊化、結果が新規割当であること、全要素を書ける範囲、格納ビットをすべて確認します。

- selfhost のネイティブと Wasm は、ヘッダと各要素がそれぞれ 8 バイトです。要素数は 268,435,454 以下に限り、ARM64 は 4 語ごとのベクトルストアと端数の 8 バイト単位のストア、x64 は `rep stosq`、Wasm は `memory.fill` を使います。
- JS はランタイムの密な配列の上限 33,554,432 要素までを対象に `Array(n).fill(0)` を生成します。バイト範囲は論理上の換算で、JS の実メモリにはアクセスしません。
- `dev`、型や長さが不明な場合、空配列、負の長さ、`Float`、`None`、副作用のある引数、差し替えた宣言が契約に合わない場合は、この高速化を見送ります。通常の配列処理と引数の評価順を保ちます。

採用した呼び出しには証明の番号を付けます。バックエンドへ渡す直前に、残った命令の個数・対象・割当と証明を照合し、失効や不一致があればコンパイルを止めます。照合後の命令は `$ir.array_zero(n)` です。採用した関数は `--opt-remarks` の `IrBulkFill` と `zero_fill` で確認できます。全17種類の事実と機械層の別名解析は引き続き未完です。

## コンパイラとの結合テスト

DRAFT 05.6 のパスが揃った `emela-selfhost` の作業ツリーが別途必要です。公開版の古い `main` には該当の処理がありません。単体テストと CLI の実行にはこの作業ツリーは不要です。

```sh
bin/integration ../emela-selfhost
bin/integration --target js ../emela-selfhost
bin/integration --target wasm ../emela-selfhost
# コンパイラを 1 回だけビルドして 3 ターゲットを検査する
bin/integration --target all ../emela-selfhost
```

Git が必要です。Wasm には Wasmtime も用意してください。入力の `Pome.toml` と `src/*.emel` を一時ディレクトリにコピーし、SHA-256 を表示します。入力の指紋は、selfhost のルートで `LC_ALL=C shasum -a 256 Pome.toml src/*.emel | shasum -a 256` を実行して照合できます。検証済みの作業版は `46f6d1e79f355e8883ff5a1fa95b011df989dff334a19240052e631bd6048f09` です。公開可能な selfhost のコミットはまだありません。

一時コピーだけに IR モジュールと [asm](integration/asm-zero.patch)・[JS/Wasm](integration/js-wasm-zero.patch) のバックエンド差分を適用します。接続箇所が変わっていれば停止します。配布済みの seed は変更しません。

[13本のプログラム](tests/programs) で、再ビルドしたコンパイラの `dev` と `balanced` を同梱コンパイラの `dev` と比較します。標準出力、標準エラー、終了コードに加え、最適化を見送った理由とゼロ充填の採用箇所を確認します。意図したゼロ除算の終了コードは 101 です。別途、標準ライブラリの `repeat` の引数型だけを `Option[A]` に変えた例で誤採用がないことも検査します。

## Owl と emela-ai

`--selfhost` 対応版の [Emela Owl](https://github.com/Nyanziba/emela-owl) では、信頼するツールチェーンのルートを指定します。最初の `.` にある `seed/emelac.mjs` を実行するため、内容を確認済みのディレクトリを使ってください。

```sh
emela-owl --selfhost . --review --complexity --json --limit 5 .
../emela-ai/api List.fold --hint
```

Owl は selfhost でコンパイルし、構文から判定できる EL005 と EL407 を検査します。JSON の `selfhost.syntax_skipped` で解析できなかったファイルを確認できます。[emela-ai](https://github.com/Nyanziba/emela-ai) の API ヒントは公式版との違いがあるため、最終確認には同梱の `lib/` と `bin/test` を使います。

## ソースの由来

初期の Core、最適化パス、補助モジュール、テスト入力、`seed/emelac.mjs` と `lib/` は [emela-selfhost](https://github.com/Nyanziba/emela-selfhost) の作業ツリーから取り込みました。基点は `f6e27c3` で、同コミット後の未コミット変更を含みます。標準ライブラリに付属する [Apache](lib/APACHE-LICENSE.txt) と [Unicode](lib/UNICODE-LICENSE.txt) の通知を同梱しています。
