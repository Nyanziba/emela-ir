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
- `bin/test js` は Node.js で、`bin/test wasm` は Wasmtime で単体テストを実行します。
- すでに互換性のあるネイティブコンパイラがあれば `EMELAC=/path/to/emelac bin/test` で使えます。

テストは `--opt-profile dev` とこのリポジトリの `lib/` でビルドします。`bin/test`・`bin/test js`・`bin/test wasm` は**各 410 件、計 1,230 件**すべて通過しました。うち [IrHardeningTests](src/ir_hardening_tests.emel) の 10 件は境界値と計画の撤回を ON/OFF で検査します。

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

[IrPipeline](src/ir_pipeline.emel) には 2 つの入口があります。

- `IrPipeline.run`（後方互換）：`Scope.no_globals()` に委譲するため、`IrBulkCompare` は有効になりません。
- `IrPipeline.run_with_globals`：`Scope.Globals` を受け取り、型宣言・`derive Eq`・独自 `impl Eq` の有無を確認して `IrBulkCompare` の適用可否を判定します。

パイプラインはループ融合と最適化、契約・事実の検証を行い、利用できる場合にゼロ充填・一括コピー・一括比較の計画を適用します。インライン化と配列の所有権処理の後、残った証明を再検証してバックエンドへ渡します。返すメタデータと標準関数の証明はインライン化前の記録です。

| 変更したい処理 | 読み始めるファイル |
| --- | --- |
| プロファイルとコード増加の上限 | [OptPolicy](src/opt_policy.emel) |
| ループ融合とライブラリ呼び出しの最適化 | [IrFusion](src/ir_fusion.emel)・[IrOpt](src/ir_opt.emel)・[IrKernel](src/ir_kernel.emel) |
| 標準関数の契約と依存先の変更 | [IrContract](src/ir_contract.emel)・[IrFacts](src/ir_facts.emel) |
| DRAFT §2.4 の事実・高速化計画の表 | [IrFastPath](src/ir_fast_path.emel) |
| ゼロ充填・一括コピー・一括比較の適用 | [IrBulkFill](src/ir_bulk_fill.emel)・[IrBulkCopy](src/ir_bulk_copy.emel)・[IrBulkCompare](src/ir_bulk_compare.emel) |
| 検証・所有権・診断 | [IrVerify](src/ir_verify.emel)・[IrProof](src/ir_proof.emel)・[IrShare](src/ir_share.emel)・[IrClasses](src/ir_classes.emel)・[IrMeta](src/ir_meta.emel)・[IrHints](src/ir_hints.emel) |
| 型の表現とバッファ範囲の証明 | [IrRepr](src/ir_repr.emel)・[IrBuffer](src/ir_buffer.emel) |

[IrFastPath](src/ir_fast_path.emel) には DRAFT 05.6 の 17 種類の `FactKind`、7 種類の `FastPathOpKind`、ターゲット別の必須事実 `required_facts` を定義しています。[IrFactRemap](src/ir_fact_remap.emel) は DRAFT §2.4(4) に従い、変換前後のサイトを世代と所有者ごとに対応付けます。依存先と複製先を追跡し、撤回分も含めてすべての元サイトを説明できることを検証します。

[IrFacts](src/ir_facts.emel) は 3 値検証（`Proved` / `Refuted` / `Unknown`）と依存先管理を行います。採用した計画の依存先を記録し、補助関数や特殊化した関数が変わると `invalidate` で関連する証明を失効させます。検証時には関数本体を照合し直し、採用済みの計画に `Refuted` または `Unknown` が残るとコンパイルを止めます。

[IrBuffer](src/ir_buffer.emel) は、範囲が決まったスカラー要素について、ガード・配置・容量・アクセス権を再検証します。空範囲ではアドレスを作りません。

### 配列の一括最適化

#### `Array.repeat` のゼロ充填（IrBulkFill）

[IrBulkFill](src/ir_bulk_fill.emel) は、`Array.repeat(0, 7)` のように、型が `Int`、値がゼロ、個数が正の定数と確認できる呼び出しを扱います。[Mono](src/mono.emel) で標準宣言の型が `(A, Int) -> Array[A]` と一致する場合に要素型を保持し、未解決の `Open` はそのまま残して拒否します。標準関数の本体と特殊化、結果が新規割当であること、全要素を書ける範囲、格納ビットをすべて確認します。

- selfhost のネイティブと Wasm は、ヘッダと各要素がそれぞれ 8 バイトです。要素数は 268,435,454 以下に限り、ARM64 は 4 語ごとのベクトルストアと端数の 8 バイト単位のストア、x64 は `cld; rep stosq`、Wasm は `memory.fill` を使います。
- JS はランタイムの密な配列の上限 33,554,432 要素までを対象に `Array(n).fill(0)` を生成します。バイト範囲は論理上の換算で、JS の実メモリにはアクセスしません。
- `dev`、型や長さが不明な場合、空配列、負の長さ、`Float`、`None`、副作用のある引数、差し替えた宣言が契約に合わない場合は、この高速化を見送ります。

照合後の命令は `$ir.array_zero(n)` です。採用した関数は `--opt-remarks` の `Stage2` / `IrBulkFill` / `zero_fill` で確認できます。

#### `Array.slice` の一括コピー（IrBulkCopy）

[IrBulkCopy](src/ir_bulk_copy.emel) は、`Std.Array.slice` の直接呼び出しのうち、標準ライブラリの `slice` 本体と補助関数（`Int.max`・`Int.min`・`Std.Array.empty`）が既知の契約と一致するものを扱います。配列・開始・終了の引数はそれぞれ 1 回ずつ左から右へ評価し、両端を `[0, size]` にクランプします。`lo >= hi` の空範囲は `$ir.array_fill(0, 0)` で空配列を作り、コピー命令は出しません。

- コピー対象は 6 型（`Int`・`UInt`・`UInt8`・`Bool`・`()`・`Float`）です。`Int64`・`UInt64` は selfhost 配列スロットでボックス化されるため除外しています。
- サイト番号付きでインライン化と所有権処理の後まで保持し、範囲・割当・ローカル/ループ番号の一意性を再検証します。ネイティブでは `DisjointBuffers` も要求します。

照合後の命令は `$ir.array_slice(a, lo, hi)` です。採用した関数は `--opt-remarks` の `Stage2` / `IrBulkCopy` / `bulk_copy` で確認できます。

#### 配列の一括比較（IrBulkCompare — ネイティブ asm 限定）

[IrBulkCompare](src/ir_bulk_compare.emel) は、ネイティブ `asm` ターゲットで、`ShowLower` 後に `Compare("==" | "!=", Array[elem], left, right)` として残る配列比較を最適化します（**実装・結合テスト済み**）。

- `Array[Int]`・`Array[UInt8]`・`Array[Bool]` は両辺を左から右へ 1 回ずつ評価し、`$ir.array_same(a, b)`（`!=` は `Prim("not", [...])` で包む）に降ろします。各サイトは `VerifiedStdContract`・`CheckedBufferRange(Src)`・`CheckedBufferRange(Other)`・`ReprPropertyProof(BitwiseEqSafe)` の 4 事実で保護されます。
- `Array[()]` は要素領域を読まず長さ比較に降ろし、命令と事実は 0 件のまま `bulk_compare` の remark を出力します。
- 契約確認では、`Std.Array.Array`・`Int.Int`・`UInt8.UInt8` がコンストラクタ空の `@intrinsic` `RecordKind` であること、`Bool.Bool` がフィールドを持たない 2 コンストラクタの `EnumKind` であること、`derive Eq` を持ち独自 `impl Eq` がないことを検査します。
- ヘッダの上位にある共有マークビット（bit 16）を比較しないよう、32 ビット長だけを読みます（ARM64 は 4 語展開 `eor`/`orr` と端数処理、x64 は `cld; rep cmpsq`）。
- JS・Wasm・`dev`・その他の要素型（`UInt`・`Float`・`Int64`・`UInt64`・`String`・複合型・独自 `Eq`）は通常の比較に保ちます。

採用した関数は `--opt-remarks` の `Stage2` / `IrBulkCompare` / `bulk_compare` で確認できます。

#### 配列の検索（IrBulkScan）

[IrBulkScan](src/ir_bulk_scan.emel) はネイティブの `UInt8`・`Bool` 配列の検索を `$ir.array_scan` に降ろします。実装・検証済みですが、Apple M4 macOS ARM64 の純実行時間 ABI ベンチマーク（80 条件・3,840 実行）で ON が速かったのは 14/80 条件にとどまり、先頭ヒットが `0.40×`・`65536/miss` が `0.94–0.99×` と悪化したため、**既定は無効（`False` / `KEEP OFF`）**としています。Phase 2 の `FlatArray`（1 B 密配列）＋ SIMD/`memchr` まで無効を維持します。結合テストでは 6 本目の `asm-scan.patch` を適用し、既定設定で `bulk_scan` が採用されないことを確認します。

### ループの解析と連結の最適化

[IrDenseKernel](src/ir_dense_kernel.emel) は `IndependentMap`・`OrderedFold`・`ReassociableReduction`・`OrderedScan` を解析し、JS は `Stage1`、asm・Wasm は `Stage2` で診断を出します。Phase 1 として [IrDenseLower](src/ir_dense_lower.emel) がネイティブ asm（ARM64・x64）向けに 7 種（`sum32`・`and32`・`or32`・`xor32`・`copy_words`・`inc32`・`not_bool`）を **4 要素展開スカラー**で降ろします（JS と Wasm は分類のみ。NEON・SSE2・SIMD128 は Phase 2 の `FlatArray` 移行後に対応します）。

[IrConcat](src/ir_concat.emel) は `StringConcatN`・`BytesConcatN` の計画を検証し、[IrConcatLower](src/ir_concat_lower.emel) がターゲット別に変換します。`nul_bytes = 0` で、合計バイト数の上限はネイティブが `2147483639`、Wasm が `2147483632` です。

- 1 回の融合片数上限は **`Size` のみ 4 片**、`Balanced`・`Speed`・`LowMemory` は **64 片**です（超過した親の子結合は再検討します。Wasm の既定プロファイルは `Size` です）。`bench_concat_n.emel` の `Size` では asm が `66,176 B → 33,152 B`（seed と同サイズ）、Wasm が `79,654 B → 18,412 B` に縮小する一方、実行時間は約 1.8 倍になります。`LowMemory` は 8 パッチ版と同バイナリ・最大 RSS `48.8 MB` を維持します。
- Wasm の `N <= 4` は `Join`、Wasm の `N > 4` とネイティブは単引数の `$ir.concat_parts` を使います。
- JS は従来の `flatten` / `TOTAL` のままです。

[IrMachineVerify](src/ir_machine_verify.emel) は `IrConcatLower.lower` の直後と、selfhost 結合時の `WideCalls.pack` の後に、**`Nine` モード**で機械命令の契約と pack 前後の所有者・本体一致を検査します。

### 5 つの `OptPolicy` プロファイル

[OptPolicy.derive](src/opt_policy.emel) は、プリセットとターゲットから 1 つの `Policy` を決めます（JS では全プリセットで `small_stack = true`）。

| プリセット | 重み `(time, runtime_mem, binary_size, compile_time)` | 最適化・事実 | `loop_growth` | インライン上限 `(small, leaf, opened, called, only, total, growth)` |
| --- | --- | --- | ---: | --- |
| `speed` | `(8, 2, 1, 1)` | 有効 | 2000 | `(12, 60, 80, 200, 300, 2000, 6000)` |
| `balanced` | `(4, 4, 4, 2)` | 有効 | 1024 | `(2, 40, 40, 60, 60, 120, 3000)` |
| `size` | `(2, 2, 8, 1)` | 有効 | 48 | `(1, 8, 10, 12, 60, 30, 1000)` |
| `low-memory` | `(3, 8, 2, 1)` | 有効 | 128 | `(2, 40, 40, 60, 60, 120, 1500)` |
| `dev` | `(1, 1, 1, 8)` | 無効（`emit_facts = false`） | 0 | すべて 0 |

- 既定は Wasm が `size`、それ以外は `balanced` です。
- `low-memory` は `balanced` より `loop_growth`（1024 → 128）と `inline_limits.growth`（3000 → 1500）の両方を抑えます。
- `dev` では `emit_facts = false` とし、事実収集・任意最適化・`loop_growth` を無効にします（`OptPolicy.consistent` が不整合な `Policy` を拒否します）。

### `--opt-remarks` の決定性と非干渉

`--opt-remarks FILE.jsonl` は `stage`・`pass`・`kind`・`span`・`fn_symbol`・`reason_code`・`cause_binding`・`evidence`・`action_hint` を JSONL で出力します。`fn_symbol`・`stage` 順で整列し、同一内容の診断は重複させません。

- `kind` は既存の `FastPathDowngraded`・`CopyInserted`・`ApiHint`・`FastPathAdopted` に加え、`IrDenseKernel` の `Rejected` を `KernelRejected` として区別します。
- `span` は現行 IR が位置情報を持たないため `null` を出力します。
- `cause_binding` は `Array.set` コピー時に持ち越し対象の最初の `Local(n)` を出力し、それ以外は `null` です（全原因やソース上の名前までは示しません）。
- `evidence` には `policy_preset`・`target_api`（JS の fill は `Array.prototype.fill`）・`budget_key`・`estimated_cost`・`threshold` を含みます。
- `concat_piece_budget` は特殊化前の関数と演算ごとの最大片数へ集約して出力します。`string_length_in_loop` は持ち越し変数のあるループ内の直接呼び出し（クロージャ内部除外）を対象とし、バイト数と文字数の違いを明記します。

[bin/integration](bin/integration) の `check_remarks` は、`--opt-remarks` なし・あり 2 回のビルドで標準出力・標準エラー・終了コードが参照実行と一致し、2 回の JSONL がバイト一致すること（JS では `.mjs` もバイト一致すること）を検査します。対象は `ir_opt_arrays.emel`・`ir_zero_fill.emel`・`ir_bulk_copy.emel`・`ir_dense_kernel.emel` と asm 限定の `ir_bulk_compare.emel` で、**asm 5 本、JS 4 本、Wasm 4 本**です。

DRAFT §5 の診断では `policy_preset` と高速化を見送った理由を確認できます。ループ増加や連結片数の予算を超えた場合は `budget`・`requested`・`limit` と `budget_key`・`estimated_cost`・`threshold` も記録します。

## コンパイラとの結合テスト

DRAFT 05.6 のパスが揃った `emela-selfhost` の作業ツリーが別途必要です。公開版の古い `main` には該当の処理がありません。単体テストと CLI の実行にはこの作業ツリーは不要です。

```sh
bin/integration ../emela-selfhost
bin/integration --target js ../emela-selfhost
bin/integration --target wasm ../emela-selfhost
# コンパイラを 1 回だけビルドして 3 ターゲットを検査する
bin/integration --target all ../emela-selfhost
```

Git と Python 3 が必要です。Wasm には Wasmtime も用意してください。入力の `Pome.toml` と `src/*.emel` を一時ディレクトリにコピーし、SHA-256 を表示します。検証済みの作業版は `46f6d1e79f355e8883ff5a1fa95b011df989dff334a19240052e631bd6048f09` です（selfhost のルートで `LC_ALL=C shasum -a 256 Pome.toml src/*.emel | shasum -a 256` と照合できます）。公開可能な selfhost のコミットはまだありません。

一時コピーだけに IR モジュールと、次の **9 本**のバックエンド差分を適用順に当て、`IrPipeline.run_with_globals` へ接続します。

1. [asm-zero.patch](integration/asm-zero.patch)（`$ir.array_zero`）
2. [js-wasm-zero.patch](integration/js-wasm-zero.patch)（JS/Wasm ゼロ充填）
3. [asm-slice.patch](integration/asm-slice.patch)（`$ir.array_slice`）
4. [js-wasm-slice.patch](integration/js-wasm-slice.patch)（JS/Wasm 範囲コピー）
5. [asm-compare.patch](integration/asm-compare.patch)（`$ir.array_same`、ARM64・x64 のみ）
6. [asm-scan.patch](integration/asm-scan.patch)（`$ir.array_scan`）
7. [asm-concat.patch](integration/asm-concat.patch)（ネイティブの連結）
8. [js-wasm-concat.patch](integration/js-wasm-concat.patch)（JS/Wasm の連結）
9. [asm-dense.patch](integration/asm-dense.patch)（`$ir.dense_*` 4 要素スカラー展開、ARM64・x64 のみ）

パッチ適用後、`bin/integration` は [bin/verify_backends.py](bin/verify_backends.py) で監査済みルーチンの実装との一致を検査します。検証器の `--self-test` では **280/280 件**の変異を検出しました。

### Grand 9-Patch Integration Gate（Phase 1）

`./bin/integration --target all ../emela-selfhost` で [tests/programs](tests/programs) の**各ターゲット 21 本**を検査し、再ビルド版の `dev`・`balanced` が seed の `dev` と一致することを確認します。意図したゼロ除算（`ir_fusion_defect.emel`）の終了コードは 101 です。次の **11 本**は `dev balanced speed size low-memory` の全プロファイルで検査します。

- `ir_bulk_scan.emel`（既定では全ターゲットで不採用）
- `ir_concat_adoption.emel`（最適化時に asm・Wasm の `Main.main` で文字列とバイト列の連結を採用、JS は不採用）
- `ir_concat_edge.emel`（`size` で 4 片上限と `concat_piece_budget` 診断を検査）
- `ir_dense_phase1_e2e.emel`（asm の最適化 4 設定で 7 関数採用、`dev`・JS・Wasm では 0 件）
- `ir_zero_fill.emel` / `ir_zero_fill_edge.emel`（`IrBulkFill` の `zero_fill` 採用関数を厳密照合）
- `ir_bulk_copy.emel`（`IrBulkCopy` の `bulk_copy` 採用関数を厳密照合）
- `ir_bulk_compare.emel`（asm で `Main.effects`・`Main.lengths`・`Main.scalars`・`Main.shared_headers` の 4 関数だけに `bulk_compare` 採用、JS/Wasm では 0 件）
- `ir_opt_arrays.emel` / `ir_fusion_lists.emel` / `arrays_in_array_literals.emel`

`dev` ではどの関数にも `FastPathAdopted` が出ないことも検査します。

### 標準ライブラリ差し替えへの耐性

`bin/integration` は `--lib` で差し替えた一時ライブラリを使い、**16 件**について、seed の `dev` 出力と再ビルド版 5 プロファイルの出力一致および対象理由コードの不採用を 3 ターゲットすべてで検査します。

| 攻撃名 | 差し替え内容 | 確認する目印 |
| --- | --- | --- |
| `repeat-signature` | `Std.Array.repeat` の型を `Option[A]` に変更 | `Array.repeat(None, 3)` の結果（`zero_fill` なし） |
| `repeat-body` | `Std.Array.repeat` の本体が 1 要素多く入れる | `4 [0, 0, 0, 0]`（`zero_fill` なし） |
| `slice-signature` | `Std.Array.slice` の型を `Array[Option[A]]` に変更 | `Some`/`None` 混在配列の結果（`bulk_copy` なし） |
| `slice-body` | `Std.Array.slice` の本体が先頭要素を末尾に繰り返す | `4 [10, 11, 12, 10]`（`bulk_copy` なし） |
| `slice-helper` | `Int.max` のクランプを 1 ずらす | `2 [11, 12]`（`bulk_copy` なし） |
| `compare-array` | `Std.Array.Array` の `derive Eq` を外しサイズ比較の `impl Eq` を定義 | `True False`（`bulk_compare` なし） |
| `compare-bool` | `Bool.Bool` の `derive Eq` を外し常に `True` の `impl Eq` を定義 | `True False`（`bulk_compare` なし） |
| `concat-{string,bytes}-twice` | 第 1 引数を 2 回連結 | `ababcd` / `010102` |
| `concat-{string,bytes}-swapped` | 連結順を逆転 | `cdab` / `0201` |
| `concat-{string,bytes}-body` | `concat` 本体を定数に差し替え | `"changed"` / `09` |
| `fold-signature` | `Option[A]` の配列に変更 | `13`（Dense 専用命令なし） |
| `fold-body` | 各要素に関数を 2 回適用 | `22`（Dense 専用命令なし） |
| `dense-map` | `Std.Array.map` の本体で結果を反転 | `[4, 3, 2]`（Dense 専用命令なし） |

`scan_enabled=True` の場合のみ `scan-signature`・`scan-body` の 2 件を追加します。

`Std.Array.Array` がコンストラクタ付きレコード型に差し替えられた場合などの拒否は、[IrBulkCompare](src/ir_bulk_compare.emel) の単体テストで検査しています。

## 現時点で未完の主な項目

- Phase 1 の 4 要素スカラー Dense 降下は完了済みです。`Core.SIMD`（NEON / SSE2 / SIMD128）、`FlattenRegion`、C11 ターゲットは Phase 2（`FlatArray` 移行後）で実装します。
- `BulkScan` は純実行時間ベンチマーク結果に基づき、Phase 2 の `FlatArray` 移行まで既定無効（`KEEP OFF`）を維持します。
- Linux `x86_64` の ELF 静的検査と `--self-test` は [bin/linux_x64_verify.py](bin/linux_x64_verify.py) で確認済み（7/7 成功、`ir_dense_phase1_e2e` 含む）です。Docker 実機実行は 8 パッチ版で 6/6 成功済みで、9 パッチ版（`ir_dense_phase1_e2e` を含む）の実機実行は Docker 起動後に実施します。

## Owl と emela-ai

`--selfhost` 対応版の [Emela Owl](https://github.com/Nyanziba/emela-owl) では、信頼するツールチェーンのルートを指定します。最初の `.` にある `seed/emelac.mjs` を実行するため、内容を確認済みのディレクトリを使ってください。

```sh
emela-owl --selfhost . --review --complexity --json --limit 5 .
../emela-ai/api List.fold --hint
```

ゲート時の `emela-owl` 静的検査は **0 errors, 0 warnings, 0 blocking** でした（EL407 は 60 件、非ブロッキング）。

Owl は selfhost でコンパイルし、構文から判定できる EL005 と EL407 を検査します。JSON の `selfhost.syntax_skipped` で解析できなかったファイルを確認できます。[emela-ai](https://github.com/Nyanziba/emela-ai) の API ヒントは公式版との違いがあるため、最終確認には同梱の `lib/` と `bin/test` を使います。

## ソースの由来

初期の Core、最適化パス、補助モジュール、テスト入力、`seed/emelac.mjs` と `lib/` は [emela-selfhost](https://github.com/Nyanziba/emela-selfhost) の作業ツリーから取り込みました。基点は `f6e27c3` で、同コミット後の未コミット変更を含みます。標準ライブラリに付属する [Apache](lib/APACHE-LICENSE.txt) と [Unicode](lib/UNICODE-LICENSE.txt) の通知を同梱しています。
