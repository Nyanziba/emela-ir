# Emela IR 開発引き継ぎ　2026-12-31

## 目的 / Goal

[Emela IR DRAFT 05.6（Nyanziba/emela#15）](https://github.com/Nyanziba/emela/pull/15) の最適化と検証を、コンパイラ全体を毎回ビルドせずに進める。実装言語は Emela。まず `bin/test` で変更を確かめ、コンパイラに組み込む段階で結合テストを実行する。

## 現在地 / Current status

| 対象 | 引き継ぎ時点 |
| --- | --- |
| [Nyanziba/emela-ir](https://github.com/Nyanziba/emela-ir) | public の `main` に[初期実装 9285f4c](https://github.com/Nyanziba/emela-ir/commit/9285f4c19e6f40aeb645851c7dedbc578ccef137)を push 済み。公式版と selfhost で同じソースをビルドできる |
| [Nyanziba/emela-owl PR #1](https://github.com/Nyanziba/emela-owl/pull/1) | `feat/selfhost-asm` → `main`。[2cf26ea](https://github.com/Nyanziba/emela-owl/commit/2cf26ea63ee259ea7b90f0e5eeac6e832b007f93) まで push 済み。ローカルレビュー済み、未マージ。既存の配布版には未反映 |
| [Nyanziba/emela-selfhost](https://github.com/Nyanziba/emela-selfhost) | 既存の作業ツリーは変更していない。結合テストだけ、下記の互換ソースが必要 |

## 実装済み / Completed

- [IrPipeline.run](src/ir_pipeline.emel) が Core のループ融合、最適化、検証、インライン化、配列の所有権処理をつなぐ。[CLI](src/main.emel) は例として `List.fold(List.range(0, n), ...)` の変換を表示する。
- [IrFacts](src/ir_facts.emel) と [IrVerify](src/ir_verify.emel) は、採用した標準関数の契約を検証する。補助関数や特殊化の変更で証明を失効できる。検証時には関数本体を再照合し、`Refuted` と `Unknown` を拒否する。
- [IrBuffer](src/ir_buffer.emel) は定数長のスカラー範囲について、型の表現が決まった後に容量、アラインメント、ガード、アクセス権を再検証する。[IrBulkFill](src/ir_bulk_fill.emel) で `Int` のゼロを正の定数回繰り返す `Array.repeat` の採用判定に使う。標準宣言の型と本体、新規割当、表現、実アクセスを照合し、インライン化と所有権処理後にも証明を再検証する。
- 配列リテラルに格納した配列を元の変数から更新しても、リテラル内の値を保つように修正した。[回帰例](tests/programs/arrays_in_array_literals.emel)を追加。
- [Pome.toml](Pome.toml) の既定は両コンパイラで使える `native`。selfhost は `--target asm --lib ./lib` を明示できる。[IrBytes](src/ir_bytes.emel) は両方の公開 API を使う。

## 確認結果と再現 / Validation

**最短の確認**　Node.js 24、シェル、[公式 Emela v0.30.0](https://github.com/emela-lang/emela/releases/tag/v0.30.0)、C コンパイラを用意する。selfhost の単体テストには同梱の seed と標準ライブラリを使う。

```sh
git clone https://github.com/Nyanziba/emela-ir.git
cd emela-ir
bin/test
emela --version
emela check .
emela build .
emela test . --target native
target/emela/native/main dev
target/emela/native/main balanced
```

期待値は `dev` で List 呼び出し2回・ループ0・証明0件、`balanced` で呼び出し0回・ループ1・証明2件。例の IR は Linux arm64 を想定し、CLI はホストで実行する。

| 検証 | 結果 |
| --- | --- |
| 公式 `0.30.0+3d7eee3` | native、JS、Wasm で各177件成功。追加のコマンドは `emela test . --target js` と `emela test . --target wasm` |
| 同梱 selfhost | `bin/test`、`bin/test js`、`bin/test wasm` で各177件成功し、出力一致。Wasm には Wasmtime が必要 |
| 初期実装の新規 clone | 公式 native のビルドとテスト、selfhost の3ターゲット、CLI 全5プロファイルの出力一致を確認 |
| [初回 CI](https://github.com/Nyanziba/emela-ir/actions/runs/52916065668) | Ubuntu と macOS で成功。CI の範囲は selfhost の asm・JS と CLI。公式版と Wasm はローカルで検証 |
| [結合テスト](bin/integration) | macOS arm64 の asm・JS・Wasm 各13本と、標準関数の署名を差し替えた例が成功。Linux arm64・x64 はクロスビルドまで。組み直したコンパイラの dev・balanced と seed の dev で標準出力、標準エラー、終了コードが一致。意図したゼロ除算は101 |
| Owl | 公式向けと selfhost 向けで emela-ir 全38ファイルを解析。構文スキップなし。PR 版の selfhost テストは実機検査を含む2件が成功 |

## 次の作業 / Next steps

1. **Owl PR #1 のレビュー指摘を解消する。** 同名モジュールがあると型エラーを見逃し、シンボリックリンクの Pome.toml を指定すると別プロジェクトを検査する。コンパイル中にファイルを保存すると、異なる版の結果が混ざり得る。マージ前は [PR のソース](https://github.com/Nyanziba/emela-owl/tree/feat/selfhost-asm) を使う。Rust と Cargo を用意し、上の `emela-ir` ディレクトリから以下を実行する。

   ```sh
   git clone -b feat/selfhost-asm https://github.com/Nyanziba/emela-owl.git ../emela-owl
   (cd ../emela-owl && cargo build --locked --release --bin emela-owl)
   owl=../emela-owl/target/release/emela-owl
   "$owl" --version
   "$owl" --json --limit 5 .
   "$owl" --selfhost . --review --complexity --json --limit 5 .
   (cd ../emela-owl && EMELA_SELFHOST_ROOT=../emela-ir cargo test --locked --test selfhost -- --include-ignored)
   ```

2. **結合テスト用の selfhost コミットを記録する。** 現時点の互換版は [README](README.md) の入力 SHA-256 で照合する。`bin/integration --target all ../emela-selfhost` で 3 ターゲットをまとめて検査できる。コンパイラ側がゼロ充填を取り込んだら、バックエンド差分の二重適用を避けるようアダプタを更新する。
3. **コンパイラの依存関係を整理する。** selfhost 側の依存指定で `module = "Ir"` を使って `Ir.IrPipeline` から実行できることを、公式 0.30.0 と同梱 seed の小規模なプロジェクトで確認した。フロントエンド分離時には [Mono](src/mono.emel) の `direct_repeat` による署名照合を維持する。

## 注意事項 / Risks and blockers

- 結合テストに使ったのは selfhost の `f6e27c3` を基点とする作業ツリーで、未コミットの DRAFT 05.6 対応を含む。基点だけでは再現できない。アダプタは接続箇所が異なると停止する。通常のビルド、単体テスト、CLI はこの作業ツリーに依存しない。
- Owl の `--selfhost ROOT` は指定した `ROOT/seed/emelac.mjs` を Node.js で実行する。信頼できる ROOT だけを使う。コンパイルに加えて適用できる構文規則は EL005・EL407。JSON の `selfhost.compiler_passed`、`selfhost.syntax_skipped`、`active_rules` を確認する。
- DRAFT 05.6 全体の完成前。全17種類の事実、機械層の別名解析、定数長の Int ゼロ充填以外のバッファ高速化は未完。Owl の Windows PowerShell と実際の VS Code での動作も未確認。

## 関連資料 / Files and context

[README](README.md) にビルドとテストの詳細、[AGENTS.md](AGENTS.md) に開発時の短い手順がある。API は [emela-ai](https://github.com/Nyanziba/emela-ai) の `../emela-ai/api List.fold --hint` から調べ、必要なときだけ `--brief` を使う。selfhost 固有の挙動は [lib/](lib/) に照らして確認する。
