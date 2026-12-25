# didwebvh-test-suite（ベンダリングした公式テストベクタ）

このディレクトリは、DIF の did:webvh v1.0 相互運用テスト [`decentralized-identity/didwebvh-test-suite`](https://github.com/decentralized-identity/didwebvh-test-suite)
のテストベクタ（`vectors/`）の一部を、変更せずに複製したものです。SDK の did:webvh 実装が、公式のベクタと同じ結果を返す
ことを `../vectors.test.ts` で確かめるために使います。

| 項目 | 内容 |
| --- | --- |
| 出典 | <https://github.com/decentralized-identity/didwebvh-test-suite> |
| 固定したコミット | `435139032d93903859fc090cbf2ee2100a2e45ff`（main、2026-11-05 07:36 JST の[上流のマージ](https://github.com/decentralized-identity/didwebvh-test-suite/pull/25)。37 シナリオ・負のベクタ 19 件） |
| ライセンス | Apache License 2.0（`LICENSE`。出典リポジトリの `LICENSE` と同一） |
| 複製した範囲 | `vectors/` の全シナリオ（`script.yaml`、負のベクタの `README.md`、`NEGATIVE_VECTORS.md`）と、実装別の出力のうち `ts` / `python` / `rust` / `java`（`did.jsonl`・`did-witness.json`・`resolutionResult.json`）。`dart` と `java-eecc` は他の実装と同じ内容のため含めない |
| 解決スイート | `resolver-suite/` は同じコミットの `implementations/python/test-suite/`（`resolver-suite.json` と `logs/`）の複製 |
| 変更 | なし（バイト単位で同一。テストは読み取るだけ） |

更新するときは、出典のコミットを選び直して `vectors/` と `resolver-suite/` を丸ごと差し替え、上の表のコミットを書き換えます。

## テストでの扱い（`../vectors.test.ts`）

- 負のベクタ（`negative-*`）は、ログ・DID が解決時に拒否されること（`invalidDid` 相当 = 2001）を確かめる。
- 正のベクタは、`resolutionResult.json` の DID Document と解決メタデータ（`versionId` / `created` / `updated` / `scid` /
  `portable` / `deactivated` / `watchers`）に一致することを確かめる。ログは**署名し直さず、そのまま**解決させる。
  DID Document は暗黙の `#files` / `#whois` サービスを含めて比べる。Rust 実装の出力だけ `#files` の
  `serviceEndpoint` に末尾の `/` が無いので、それを補って比べる（仕様の例と他の実装は `/` 付き）。
- `expectFetchUrl` を持つシナリオ（`idn-did-to-https`・`ldh-label-edge-cases`）は、DID から作る取得 URL が一致することを
  確かめる。期待との差分は無い。
- `idn-alabel-create` は通常の正のベクタとして照合する（A-label の DID は仕様上も SDK でも有効）。
- ベクタのログは `proof.challenge` を持たない（仕様に `challenge` の要件がないため）。SDK は `challenge` を要求しない
  （`proof.challenge === versionId` の検査は行わない。ログ位置は `versionId` を含む署名対象と entryHash の連鎖が束縛する）。
- ベクタの proof の署名入力が仕様（`SHA256(JCS(proofConfig)) ‖ SHA256(JCS(entry))`）と byte 単位で一致すること、
  `proofValue` の 1 ビット・proof の各メンバ・署名対象の本文の改変が拒否されることも確かめる。

## 相互運用の調査（`*-probe`、適合判定外）

上流が「適合テストではない」とするシナリオは、テストの合否に使わず、実行結果（上記コミット、2026-12-25）だけを記録する。

| シナリオ | 入力（DID の domain / path） | SDK の取得 URL | 上流の比較対象との一致 |
| --- | --- | --- | --- |
| `idn-pct-ulabel-probe` | `jp%E7%B4%8D%E8%B1%86.%E4%BE%8B.jp` | `https://xn--jp-cd2fp15c.xn--fsq.jp/.well-known/did.jsonl` | 一致 |
| `idn-pct-ulabel-probe` | `b%C3%BCcher.example.com` | `https://xn--bcher-kva.example.com/.well-known/did.jsonl` | 一致 |
| `idn-pct-ulabel-probe` | `B%C3%9CCHER.example.com` | `https://xn--bcher-kva.example.com/.well-known/did.jsonl` | 一致 |
| `idn-pct-ulabel-probe` | `fa%C3%9F.de` | `https://xn--fa-hia.de/.well-known/did.jsonl` | 一致 |
| `path-pct-unreserved-probe` | `example.com:a%7Eb` | `https://example.com/a~b/did.jsonl` | 一致 |
| `path-pct-unreserved-probe` | `example.com:a%7eb` | `https://example.com/a~b/did.jsonl` | 一致 |
| `path-pct-unreserved-probe` | `example.com:%41b%2Dc%5Fd%2Ee` | `https://example.com/Ab-c_d.e/did.jsonl` | 一致 |

## 解決スイート（`resolver-suite/`、`../resolver-suite.test.ts`）

DID URL の版指定と、後続が不正なログ（`missing-proof` / `invalid-json` / `missing-witness`）の解決結果を照合する。
`status: ok` で後続が不正なログのケースは、`allowInvalidLaterEntries: true` を指定して解決する（既定は拒否）。

1 点だけ期待値と異なる。`missing-witness` の 2 ケースは `updated` が `2000-01-01T12:03:00Z`（3 版目の時刻）だが、
3 版目は witness の承認が無い不正な版で、仕様は `updated` を「最後の**有効な**ログエントリの時刻」と定義する
（DID Document Metadata）。SDK は仕様どおり `2000-01-01T12:02:00Z` を返し、テストはこの差分を固定する。
