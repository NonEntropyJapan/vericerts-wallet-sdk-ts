# did:webvh の仕様改訂の追跡

確認日: 2026-12-25（[`decentralized-identity/didwebvh`](https://github.com/decentralized-identity/didwebvh) の `main` `f43709a`、2026-12-22）。

## SDK の現在の扱い

- 対象は [did:webvh v1.0](https://identity.foundation/didwebvh/v1.0/) に固定する。
- `parameters.method` は `did:webvh:1.0` だけを受理する。`did:webvh:2.0` を含む他の値は、既定値へ読み替えず拒否する
  （fail-closed。`src/internal/identity/webvh/parameters.ts`）。
- 下の各トラックは記録だけで、実装していない。

## トラック

| トラック | 状態 | 本文・参照 | SDK の扱い |
| --- | --- | --- | --- |
| v1.0 | 現行仕様 | <https://identity.foundation/didwebvh/v1.0/> | 実装 |
| v1.1 | Editors Draft（`spec-v1.1`、2026-12-11 追加。追加時点の本文は見出し以外 v1.0 と同一） | <https://identity.foundation/didwebvh/v1.1/> | 追跡のみ |
| v2.0-alpha | Editors Draft（`spec/`） | <https://identity.foundation/didwebvh/next/> | 追跡のみ（下の実装案は未着手） |
| VH-Log 実験版 | EXPERIMENTAL（`spec-exp/`。**"Do not implement against this version."**） | <https://identity.foundation/didwebvh/experimental/> | watch のみ。実装しない |
| W3C DID Methods WG | FPWD 未公開 | 下の「W3C DID Methods WG」 | 追跡のみ |

### v1.1

未マージの PR:

- [#324](https://github.com/decentralized-identity/didwebvh/pull/324): 耐量子（PQ）署名の最小対応（ML-DSA-44 / 65 / 87。PQ を使った後は
  EdDSA へ戻せない。`did:key` の検証メソッド）。
- [#325](https://github.com/decentralized-identity/didwebvh/pull/325): 鍵をハッシュコミットで表し、展開した PQ 公開鍵をログに入れずに済ませる
  （`updateKeys` の廃止を含む）。

### v2.0-alpha

`main` にマージ済みの主な変更:

- `method` の値 `did:webvh:2.0` と、v1.0 からの移行手順（Upgrading a DID）。
- 暗黙の `#files` / `#whois` サービスを廃止。DID URL の path は、DID Document の `PathHandler` 型サービスだけで解決する。
- ドメイン名は IDNA2008 の A-label で DID に書く（解決側の Unicode 正規化・IDNA 処理を廃止）。

未マージの PR:

| PR | 内容 |
| --- | --- |
| [#316](https://github.com/decentralized-identity/didwebvh/pull/316) | `updateKeys` を廃止して `nextKeyHashes` のみにし、SCID の計算方法を変える |
| [#318](https://github.com/decentralized-identity/didwebvh/pull/318) | heartbeat（`versionTime` の間隔の要件） |
| [#319](https://github.com/decentralized-identity/didwebvh/pull/319) | `mldsa65-jcs-2024` cryptosuite（PQ を使った後は EdDSA へ戻せない） |
| [#320](https://github.com/decentralized-identity/didwebvh/pull/320) | `state` を省略可能にする |
| [#321](https://github.com/decentralized-identity/didwebvh/pull/321) | witness proof 数の上限 |
| [#329](https://github.com/decentralized-identity/didwebvh/pull/329) | TLS 証明書を持つ IP アドレスを許可する |

### VH-Log 実験版（watch のみ）

`did:webvh` を VH-Log の特殊化として定義し直せるかを試す版で、本文が実装しないよう求めている。v1.0 との主な互換差分 4 点:

1. 小数秒を持つ `versionTime` を拒否する（v1.0 は禁じていない）。
2. `null` のパラメータを拒否する。
3. watcher への通知のクエリが `POST /log?did=` から `POST /log?id=` に変わる。
4. HTTP(S) 以外の watcher URI の扱いが変わる（v1.0 は他の scheme を許す）。

### W3C DID Methods WG

- 開始の告知（2026-10-31）: <https://lists.w3.org/Archives/Public/public-credentials/2026Oct/0064.html>
- 議題メモ: <https://hackmd.io/k4cIK9vQSlaeg2pdHE51IQ>
- [DIF Newsletter #68](https://blog.identity.foundation/dif-newsletter-68/)
- FPWD（First Public Working Draft）は未公開。witness を approver に改称するか、watcher / witness の API を仕様に含めるかは未決。

## SDK 内の影響ファイル

パスは `src/internal/identity/webvh/` からの相対。

| ファイル | 現在の役割 | 改訂が入った場合の影響 |
| --- | --- | --- |
| `parameters.ts` | `parameters` の名前・型・値域と `method` の検証 | v2.0: `method` の受理値の追加と版ごとの規則の分岐。#316 / #325: `updateKeys` の廃止。#318: heartbeat のパラメータ。VH-Log: `null` の拒否 |
| `codec.ts` | JCS 正規化・SCID・entryHash・`state` を含むログエントリ型 | #316: SCID の計算方法の変更。#320: `state` の省略（型と検証の前提が変わる） |
| `state-id.ts` | `state.id` の SCID 一致と portable な移動 | v2.0: A-label 限定の識別子規則、v1.0 の U-label DID からの portable な改名。#320: `state` が無い版の扱い |
| `proof.ts` | `eddsa-jcs-2022` の proof 生成・検証 | #319 / #324 / #325: ML-DSA の cryptosuite、鍵の表現、PQ から戻さない規則。署名・鍵の長さと検証予算の見直し |
| `did-url.ts` | DID の構文と DID Log の取得（DID → HTTPS は `did-https.ts`） | v2.0: A-label 限定（`did-https.ts` の Unicode 正規化・IDNA 処理を版で分ける）。#329: IP アドレスの許可（現在は拒否） |
| `witness/` | witness 構成・`did-witness.json`・承認の検証 | #321: proof 数の上限（`limits.ts`）。#319 / #324: witness proof の cryptosuite。WG: approver への改称 |

今回の改訂で DID URL の扱いに関わるのは `did-url-parse.ts`・`dereference.ts`・`implicit-services.ts`・`parallel-web.ts`
（v2.0 では暗黙サービスを補わない）。

## v2.0-alpha 向け `@experimental` 実装の案（未着手）

### 前提

- 公開 API では `@vericerts/wallet-sdk/experimental` の下に置き、**既定オフ**。呼び出し側が明示したときだけ `did:webvh:2.0` を扱う。
- 既定の解決・生成は v1.0 のまま変えない。フラグの無い経路は、`did:webvh:2.0` を含む未知の `method` を拒否し続ける。
- 版をまたぐ規則: ログ内で `method` を下げる変更は拒否する。移行前の版の解決は v1.0 の規則（暗黙サービスを含む）を使う。

### 対象範囲

| 項目 | 内容 |
| --- | --- |
| `did:webvh:2.0` | `method` の受理、移行エントリ（1.0 → 2.0）の検証 |
| `PathHandler` | 暗黙の `#files` / `#whois` を補わず、`PathHandler` 型サービスだけで path を解決する |
| A-label 限定 | DID のドメインは ASCII。移行できない U-label の DID は v1.0 のまま扱う |

### 未マージ PR 待ちの項目

#316（`updateKeys` 廃止・SCID 計算）、#318（heartbeat）、#319（PQ）、#320（`state` 省略）、#321（witness proof 数）、
#329（IP アドレス）。マージされるまで実装しない。ログの形式と検証手順が変わるため、先に実装すると作り直しになる。

### 着手条件

次のすべてを満たしたら、実装の Issue を起こす。

1. W3C DID Methods WG が v2 系の FPWD を公開している。
2. #316 の扱い（マージか却下か）が決まっている。
3. 公式テストスイートに `did:webvh:2.0` のベクタがある。

## 再確認のトリガー

- W3C DID Methods WG の FPWD 公開。
- PR #316・#324・#325 のマージまたは却下。
- v1.1 の本文が v1.0 から変わる。
- v2.0 が Editors Draft でなくなる。
- VH-Log 実験版の "Do not implement" の指定が外れる。
