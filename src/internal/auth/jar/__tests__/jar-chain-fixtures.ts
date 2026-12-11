/**
 * ルート CA → 中間 CA（1 枚以上）→ リーフの JAR 署名者フィクスチャ。
 *
 * 中間 CA の失効照合（`revokedSerials`）のテストで、中間のシリアルを個別に指定できるようにする。
 * 証明書の組み立ては `trust/rp-access/__tests__/fixtures.ts` の `makeRpCertificate` を再利用する。
 */

import {
  makeRpCertificate,
  type RpCertFixture,
} from '../../../trust/rp-access/__tests__/fixtures.js';
import { CLIENT_ID, type JarSigner, makeJarSigner } from './jar-fixtures.js';

/** 中間証明書のシリアルは 200 + index（16 進 `c8` …。最上位ビットが立つので DER に符号 0x00 が付く）。 */
export const INTERMEDIATE_SERIAL_BASE = 200;
/** リーフのシリアル（16 進 `fa`）。 */
export const LEAF_SERIAL = 250;

export interface ChainSigner extends JarSigner {
  /** ルートに近い順の中間 CA。`x5c` は `[リーフ, ...中間を葉に近い順]` で載せる。 */
  readonly intermediates: readonly RpCertFixture[];
  /** `x5c` に載せる DER の並び（リーフ、リーフの発行者に近い中間 CA の順）。 */
  readonly x5cChain: readonly Uint8Array[];
}

/**
 * ルート（Trust Anchor）→ 中間 CA × `count` → リーフ（SAN URI は `origin`、既定 `CLIENT_ID`）。
 *
 * @param count 中間 CA の枚数（1 以上）。
 */
export function makeChainSigner(count: number, origin: string = CLIENT_ID): ChainSigner {
  const base = makeJarSigner({ origin });
  const intermediates: RpCertFixture[] = [];
  let issuer: RpCertFixture = base.ca;
  for (let i = 0; i < count; i++) {
    const intermediate = makeRpCertificate({
      subject: { organizationName: `Test Intermediate CA ${i}`, country: 'DE' },
      kind: 'ec',
      ca: true,
      serial: INTERMEDIATE_SERIAL_BASE + i,
      issuer: { name: issuer.subjectName, privateKey: issuer.privateKey, kind: 'ec' },
    });
    intermediates.push(intermediate);
    issuer = intermediate;
  }
  const rp = makeRpCertificate({
    subject: { organizationName: 'Chain Verifier', country: 'DE' },
    kind: 'ec',
    origin,
    serial: LEAF_SERIAL,
    issuer: { name: issuer.subjectName, privateKey: issuer.privateKey, kind: 'ec' },
  });
  const x5cChain = [rp.der, ...[...intermediates].reverse().map((c) => c.der)];
  return { ...base, rp, intermediates, x5cChain };
}
