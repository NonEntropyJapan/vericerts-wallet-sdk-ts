/**
 * wallet 認証鍵の追加を、固定の鍵・固定の署名済み操作（実形式。`did:key` multikey / DAG-CBOR / low-S の 64 バイト署名 /
 * CIDv1）で検証する。値は固定の秘密鍵（rotation key = secp256k1、wallet 認証鍵 = P-256）から決定的に出したもの。
 * 実 plc.directory へは接続しない。
 */

import { describe, expect, it } from 'bun:test';
import { p256 } from '@noble/curves/nist.js';
import { secp256k1 } from '@noble/curves/secp256k1.js';
import { addWalletKeyToDidPlc } from '../add-wallet-key.js';
import { verifyAuditLog } from '../audit-log.js';
import { parseOperation } from '../operation.js';
import { walletKeyFromJwk } from '../wallet-key.js';
import { entry, mutableDirectory } from './plc.fixtures.js';

const ROTATION_SECRET = new Uint8Array(32).fill(7);
const WALLET_SECRET = new Uint8Array(32).fill(9);

const ROTATION_KEY = 'did:key:zQ3shXgWjVsCJsv9mBm6kVqFSjAnErMg3zG9CcyvmUCCaFRCr';
const WALLET_KEY = 'did:key:zDnaeY3trVxVedZS1deaj8NG4QRMu5yrkGMAmcq4VWMckY7fA';
const ATPROTO_KEY = 'did:key:zDnaeiAaQi9WgMeD7FpbYmLET69YCKgbkVz5hWZKH3VmXLhPW';
const DID = 'did:plc:clwu233wex7amdsdo33szndi';

const GENESIS = {
  type: 'plc_operation',
  rotationKeys: [ROTATION_KEY],
  verificationMethods: { atproto: ATPROTO_KEY },
  alsoKnownAs: ['at://alice.example.com'],
  services: {},
  prev: null,
  sig: 'ByYoJBOd6LmZdMJJ0KfH3xtNRW_zScITyqpkMDug0wpqBp7NSB19AbV56ji9h4F1gWpQn8AkhEyc8u5TWvjGqg',
};
const GENESIS_CID = 'bafyreias5vgw65rf7yda4q3w64wli2gsn2l2jqvjg4kgzbdjqz2i2smzsq';
const UPDATE = {
  type: 'plc_operation',
  rotationKeys: [ROTATION_KEY],
  verificationMethods: { atproto: ATPROTO_KEY, vericerts: WALLET_KEY },
  alsoKnownAs: ['at://alice.example.com'],
  services: {},
  prev: GENESIS_CID,
  sig: 'XziNgO3istWhEPDbxyuILb842dAEENtJXLezVflgNtNWK8QOr6FL6SM215-HxhhELa-b6bXNT5Krx66N6Md4gQ',
};
const UPDATE_CID = 'bafyreiafwzrfyhjsdi6g6365otaip7r2fm7i5c6a667ocruyabyeckadw4';

const b64u = (bytes: Uint8Array): string => Buffer.from(bytes).toString('base64url');
const walletUncompressed = p256.getPublicKey(WALLET_SECRET, false);
const WALLET_JWK = {
  kty: 'EC',
  crv: 'P-256',
  x: b64u(walletUncompressed.slice(1, 33)),
  y: b64u(walletUncompressed.slice(33)),
};

describe('固定 fixture: wallet 認証鍵（P-256）と PLC operation の署名形式', () => {
  it('P-256 の公開鍵 JWK は multikey の did:key（zDn...）になる', () => {
    expect(walletKeyFromJwk(WALLET_JWK).didKey).toBe(WALLET_KEY);
  });

  it('固定の操作列は監査ログ検証を通り、tip の CID と状態が一致する（prev = 直前の CID、sig は low-S の 64 バイト）', () => {
    const entries = [
      entry(DID, GENESIS, '2026-10-01T00:00:00.000Z'),
      entry(DID, UPDATE, '2026-10-02T00:00:00.000Z'),
    ];
    expect(entries.map((e) => e.cid)).toEqual([GENESIS_CID, UPDATE_CID]);
    const tip = verifyAuditLog(DID, entries);
    expect(tip.cid).toBe(UPDATE_CID);
    expect(tip.data?.verificationMethods).toEqual({ atproto: ATPROTO_KEY, vericerts: WALLET_KEY });
    expect(Buffer.from(parseOperation(UPDATE).sig, 'base64url')).toHaveLength(64);
  });

  it('addWalletKeyToDidPlc は、固定の genesis から固定の操作と同一のバイト列を公開する', async () => {
    const directory = mutableDirectory(DID, [entry(DID, GENESIS, '2026-10-01T00:00:00.000Z')]);
    await addWalletKeyToDidPlc({
      did: DID,
      walletPublicKeyJwk: WALLET_JWK,
      approve: () => true,
      sign: {
        signer: async (unsigned) => secp256k1.sign(unsigned, ROTATION_SECRET, { lowS: true }),
        signerKey: ROTATION_KEY,
      },
      fetchFn: directory.fetchFn,
    });
    expect(directory.posts).toEqual([UPDATE]);
  });
});
