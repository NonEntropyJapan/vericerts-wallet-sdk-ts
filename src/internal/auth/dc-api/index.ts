/**
 * OpenID4VP 1.0 Appendix A（Digital Credentials API 連携）の sub-barrel。
 *
 * - request.ts:  要求の解析（unsigned / signed / multisigned の振り分けとパラメータ検証）。
 * - signed.ts:   署名付き要求の検証（`x509_hash`・`expected_origins`・`origin:` 拒否）。
 * - response.ts: `dc_api` / `dc_api.jwt` の応答生成（audience は `origin:<Origin>`）。
 */

export { parseDcApiRequest } from './request.js';
export { buildDcApiVPToken, createDcApiErrorResponse, createDcApiResponse } from './response.js';
export type {
  DcApiErrorData,
  DcApiPresentationRequest,
  DcApiProtocol,
  DcApiRequestInput,
  DcApiRequestOptions,
  DcApiResponseData,
  DcApiResponseMode,
} from './types.js';
