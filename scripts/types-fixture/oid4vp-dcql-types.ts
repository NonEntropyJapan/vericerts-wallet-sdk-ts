// 公開 /oid4vp だけで DCQL のクエリ・一致結果の型（claims path の要素・claim_sets・credential_sets・
// trusted_authorities）を名前で import できる consumer。
import type {
  CredentialMatch,
  DcqlClaim,
  DcqlClaimPathElement,
  DcqlClaimSet,
  DcqlCredentialSet,
  DcqlQuery,
  DcqlTrustedAuthority,
} from '@vericerts/vericerts-wallet-sdk/oid4vp';

const element: DcqlClaimPathElement = null;
const path: readonly DcqlClaimPathElement[] = ['items', 0, element];
const claim: DcqlClaim = { id: 'c', path };
const claimSet: DcqlClaimSet = ['c'];
const authority: DcqlTrustedAuthority = { type: 'aki', values: ['aki-value'] };
const credentialSet: DcqlCredentialSet = { options: [['q']], required: true };
const query: DcqlQuery = {
  credentials: [
    {
      id: 'q',
      format: 'dc+sd-jwt',
      claims: [claim],
      claim_sets: [claimSet],
      trusted_authorities: [authority],
    },
  ],
  credential_sets: [credentialSet],
};
const match: CredentialMatch = {
  credentialId: 'vc',
  queryId: 'q',
  matchedClaims: ['items.0.*'],
  matchedClaimPaths: [path],
};

export { match, query };
