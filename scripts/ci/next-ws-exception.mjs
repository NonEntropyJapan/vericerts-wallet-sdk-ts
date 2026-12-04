import { packageName } from '../release-plan.mjs';
import { parseAdvisories } from './audit.mjs';
import { validRevision } from './git-projection.mjs';
import { productionAuditHasBlockers } from './production-audit.mjs';

const advisoryUrl = 'https://github.com/advisories/GHSA-37g9-w4hg-h9qr';
const lockSha256 = 'e95d6fca807427380e050081a9b5ca9d7919b30662b4515b8f976954e473aff6';

// A review record only. The existing handoff continues to hold on High.
export function describeNextWsException({ plan, publishedLatest, approval, subject, audit }) {
  const hold = { action: 'hold', reason: 'production-advisory-high-or-critical' };
  if (
    publishedLatest !== '0.1.2' ||
    plan?.action !== 'plan' ||
    plan.packageName !== packageName ||
    plan.channel !== 'latest' ||
    plan.version !== '0.1.3' ||
    !validRevision(plan.sha) ||
    approval?.version !== plan.version ||
    approval.sha !== plan.sha ||
    !/^[a-f0-9]{64}$/.test(approval.tarballSha256 ?? '') ||
    subject?.sha !== plan.sha ||
    subject.scope !== 'production' ||
    subject.lockSha256 !== lockSha256 ||
    !/^[a-f0-9]{64}$/.test(subject.dependencyGraphSha256 ?? '') ||
    ![approval.runId, approval.attempt, approval.artifactId, audit?.checkedAt].every(
      (value) => Number.isSafeInteger(value) && value > 0,
    ) ||
    audit.runId !== approval.runId ||
    audit.attempt !== approval.attempt
  )
    return hold;
  if (!productionAuditHasBlockers(subject, audit)) return hold;
  const findings = parseAdvisories(audit.report).filter(
    ({ severity }) => severity === 'high' || severity === 'critical',
  );
  const [finding] = findings;
  if (
    findings.length !== 1 ||
    finding.pkgName !== 'ws' ||
    finding.severity !== 'high' ||
    finding.id !== 1251030 ||
    finding.url !== advisoryUrl ||
    finding.vulnerable_versions !== '>=8.0.0 <8.23.0'
  )
    return hold;
  return {
    action: 'exception-candidate-for-review',
    version: plan.version,
    sha: plan.sha,
    tarballSha256: approval.tarballSha256,
    lockSha256,
    runId: approval.runId,
    attempt: approval.attempt,
    artifactId: approval.artifactId,
    auditReportSha256: audit.reportSha256,
    advisory: 'GHSA-37g9-w4hg-h9qr',
    establishedPaths: ['ethers@6.17.0 > ws@8.21.0', 'viem@2.54.2 > ws@8.21.0'],
  };
}
