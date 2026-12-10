import { spawnSync } from 'node:child_process';
import { isMainModule } from '../lib/is-main-module.mjs';
import { cleanEnvironment } from './environment.mjs';

export function parseAdvisories(stdout) {
  const parsed = JSON.parse(stdout);
  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed))
    throw new Error('Invalid audit report');
  const findings = [];
  for (const [pkgName, advisories] of Object.entries(parsed)) {
    if (!Array.isArray(advisories)) throw new Error('Invalid audit advisory list');
    for (const advisory of advisories) {
      if (!advisory || !['info', 'low', 'moderate', 'high', 'critical'].includes(advisory.severity))
        throw new Error('Invalid audit advisory severity');
      findings.push({ pkgName, ...advisory });
    }
  }
  return findings;
}

export function parseCriticalAdvisories(stdout) {
  return parseAdvisories(stdout.trim() || '{}').filter(
    (advisory) => advisory.severity === 'critical',
  );
}

function runAudit(cwd, spawn, args, options = {}) {
  const result = spawn('bun', ['audit', '--json', ...args], {
    cwd,
    env: cleanEnvironment(),
    encoding: 'utf8',
    ...options,
  });
  if (result.error || result.signal || ![0, 1].includes(result.status))
    throw new Error('SDK dependency audit failed');
  return result;
}

export function readProductionAuditReport(cwd, audited, spawn = spawnSync) {
  if (!Array.isArray(audited) || !audited.length) {
    throw new Error('SDK production audit targets are missing');
  }
  const { status, stdout, stderr } = runAudit(cwd, spawn, [], {
    timeout: 30_000,
    maxBuffer: 4 * 1024 * 1024,
  });
  const report = stdout?.trim();
  const diagnostic = stderr?.trim() ?? '';
  const banner = /^bun audit v[0-9]+\.[0-9]+\.[0-9]+ \([a-f0-9]+\)$/;
  if (!report || (diagnostic && !banner.test(diagnostic))) {
    throw new Error('Incomplete SDK production audit report');
  }
  const findings = parseAdvisories(report);
  if ((status === 0) !== (findings.length === 0)) {
    throw new Error('Inconsistent SDK production audit result');
  }
  // Filtering by name is conservative: a finding for any locked version of a target is kept.
  const targets = new Set(audited);
  return JSON.stringify(
    Object.fromEntries(
      Object.entries(JSON.parse(report))
        .filter(([name]) => targets.has(name))
        .sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0)),
    ),
  );
}

export function audit(cwd, spawn = spawnSync) {
  const result = runAudit(cwd, spawn, []);
  const text = result.stdout ?? '';
  if (!text.trim() && result.status !== 0)
    throw new Error('SDK dependency audit returned no report');
  const findings = parseCriticalAdvisories(text);
  console.log(`SDK dependency advisory report: ${text.trim() || '{}'}`);
  if (findings.length)
    throw new Error(
      `Critical SDK advisories: ${findings.map((x) => `${x.pkgName}: ${x.url}`).join(', ')}`,
    );
  console.log('SDK dependency audit: no Critical advisories');
}
if (isMainModule(import.meta.url)) {
  if (process.argv.length !== 2) throw new Error('SDK audit takes no options');
  audit(process.cwd());
}
