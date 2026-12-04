import { execFileSync } from 'node:child_process';
import { chmodSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import path from 'node:path';

// Generate distinct, short-lived credentials for each isolated Interop run.
// Only the local nginx fixture uses the private server key.
export function prepareInteropTls(consumer) {
  const target = path.join(consumer, 'test/interop/waltid/tls');
  mkdirSync(target, { mode: 0o700, recursive: true });
  const staging = mkdtempSync(path.join(tmpdir(), 'sdk-interop-tls-'));
  const openssl = (...args) => execFileSync('openssl', args, { cwd: staging, stdio: 'pipe' });
  try {
    const caCert = path.join(target, 'ca-cert.pem');
    const serverCert = path.join(target, 'server-cert.pem');
    const serverKey = path.join(target, 'server-key.pem');
    openssl('ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', 'ca.pem');
    openssl(
      'req',
      '-new',
      '-x509',
      '-key',
      'ca.pem',
      '-out',
      caCert,
      '-days',
      '2',
      '-subj',
      '/CN=SDK Interop fixture CA',
      '-addext',
      'basicConstraints=critical,CA:TRUE',
    );
    openssl('ecparam', '-name', 'prime256v1', '-genkey', '-noout', '-out', serverKey);
    chmodSync(serverKey, 0o600);
    openssl(
      'req',
      '-new',
      '-key',
      serverKey,
      '-out',
      'server.csr',
      '-subj',
      '/CN=issuer.waltid.interop.example',
    );
    writeFileSync(
      path.join(staging, 'server.cnf'),
      'basicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=serverAuth\nsubjectAltName=DNS:issuer.waltid.interop.example,DNS:verifier.waltid.interop.example,DNS:localhost,IP:127.0.0.1\n',
    );
    openssl(
      'x509',
      '-req',
      '-in',
      'server.csr',
      '-CA',
      caCert,
      '-CAkey',
      'ca.pem',
      '-CAcreateserial',
      '-CAserial',
      'ca.srl',
      '-out',
      serverCert,
      '-days',
      '1',
      '-extfile',
      'server.cnf',
    );
  } finally {
    rmSync(staging, { force: true, recursive: true });
  }
}
