// CertLens Automated Test Suite (generates ephemeral test certs/keys/CSRs via local OpenSSL in os.tmpdir)
import assert from 'node:assert/strict';
import { execFileSync } from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { analyzePemBundle } from './engine.js';

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'certlens-test-'));

try {
  // 1. Generate Root CA + Leaf Cert (RSA 2048 with SAN) + mismatched key + CSR
  const caKey = path.join(tmp, 'ca.key');
  const caCert = path.join(tmp, 'ca.crt');
  const leafKey = path.join(tmp, 'leaf.key');
  const leafCsr = path.join(tmp, 'leaf.csr');
  const leafCert = path.join(tmp, 'leaf.crt');
  const otherKey = path.join(tmp, 'other.key');
  const weakKey = path.join(tmp, 'weak.key');
  const weakCert = path.join(tmp, 'weak.crt');
  const extCfg = path.join(tmp, 'ext.cnf');
  const csrCfg = path.join(tmp, 'csr.cnf');

  fs.writeFileSync(extCfg, [
    'basicConstraints=CA:FALSE',
    'keyUsage=digitalSignature,keyEncipherment',
    'extendedKeyUsage=serverAuth,clientAuth',
    'subjectAltName=DNS:api.example.com,DNS:*.example.com,IP:192.0.2.10',
  ].join('\n'));

  fs.writeFileSync(csrCfg, [
    '[req]',
    'prompt=no',
    'distinguished_name=dn',
    'req_extensions=v3_req',
    '[dn]',
    'CN=api.example.com',
    'O=Example Corp',
    '[v3_req]',
    'subjectAltName=DNS:api.example.com,DNS:staging.example.com',
  ].join('\n'));

  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', caKey, '-out', caCert, '-days', '365', '-subj', '/CN=Example Test Root CA/O=Example Corp'], { stdio: 'pipe' });
  execFileSync('openssl', ['req', '-newkey', 'rsa:2048', '-nodes', '-keyout', leafKey, '-out', leafCsr, '-config', csrCfg], { stdio: 'pipe' });
  execFileSync('openssl', ['x509', '-req', '-in', leafCsr, '-CA', caCert, '-CAkey', caKey, '-CAcreateserial', '-out', leafCert, '-days', '90', '-sha256', '-extfile', extCfg], { stdio: 'pipe' });
  execFileSync('openssl', ['genrsa', '-out', otherKey, '2048'], { stdio: 'pipe' });
  execFileSync('openssl', ['req', '-x509', '-newkey', 'rsa:1024', '-nodes', '-keyout', weakKey, '-out', weakCert, '-days', '5', '-sha1', '-subj', '/CN=weak.example.com', '-addext', 'basicConstraints=CA:FALSE'], { stdio: 'pipe' });

  const caPem = fs.readFileSync(caCert, 'utf8');
  const leafPem = fs.readFileSync(leafCert, 'utf8');
  const leafKeyPem = fs.readFileSync(leafKey, 'utf8');
  const otherKeyPem = fs.readFileSync(otherKey, 'utf8');
  const csrPem = fs.readFileSync(leafCsr, 'utf8');
  const weakPem = fs.readFileSync(weakCert, 'utf8');

  // Test 1: Leaf cert parsing + SANs + KeyUsage + EKU
  const r1 = await analyzePemBundle(leafPem);
  assert.equal(r1.certs.length, 1);
  assert.equal(r1.certs[0].subject.cn, 'api.example.com');
  assert.equal(r1.certs[0].issuer.cn, 'Example Test Root CA');
  assert.equal(r1.certs[0].publicKey.bits, 2048);
  assert.equal(r1.certs[0].extensions.sans.length, 3);
  assert.ok(r1.certs[0].extensions.sans.some((s) => s.type === 'IP' && s.value === '192.0.2.10'));
  assert.ok(r1.certs[0].extensions.extKeyUsage.includes('serverAuth'));
  assert.ok(r1.certs[0].daysRemaining >= 88 && r1.certs[0].daysRemaining <= 90);
  console.log('PASS 1: X.509 leaf certificate parsing + SAN/EKU/validity');

  // Test 2: Valid chain order (leaf -> CA)
  const r2 = await analyzePemBundle(leafPem + '\n' + caPem);
  assert.equal(r2.certs.length, 2);
  assert.equal(r2.chainStatus.valid, true);
  assert.equal(r2.chainStatus.order, 'leaf-to-root');
  console.log('PASS 2: Fullchain leaf-to-root order validation');

  // Test 3: Reversed chain detection (CA -> leaf)
  const r3 = await analyzePemBundle(caPem + '\n' + leafPem);
  assert.equal(r3.chainStatus.valid, false);
  assert.equal(r3.chainStatus.order, 'reversed');
  assert.ok(r3.findings.some((f) => f.code === 'CHAIN_REVERSED'));
  console.log('PASS 3: Reversed chain detection');

  // Test 4: Private key match (matching PKCS#8/PKCS#1 key)
  const r4 = await analyzePemBundle(leafPem, leafKeyPem);
  assert.equal(r4.keyMatch.matched, true);
  assert.ok(r4.findings.some((f) => f.code === 'KEY_MATCH'));
  console.log('PASS 4: Private key positive match via modulus SHA-256');

  // Test 5: Private key mismatch detection
  const r5 = await analyzePemBundle(leafPem, otherKeyPem);
  assert.equal(r5.keyMatch.matched, false);
  assert.ok(r5.findings.some((f) => f.code === 'KEY_MISMATCH'));
  console.log('PASS 5: Private key mismatch detection');

  // Test 6: CSR parsing + SAN extraction + key match
  const r6 = await analyzePemBundle(csrPem, leafKeyPem);
  assert.equal(r6.csrs.length, 1);
  assert.equal(r6.csrs[0].subject.cn, 'api.example.com');
  assert.equal(r6.csrs[0].extensions.sans.length, 2);
  assert.equal(r6.keyMatch.matched, true);
  console.log('PASS 6: CSR parsing + extensionRequest SAN + private key match');

  // Test 7: Weak RSA-1024 + SHA-1 + <=7d expiry + missing SAN audit
  const r7 = await analyzePemBundle(weakPem);
  const codes = new Set(r7.findings.map((f) => f.code));
  assert.ok(codes.has('WEAK_RSA_KEY'), 'expected WEAK_RSA_KEY');
  assert.ok(codes.has('WEAK_SIGNATURE'), 'expected WEAK_SIGNATURE');
  assert.ok(codes.has('EXPIRING_SOON_7D'), 'expected EXPIRING_SOON_7D');
  assert.ok(codes.has('MISSING_SAN'), 'expected MISSING_SAN');
  console.log('PASS 7: Security audit rules (weak key/sig/7d expiry/missing SAN)');

  // Test 8: CLI --json & --fail-on-error exit code
  const cliOut = execFileSync(process.execPath, [path.join(path.dirname(new URL(import.meta.url).pathname), 'cli.mjs'), leafCert, '--key', leafKey, '--json'], { encoding: 'utf8' });
  const parsed = JSON.parse(cliOut);
  assert.equal(parsed[0].keyMatch.matched, true);
  let failedAsExpected = false;
  try {
    execFileSync(process.execPath, [path.join(path.dirname(new URL(import.meta.url).pathname), 'cli.mjs'), weakCert, '--fail-on-error'], { stdio: 'pipe' });
  } catch (e) {
    failedAsExpected = e.status === 1;
  }
  assert.equal(failedAsExpected, true);
  console.log('PASS 8: CLI JSON output & --fail-on-error CI gate');

  console.log('\nALL 8 CERTLENS TESTS PASSED!');
} finally {
  fs.rmSync(tmp, { recursive: true, force: true });
}
