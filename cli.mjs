#!/usr/bin/env node
// CertLens CLI — Zero-dependency offline X.509 / PEM / CSR auditor for local & CI pipelines
import fs from 'node:fs';
import path from 'node:path';
import { analyzePemBundle } from './engine.js';

const args = process.argv.slice(2);
if (args.length === 0 || args.includes('-h') || args.includes('--help')) {
  console.log(`CertLens CLI — 100% Offline X.509 Certificate & CSR Auditor

Usage:
  node cli.mjs <file-or-dir> [--key <privkey.pem>] [--warn-days 30] [--json] [--fail-on-error]

Examples:
  node cli.mjs ./fullchain.pem --key ./privkey.pem
  node cli.mjs ./certs/ --warn-days 30 --fail-on-error
  node cli.mjs ./server.csr --json`);
  process.exit(0);
}

let targetPath = '';
let keyPath = '';
let warnDays = 30;
let asJson = false;
let failOnError = false;

for (let i = 0; i < args.length; i++) {
  const a = args[i];
  if (a === '--key') keyPath = args[++i] || '';
  else if (a === '--warn-days') warnDays = Number(args[++i] || 30);
  else if (a === '--json') asJson = true;
  else if (a === '--fail-on-error') failOnError = true;
  else if (!a.startsWith('-')) targetPath = a;
}

if (!targetPath || !fs.existsSync(targetPath)) {
  console.error('Error: target file or directory not found:', targetPath);
  process.exit(2);
}

function collectFiles(p) {
  const st = fs.statSync(p);
  if (st.isFile()) return [p];
  const files = [];
  for (const entry of fs.readdirSync(p, { withFileTypes: true })) {
    if (entry.name.startsWith('.')) continue;
    const full = path.join(p, entry.name);
    if (entry.isDirectory()) files.push(...collectFiles(full));
    else if (/\.(pem|crt|cer|csr)$/i.test(entry.name)) files.push(full);
  }
  return files;
}

const keyText = keyPath && fs.existsSync(keyPath) ? fs.readFileSync(keyPath, 'utf8') : '';
const files = collectFiles(targetPath);
const reports = [];
let hasCritical = false;

for (const f of files) {
  const pem = fs.readFileSync(f, 'utf8');
  const res = await analyzePemBundle(pem, keyText, { warnDays });
  const criticals = res.findings.filter((x) => x.severity === 'CRITICAL');
  if (criticals.length > 0) hasCritical = true;
  reports.push({ file: f, ...res });
}

if (asJson) {
  console.log(JSON.stringify(reports, null, 2));
} else {
  for (const r of reports) {
    console.log(`\n=== ${r.file} ===`);
    for (const c of r.certs) {
      console.log(`  [CERT] CN=${c.subject.cn || '-'} | Issuer=${c.issuer.cn || c.issuer.str} | Key=${c.publicKey.detail} | DaysLeft=${c.daysRemaining}`);
      if (c.extensions.sans.length) {
        console.log(`         SANs: ${c.extensions.sans.map((s) => `${s.type}:${s.value}`).join(', ')}`);
      }
    }
    for (const csr of r.csrs) {
      console.log(`  [CSR]  CN=${csr.subject.cn || '-'} | Key=${csr.publicKey.detail} | SANs=${csr.extensions.sans.map((s) => s.value).join(', ') || '-'}`);
    }
    for (const f of r.findings) {
      console.log(`  [${f.severity}] ${f.code}: ${f.message}`);
    }
  }
}

if (failOnError && hasCritical) process.exit(1);
