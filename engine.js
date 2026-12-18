// CertLens Core Engine — 100% Offline X.509 / PEM / CSR Parser, Auditor & Key Matcher
// Zero external dependencies. Runs identically in modern browsers (WebCrypto) and Node.js >= 18.

const OIDS = {
  // DN attributes
  '2.5.4.3': 'CN',
  '2.5.4.6': 'C',
  '2.5.4.7': 'L',
  '2.5.4.8': 'ST',
  '2.5.4.10': 'O',
  '2.5.4.11': 'OU',
  '1.2.840.113549.1.9.1': 'emailAddress',
  // Signature algorithms
  '1.2.840.113549.1.1.4': 'md5WithRSAEncryption',
  '1.2.840.113549.1.1.5': 'sha1WithRSAEncryption',
  '1.2.840.113549.1.1.11': 'sha256WithRSAEncryption',
  '1.2.840.113549.1.1.12': 'sha384WithRSAEncryption',
  '1.2.840.113549.1.1.13': 'sha512WithRSAEncryption',
  '1.2.840.113549.1.1.10': 'rsassaPss',
  '1.2.840.10045.4.1': 'ecdsa-with-SHA1',
  '1.2.840.10045.4.3.2': 'ecdsa-with-SHA256',
  '1.2.840.10045.4.3.3': 'ecdsa-with-SHA384',
  '1.2.840.10045.4.3.4': 'ecdsa-with-SHA512',
  '1.3.101.112': 'Ed25519',
  '1.3.101.113': 'Ed448',
  // Public key algorithms & curves
  '1.2.840.113549.1.1.1': 'RSA',
  '1.2.840.10045.2.1': 'ECDSA',
  '1.2.840.10045.3.1.7': 'P-256 (prime256v1)',
  '1.3.132.0.34': 'P-384 (secp384r1)',
  '1.3.132.0.35': 'P-521 (secp521r1)',
  '1.3.132.0.10': 'secp256k1',
  // Extensions
  '2.5.29.15': 'keyUsage',
  '2.5.29.17': 'subjectAltName',
  '2.5.29.19': 'basicConstraints',
  '2.5.29.37': 'extKeyUsage',
  '1.2.840.113549.1.9.14': 'extensionRequest',
  // EKU
  '1.3.6.1.5.5.7.3.1': 'serverAuth',
  '1.3.6.1.5.5.7.3.2': 'clientAuth',
  '1.3.6.1.5.5.7.3.3': 'codeSigning',
  '1.3.6.1.5.5.7.3.4': 'emailProtection',
  '1.3.6.1.5.5.7.3.8': 'timeStamping',
  '1.3.6.1.5.5.7.3.9': 'OCSPSigning',
};

const KEY_USAGE_NAMES = [
  'digitalSignature',
  'nonRepudiation',
  'keyEncipherment',
  'dataEncipherment',
  'keyAgreement',
  'keyCertSign',
  'cRLSign',
  'encipherOnly',
  'decipherOnly',
];

export function base64ToBytes(b64) {
  const clean = b64.replace(/[^A-Za-z0-9+/=]/g, '');
  if (typeof Buffer !== 'undefined') {
    return new Uint8Array(Buffer.from(clean, 'base64'));
  }
  const bin = atob(clean);
  const out = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i);
  return out;
}

export function bytesToHex(bytes, sep = ':') {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0').toUpperCase()).join(sep);
}

export function extractPemBlocks(text) {
  const blocks = [];
  const re = /-----BEGIN ([A-Z0-9 ]+)-----([\s\S]*?)-----END \1-----/g;
  let m;
  while ((m = re.exec(text)) !== null) {
    const label = m[1].trim();
    const b64 = m[2].replace(/\s+/g, '');
    if (!b64) continue;
    blocks.push({ label, bytes: base64ToBytes(b64), raw: m[0] });
  }
  return blocks;
}

// Lightweight recursive ASN.1 DER decoder
export function parseAsn1(bytes, offset = 0, limit = bytes.length) {
  if (offset >= limit) throw new Error('Unexpected end of ASN.1 data');
  const start = offset;
  const tagByte = bytes[offset++];
  const tagClass = (tagByte & 0xc0) >> 6; // 0=Universal, 1=App, 2=Context, 3=Private
  const constructed = Boolean(tagByte & 0x20);
  let tagNumber = tagByte & 0x1f;
  if (tagNumber === 0x1f) {
    tagNumber = 0;
    while (offset < limit) {
      const b = bytes[offset++];
      tagNumber = (tagNumber << 7) | (b & 0x7f);
      if ((b & 0x80) === 0) break;
    }
  }

  if (offset >= limit) throw new Error('Truncated ASN.1 length');
  let lenByte = bytes[offset++];
  let length;
  if ((lenByte & 0x80) === 0) {
    length = lenByte;
  } else {
    const numOctets = lenByte & 0x7f;
    if (numOctets === 0 || numOctets > 6) throw new Error('Unsupported ASN.1 length encoding');
    length = 0;
    for (let i = 0; i < numOctets; i++) {
      if (offset >= limit) throw new Error('Truncated multi-byte ASN.1 length');
      length = length * 256 + bytes[offset++];
    }
  }

  const valueStart = offset;
  const valueEnd = valueStart + length;
  if (valueEnd > limit) throw new Error(`ASN.1 value exceeds bounds (${valueEnd} > ${limit})`);

  const node = {
    tagClass,
    constructed,
    tagNumber,
    start,
    valueStart,
    end: valueEnd,
    raw: bytes.subarray(start, valueEnd),
    value: bytes.subarray(valueStart, valueEnd),
    children: [],
  };

  if (constructed) {
    let pos = valueStart;
    while (pos < valueEnd) {
      const child = parseAsn1(bytes, pos, valueEnd);
      node.children.push(child);
      pos = child.end;
    }
  }
  return node;
}

function decodeOid(bytes) {
  if (!bytes.length) return '';
  const first = bytes[0];
  const parts = [Math.floor(first / 40), first % 40];
  let val = 0;
  for (let i = 1; i < bytes.length; i++) {
    const b = bytes[i];
    val = val * 128 + (b & 0x7f);
    if ((b & 0x80) === 0) {
      parts.push(val);
      val = 0;
    }
  }
  return parts.join('.');
}

function decodeString(node) {
  if (node.tagClass === 0 && node.tagNumber === 30) {
    // BMPString (UTF-16BE)
    let out = '';
    for (let i = 0; i + 1 < node.value.length; i += 2) {
      out += String.fromCharCode((node.value[i] << 8) | node.value[i + 1]);
    }
    return out;
  }
  return new TextDecoder('utf-8', { fatal: false }).decode(node.value);
}

function decodeTime(node) {
  const s = new TextDecoder('ascii').decode(node.value);
  if (node.tagNumber === 23) {
    // UTCTime: YYMMDDHHMMSSZ
    const m = /^(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z$/.exec(s);
    if (!m) return null;
    const yy = parseInt(m[1], 10);
    const year = yy >= 50 ? 1900 + yy : 2000 + yy;
    return new Date(Date.UTC(year, parseInt(m[2], 10) - 1, parseInt(m[3], 10), parseInt(m[4], 10), parseInt(m[5], 10), parseInt(m[6] || '0', 10)));
  }
  if (node.tagNumber === 24) {
    // GeneralizedTime: YYYYMMDDHHMMSSZ
    const m = /^(\d{4})(\d{2})(\d{2})(\d{2})(\d{2})(\d{2})?Z$/.exec(s);
    if (!m) return null;
    return new Date(Date.UTC(parseInt(m[1], 10), parseInt(m[2], 10) - 1, parseInt(m[3], 10), parseInt(m[4], 10), parseInt(m[5], 10), parseInt(m[6] || '0', 10)));
  }
  return null;
}

function decodeName(seqNode) {
  const attrs = [];
  for (const rdn of seqNode.children) {
    for (const atv of rdn.children) {
      if (atv.children.length >= 2) {
        const oid = decodeOid(atv.children[0].value);
        const key = OIDS[oid] || oid;
        const val = decodeString(atv.children[1]);
        attrs.push({ oid, key, value: val });
      }
    }
  }
  const str = attrs.map((a) => `${a.key}=${a.value}`).join(', ');
  const cn = attrs.find((a) => a.key === 'CN')?.value || '';
  return { attrs, str, cn };
}

function decodeAlgId(seqNode) {
  const oid = seqNode.children[0] ? decodeOid(seqNode.children[0].value) : '';
  const paramOid = seqNode.children[1] && seqNode.children[1].tagClass === 0 && seqNode.children[1].tagNumber === 6
    ? decodeOid(seqNode.children[1].value)
    : null;
  return { oid, name: OIDS[oid] || oid, paramOid, paramName: paramOid ? (OIDS[paramOid] || paramOid) : null };
}

function stripLeadingZero(bytes) {
  let i = 0;
  while (i < bytes.length - 1 && bytes[i] === 0) i++;
  return bytes.subarray(i);
}

function decodeSubjectPublicKeyInfo(spkiNode) {
  const alg = decodeAlgId(spkiNode.children[0]);
  const bitStr = spkiNode.children[1];
  const pubBytes = bitStr.value.subarray(1); // skip unused-bits octet

  let keyBits = null;
  let matchMaterial = pubBytes; // fallback
  let detail = alg.name;

  if (alg.oid === '1.2.840.113549.1.1.1') {
    // RSA: BIT STRING wraps SEQUENCE { modulus INTEGER, publicExponent INTEGER }
    try {
      const rsaSeq = parseAsn1(pubBytes);
      const modulus = stripLeadingZero(rsaSeq.children[0].value);
      keyBits = modulus.length * 8;
      matchMaterial = modulus;
      detail = `RSA ${keyBits}-bit`;
    } catch {}
  } else if (alg.oid === '1.2.840.10045.2.1') {
    const curve = alg.paramName || alg.paramOid || 'unknown';
    if (curve.includes('256')) keyBits = 256;
    else if (curve.includes('384')) keyBits = 384;
    else if (curve.includes('521')) keyBits = 521;
    matchMaterial = pubBytes;
    detail = `ECDSA ${curve}`;
  } else if (alg.oid === '1.3.101.112') {
    keyBits = 256;
    detail = 'Ed25519';
  }

  return {
    algorithm: alg.name,
    oid: alg.oid,
    curve: alg.paramName,
    bits: keyBits,
    detail,
    matchMaterial,
    spkiRaw: spkiNode.raw,
  };
}

function parseExtensionsSequence(extSeq) {
  const result = {
    sans: [],
    basicConstraints: null,
    keyUsage: [],
    extKeyUsage: [],
    rawCount: 0,
  };
  if (!extSeq || !extSeq.children) return result;
  result.rawCount = extSeq.children.length;

  for (const ext of extSeq.children) {
    if (ext.children.length < 2) continue;
    const oid = decodeOid(ext.children[0].value);
    const valNode = ext.children[ext.children.length - 1]; // OCTET STRING
    if (valNode.tagClass !== 0 || valNode.tagNumber !== 4) continue;

    try {
      if (oid === '2.5.29.17') {
        // SAN
        const sanSeq = parseAsn1(valNode.value);
        for (const entry of sanSeq.children) {
          if (entry.tagClass !== 2) continue;
          if (entry.tagNumber === 2) {
            result.sans.push({ type: 'DNS', value: new TextDecoder('ascii').decode(entry.value) });
          } else if (entry.tagNumber === 1) {
            result.sans.push({ type: 'Email', value: new TextDecoder('ascii').decode(entry.value) });
          } else if (entry.tagNumber === 6) {
            result.sans.push({ type: 'URI', value: new TextDecoder('ascii').decode(entry.value) });
          } else if (entry.tagNumber === 7) {
            if (entry.value.length === 4) {
              result.sans.push({ type: 'IP', value: Array.from(entry.value).join('.') });
            } else if (entry.value.length === 16) {
              const parts = [];
              for (let i = 0; i < 16; i += 2) {
                parts.push(((entry.value[i] << 8) | entry.value[i + 1]).toString(16));
              }
              result.sans.push({ type: 'IP', value: parts.join(':') });
            }
          }
        }
      } else if (oid === '2.5.29.19') {
        // Basic Constraints
        const bcSeq = parseAsn1(valNode.value);
        let isCA = false;
        let pathLen = null;
        for (const c of bcSeq.children) {
          if (c.tagClass === 0 && c.tagNumber === 1) isCA = c.value[0] !== 0;
          if (c.tagClass === 0 && c.tagNumber === 2) pathLen = c.value[c.value.length - 1];
        }
        result.basicConstraints = { isCA, pathLen };
      } else if (oid === '2.5.29.15') {
        // Key Usage BIT STRING
        const bs = parseAsn1(valNode.value);
        const unused = bs.value[0] || 0;
        const bits = [];
        for (let i = 1; i < bs.value.length; i++) {
          const byte = bs.value[i];
          const maxBit = i === bs.value.length - 1 ? 8 - unused : 8;
          for (let b = 0; b < maxBit; b++) {
            bits.push(Boolean(byte & (0x80 >> b)));
          }
        }
        bits.forEach((on, idx) => {
          if (on && KEY_USAGE_NAMES[idx]) result.keyUsage.push(KEY_USAGE_NAMES[idx]);
        });
      } else if (oid === '2.5.29.37') {
        // Extended Key Usage
        const ekuSeq = parseAsn1(valNode.value);
        for (const o of ekuSeq.children) {
          const eoid = decodeOid(o.value);
          result.extKeyUsage.push(OIDS[eoid] || eoid);
        }
      }
    } catch {}
  }
  return result;
}

export async function shaDigestHex(alg, bytes) {
  const subtle = globalThis.crypto?.subtle;
  if (!subtle) throw new Error('WebCrypto SubtleCrypto is unavailable');
  const buf = await subtle.digest(alg, bytes);
  return bytesToHex(new Uint8Array(buf), ':');
}

export async function parseCertificateDer(bytes, now = new Date()) {
  const root = parseAsn1(bytes);
  if (root.children.length < 3) throw new Error('Invalid X.509 Certificate structure');
  const tbs = root.children[0];
  const sigAlg = decodeAlgId(root.children[1]);

  let idx = 0;
  let version = 1;
  if (tbs.children[0].tagClass === 2 && tbs.children[0].tagNumber === 0) {
    version = (tbs.children[0].children[0]?.value[0] ?? 0) + 1;
    idx = 1;
  }

  const serialHex = bytesToHex(tbs.children[idx++].value, ':');
  const tbsSigAlg = decodeAlgId(tbs.children[idx++]);
  const issuer = decodeName(tbs.children[idx++]);
  const validityNode = tbs.children[idx++];
  const notBefore = decodeTime(validityNode.children[0]);
  const notAfter = decodeTime(validityNode.children[1]);
  const subject = decodeName(tbs.children[idx++]);
  const publicKey = decodeSubjectPublicKeyInfo(tbs.children[idx++]);

  let extensions = { sans: [], basicConstraints: null, keyUsage: [], extKeyUsage: [], rawCount: 0 };
  for (let i = idx; i < tbs.children.length; i++) {
    const c = tbs.children[i];
    if (c.tagClass === 2 && c.tagNumber === 3 && c.children[0]) {
      extensions = parseExtensionsSequence(c.children[0]);
    }
  }

  const msPerDay = 86400 * 1000;
  const daysRemaining = notAfter ? Math.floor((notAfter.getTime() - now.getTime()) / msPerDay) : null;
  const totalValidityDays = (notBefore && notAfter)
    ? Math.round((notAfter.getTime() - notBefore.getTime()) / msPerDay)
    : null;
  const isSelfSigned = subject.str !== '' && subject.str === issuer.str;

  const [sha256, sha1, pubKeyHash] = await Promise.all([
    shaDigestHex('SHA-256', bytes),
    shaDigestHex('SHA-1', bytes),
    shaDigestHex('SHA-256', publicKey.matchMaterial),
  ]);

  return {
    kind: 'certificate',
    version,
    serialHex,
    signatureAlgorithm: sigAlg.name || tbsSigAlg.name,
    subject,
    issuer,
    notBefore: notBefore ? notBefore.toISOString() : null,
    notAfter: notAfter ? notAfter.toISOString() : null,
    daysRemaining,
    totalValidityDays,
    isExpired: daysRemaining !== null && daysRemaining < 0,
    notYetValid: notBefore ? now.getTime() < notBefore.getTime() : false,
    isSelfSigned,
    publicKey: {
      algorithm: publicKey.algorithm,
      curve: publicKey.curve,
      bits: publicKey.bits,
      detail: publicKey.detail,
      matchHash: pubKeyHash,
    },
    extensions,
    fingerprints: { sha256, sha1 },
  };
}

export async function parseCsrDer(bytes) {
  const root = parseAsn1(bytes);
  if (root.children.length < 3) throw new Error('Invalid CSR structure');
  const cri = root.children[0];
  const sigAlg = decodeAlgId(root.children[1]);
  const version = (cri.children[0]?.value[0] ?? 0) + 1;
  const subject = decodeName(cri.children[1]);
  const publicKey = decodeSubjectPublicKeyInfo(cri.children[2]);

  let extensions = { sans: [], basicConstraints: null, keyUsage: [], extKeyUsage: [], rawCount: 0 };
  for (let i = 3; i < cri.children.length; i++) {
    const attrWrap = cri.children[i];
    if (attrWrap.tagClass === 2 && attrWrap.tagNumber === 0) {
      for (const attr of attrWrap.children) {
        if (attr.children.length >= 2) {
          const oid = decodeOid(attr.children[0].value);
          if (oid === '1.2.840.113549.1.9.14') {
            const setNode = attr.children[1];
            if (setNode.children[0]) {
              extensions = parseExtensionsSequence(setNode.children[0]);
            }
          }
        }
      }
    }
  }

  const [sha256, pubKeyHash] = await Promise.all([
    shaDigestHex('SHA-256', bytes),
    shaDigestHex('SHA-256', publicKey.matchMaterial),
  ]);

  return {
    kind: 'csr',
    version,
    signatureAlgorithm: sigAlg.name,
    subject,
    publicKey: {
      algorithm: publicKey.algorithm,
      curve: publicKey.curve,
      bits: publicKey.bits,
      detail: publicKey.detail,
      matchHash: pubKeyHash,
    },
    extensions,
    fingerprints: { sha256 },
  };
}

export async function parsePrivateKeyPem(pemText) {
  const blocks = extractPemBlocks(pemText);
  const keyBlock = blocks.find((b) => b.label.includes('PRIVATE KEY'));
  if (!keyBlock) return null;

  const root = parseAsn1(keyBlock.bytes);

  // PKCS#1 RSA PRIVATE KEY: SEQUENCE { version, modulus, pubExp, ... }
  if (keyBlock.label === 'RSA PRIVATE KEY') {
    const modulus = stripLeadingZero(root.children[1].value);
    const matchHash = await shaDigestHex('SHA-256', modulus);
    return { format: 'PKCS#1', algorithm: 'RSA', bits: modulus.length * 8, matchHash };
  }

  // SEC1 EC PRIVATE KEY: SEQUENCE { version, privKey OCTET, [0] curve?, [1] pubKey BIT STRING? }
  if (keyBlock.label === 'EC PRIVATE KEY') {
    let curve = null;
    let pubBytes = null;
    for (const c of root.children) {
      if (c.tagClass === 2 && c.tagNumber === 0 && c.children[0]) {
        const oid = decodeOid(c.children[0].value);
        curve = OIDS[oid] || oid;
      }
      if (c.tagClass === 2 && c.tagNumber === 1 && c.children[0]) {
        pubBytes = c.children[0].value.subarray(1);
      }
    }
    const matchHash = pubBytes ? await shaDigestHex('SHA-256', pubBytes) : null;
    return { format: 'SEC1', algorithm: 'ECDSA', curve, matchHash };
  }

  // PKCS#8 PRIVATE KEY: SEQUENCE { version, algId, privateKey OCTET STRING }
  if (keyBlock.label === 'PRIVATE KEY') {
    const alg = decodeAlgId(root.children[1]);
    const innerBytes = root.children[2].value;
    if (alg.oid === '1.2.840.113549.1.1.1') {
      const rsaSeq = parseAsn1(innerBytes);
      const modulus = stripLeadingZero(rsaSeq.children[1].value);
      const matchHash = await shaDigestHex('SHA-256', modulus);
      return { format: 'PKCS#8', algorithm: 'RSA', bits: modulus.length * 8, matchHash };
    }
    if (alg.oid === '1.2.840.10045.2.1') {
      const ecSeq = parseAsn1(innerBytes);
      let pubBytes = null;
      for (const c of ecSeq.children) {
        if (c.tagClass === 2 && c.tagNumber === 1 && c.children[0]) {
          pubBytes = c.children[0].value.subarray(1);
        }
      }
      const matchHash = pubBytes ? await shaDigestHex('SHA-256', pubBytes) : null;
      return { format: 'PKCS#8', algorithm: 'ECDSA', curve: alg.paramName, matchHash };
    }
    return { format: 'PKCS#8', algorithm: alg.name, matchHash: null };
  }

  return { format: keyBlock.label, algorithm: 'UNKNOWN', matchHash: null };
}

export function auditChainAndCerts(certs, csrList = [], keyInfo = null, opts = {}) {
  const warnDays = opts.warnDays ?? 30;
  const critDays = opts.critDays ?? 7;
  const findings = [];

  certs.forEach((cert, idx) => {
    const tag = certs.length > 1 ? `Cert #${idx + 1} (${cert.subject.cn || cert.subject.str})` : (cert.subject.cn || 'Certificate');
    if (cert.notYetValid) {
      findings.push({ severity: 'CRITICAL', code: 'NOT_YET_VALID', message: `${tag}: Certificate is not valid until ${cert.notBefore}.` });
    }
    if (cert.isExpired) {
      findings.push({ severity: 'CRITICAL', code: 'EXPIRED', message: `${tag}: Certificate expired ${Math.abs(cert.daysRemaining)} day(s) ago (${cert.notAfter}).` });
    } else if (cert.daysRemaining !== null && cert.daysRemaining <= critDays) {
      findings.push({ severity: 'CRITICAL', code: 'EXPIRING_SOON_7D', message: `${tag}: Expires in ${cert.daysRemaining} day(s) (≤ ${critDays}d urgent threshold).` });
    } else if (cert.daysRemaining !== null && cert.daysRemaining <= warnDays) {
      findings.push({ severity: 'WARNING', code: 'EXPIRING_SOON_30D', message: `${tag}: Expires in ${cert.daysRemaining} day(s) (≤ ${warnDays}d renewal window).` });
    }

    const sigLower = (cert.signatureAlgorithm || '').toLowerCase();
    if (sigLower.includes('md5') || sigLower.includes('sha1')) {
      findings.push({ severity: 'CRITICAL', code: 'WEAK_SIGNATURE', message: `${tag}: Uses deprecated signature algorithm (${cert.signatureAlgorithm}).` });
    }

    if (cert.publicKey.algorithm === 'RSA' && cert.publicKey.bits && cert.publicKey.bits < 2048) {
      findings.push({ severity: 'CRITICAL', code: 'WEAK_RSA_KEY', message: `${tag}: RSA key size is ${cert.publicKey.bits}-bit (< 2048-bit minimum).` });
    }

    const isCA = Boolean(cert.extensions.basicConstraints?.isCA);
    if (idx === 0 && !isCA && cert.extensions.sans.length === 0) {
      findings.push({ severity: 'WARNING', code: 'MISSING_SAN', message: `${tag}: Leaf certificate has no Subject Alternative Name (SAN); modern browsers reject CN-only certs.` });
    }

    if (idx === 0 && !isCA && cert.totalValidityDays !== null && cert.totalValidityDays > 398) {
      findings.push({ severity: 'WARNING', code: 'VALIDITY_OVER_398D', message: `${tag}: Validity span is ${cert.totalValidityDays} days (> 398-day browser/CA-B Forum limit).` });
    }

    if (idx === 0 && cert.isSelfSigned && certs.length === 1) {
      findings.push({ severity: 'INFO', code: 'SELF_SIGNED', message: `${tag}: Self-signed certificate (expected for internal CAs/dev, untrusted by public browsers).` });
    }
  });

  // Chain order verification
  let chainStatus = null;
  if (certs.length > 1) {
    let forwardLinks = 0;
    let reverseLinks = 0;
    for (let i = 0; i < certs.length - 1; i++) {
      if (certs[i].issuer.str === certs[i + 1].subject.str) forwardLinks++;
      if (certs[i + 1].issuer.str === certs[i].subject.str) reverseLinks++;
    }
    if (forwardLinks === certs.length - 1) {
      chainStatus = { valid: true, order: 'leaf-to-root', summary: `Valid chain order (${certs.length} certs, leaf → issuer).` };
      findings.push({ severity: 'OK', code: 'CHAIN_ORDER_OK', message: chainStatus.summary });
    } else if (reverseLinks === certs.length - 1) {
      chainStatus = { valid: false, order: 'reversed', summary: 'Chain order appears REVERSED (root/intermediate placed before leaf). Reverse the PEM blocks.' };
      findings.push({ severity: 'CRITICAL', code: 'CHAIN_REVERSED', message: chainStatus.summary });
    } else {
      chainStatus = { valid: false, order: 'broken', summary: `Broken or incomplete chain (${forwardLinks}/${certs.length - 1} issuer links matched).` };
      findings.push({ severity: 'WARNING', code: 'CHAIN_BROKEN', message: chainStatus.summary });
    }
  }

  // Private key matching against leaf cert or first CSR
  let keyMatch = null;
  const target = certs[0] || csrList[0] || null;
  if (keyInfo && target) {
    if (keyInfo.matchHash && target.publicKey.matchHash) {
      const matched = keyInfo.matchHash === target.publicKey.matchHash;
      keyMatch = {
        matched,
        keyAlgorithm: keyInfo.algorithm,
        keyFormat: keyInfo.format,
        keyHash: keyInfo.matchHash,
        targetHash: target.publicKey.matchHash,
      };
      if (matched) {
        findings.push({ severity: 'OK', code: 'KEY_MATCH', message: `Private key (${keyInfo.format} ${keyInfo.algorithm}) matches the ${target.kind} public key (SHA-256 hash identical).` });
      } else {
        findings.push({ severity: 'CRITICAL', code: 'KEY_MISMATCH', message: `Private key DOES NOT match the ${target.kind} public key!` });
      }
    } else {
      keyMatch = { matched: null, reason: 'Private key does not embed public key parameters for direct local hash comparison.' };
      findings.push({ severity: 'INFO', code: 'KEY_MATCH_UNAVAILABLE', message: keyMatch.reason });
    }
  }

  return { findings, chainStatus, keyMatch };
}

export function buildOpensslCommands(primaryDomain = 'example.com') {
  const host = (primaryDomain || 'example.com').replace(/^\*\./, '');
  return [
    '# Inspect local PEM certificate details',
    'openssl x509 -in fullchain.pem -noout -text',
    '',
    '# Check expiration date quickly',
    'openssl x509 -in fullchain.pem -noout -dates -subject -issuer',
    '',
    '# Verify RSA certificate and private key match (compare SHA-256 hashes)',
    'openssl x509 -noout -modulus -in cert.pem | openssl sha256',
    'openssl rsa  -noout -modulus -in privkey.pem | openssl sha256',
    '',
    `# Fetch live TLS certificate chain from ${host}:443`,
    `openssl s_client -showcerts -servername ${host} -connect ${host}:443 </dev/null 2>/dev/null | openssl x509 -noout -dates -subject -issuer`,
  ].join('\n');
}

export async function analyzePemBundle(pemInput, keyInput = '', opts = {}) {
  const blocks = extractPemBlocks(pemInput || '');
  const now = opts.now || new Date();
  const certs = [];
  const csrs = [];
  let embeddedKeyPem = keyInput || '';

  for (const blk of blocks) {
    if (blk.label === 'CERTIFICATE' || blk.label === 'X509 CERTIFICATE') {
      certs.push(await parseCertificateDer(blk.bytes, now));
    } else if (blk.label === 'CERTIFICATE REQUEST' || blk.label === 'NEW CERTIFICATE REQUEST') {
      csrs.push(await parseCsrDer(blk.bytes));
    } else if (blk.label.includes('PRIVATE KEY') && !embeddedKeyPem) {
      embeddedKeyPem = blk.raw;
    }
  }

  const keyInfo = embeddedKeyPem ? await parsePrivateKeyPem(embeddedKeyPem) : null;
  const { findings, chainStatus, keyMatch } = auditChainAndCerts(certs, csrs, keyInfo, opts);

  const primaryDomain = certs[0]?.extensions?.sans?.find((s) => s.type === 'DNS')?.value
    || certs[0]?.subject?.cn
    || csrs[0]?.subject?.cn
    || 'example.com';

  return {
    certs,
    csrs,
    keyInfo,
    chainStatus,
    keyMatch,
    findings,
    opensslCommands: buildOpensslCommands(primaryDomain),
  };
}
