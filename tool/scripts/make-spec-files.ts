// Writes everything that is derived, so nothing derived is ever typed by hand:
//   spec/bix-1.0.schema.json   from BIX_SCHEMA_1_0 (frozen: it must come out as published)
//   spec/bix-1.1.schema.json   from BIX_SCHEMA_1_1
//   examples/**                from examples/src/*.json, signed with the public test keys
//   examples/documents/*.pdf   invented sample papers whose hashes the construction example lists
//   test/vectors.json          the test vectors a second implementation must reproduce, with the
//                              DNS digest values, records and checks (spec section 13) under digest
//   test/well-formed.json      files a reader must accept or refuse (tool/scripts/well-formed-cases.ts)
//   examples/invoices/*.bixsig invoice signatures over the hand-written sample invoices (section 15),
//                              and RE-2026-0043.pdf, a PDF carrying the CII invoice, the card and the signature
//
// The keys here are test keys. Their seeds are printed in test/vectors.json. Never trust a
// signature made with them.

import { mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { BIX_SCHEMA_1_0, BIX_SCHEMA_1_1, DIGEST_TAGS, EUID_PATTERN_DE, b64u, euidWarnings, heldOf, parseEuid, canonical, checkDigest, digestRecord, digestValue, digestValuesOf, fileName, hex, keysFile, newKey, normalizeDigestValue, payloadHash, readDigestRecords, serialize, sign, signedMessage, unb64u, validate, versionFor, type BixFile, type BixPayload, type DigestTag, type PublishedKey } from '../src/bix.ts'
import { checkEntry, checkHistory, checkpointText, consistencyProof, entryBytes, entrySignedMessage, inclusionProof, leafHash, LOG_COMMIT_PREFIX, merkleRoot, noteVerifierKey, paymentCommitment, signCheckpoint, signEntry, type LogEntry, type LogEntryBody } from '../src/tlog.ts'
import { invoiceSignedMessage, invoiceStatement, invoiceSigName, invoiceValues, serializeInvoiceSig, signInvoice, verifyInvoice, type InvoiceSigFile } from '../src/invoice-sig.ts'
import { attachBix, attachInvoiceSignature } from '../src/pdf.ts'
import pdfLib from 'pdf-lib'
import { wellFormedCases } from './well-formed-cases.ts'

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..')
const put = (path: string, body: string | Uint8Array): void => {
  mkdirSync(dirname(join(root, path)), { recursive: true })
  writeFileSync(join(root, path), body)
}
const json = (v: unknown): string => JSON.stringify(v, null, 2) + '\n'
const utf8 = (t: string): Uint8Array => new TextEncoder().encode(t)

const seed = (start: number): Uint8Array => Uint8Array.from({ length: 32 }, (_, i) => start + i)
const TEST_KEY = newKey(seed(0))
const OTHER_KEY = newKey(seed(32))
/** The document-signing key of Max Mustermann in the construction example (entity.powers). */
const DOCUMENT_KEY = newKey(seed(64))
const AT = '2026-12-05T10:00:00Z'

put('spec/bix-1.0.schema.json', json(BIX_SCHEMA_1_0))
put('spec/bix-1.1.schema.json', json(BIX_SCHEMA_1_1))

for (const dir of ['unsigned', 'signed', 'tampered', 'revisions', 'keys', 'documents']) rmSync(join(root, 'examples', dir), { recursive: true, force: true })

/**
 * A one-page PDF with a few lines of Helvetica, written byte for byte so its hash never changes.
 * Text is Latin-1 (WinAnsi), which covers German.
 */
function samplePdf(lines: string[]): Buffer {
  const esc = (t: string): string => t.replace(/[\\()]/g, (c) => `\\${c}`)
  const text = `BT /F1 12 Tf 56 780 Td 18 TL ${lines.map((l) => `(${esc(l)}) '`).join(' ')} ET`
  const objects = [
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 595 842] /Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>',
    '<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>',
    `<< /Length ${Buffer.byteLength(text, 'latin1')} >>\nstream\n${text}\nendstream`,
  ]
  let body = '%PDF-1.4\n'
  const offsets: number[] = []
  objects.forEach((o, i) => {
    offsets.push(Buffer.byteLength(body, 'latin1'))
    body += `${i + 1} 0 obj\n${o}\nendobj\n`
  })
  const xref = Buffer.byteLength(body, 'latin1')
  body += `xref\n0 ${objects.length + 1}\n0000000000 65535 f \n${offsets.map((n) => `${String(n).padStart(10, '0')} 00000 n \n`).join('')}`
  body += `trailer\n<< /Size ${objects.length + 1} /Root 1 0 R >>\nstartxref\n${xref}\n%%EOF\n`
  return Buffer.from(body, 'latin1')
}

const INVENTED = 'MUSTER -- erfundenes Beispiel, kein echtes Dokument.'
const SAMPLE_PAPERS: Record<string, string[]> = {
  'freistellung-48b.pdf': ['Freistellungsbescheinigung nach § 48b EStG', 'Mustermann Bau GmbH', 'Finanzamt Musterstadt, Nr. FB-2026-004711', INVENTED],
  'ust-1-tg.pdf': ['Bescheinigung USt 1 TG nach § 13b Abs. 5 UStG', 'Mustermann Bau GmbH', 'Finanzamt Musterstadt', INVENTED],
  'unbedenklichkeit-kk.pdf': ['Unbedenklichkeitsbescheinigung der Einzugsstelle', 'Mustermann Bau GmbH', 'Muster-Krankenkasse', INVENTED],
  'unbedenklichkeit-bg.pdf': ['Qualifizierte Unbedenklichkeitsbescheinigung', 'Mustermann Bau GmbH', 'Berufsgenossenschaft Musterbau', INVENTED],
  'haftpflicht.pdf': ['Versicherungsbestätigung Betriebshaftpflicht', 'Mustermann Bau GmbH', 'Muster Versicherung AG, Police BHV-2026-778899', INVENTED],
  'vsme-2025.pdf': ['Nachhaltigkeitsbericht nach VSME (Basismodul), Geschäftsjahr 2025', 'Mustermann Bau GmbH', INVENTED],
  'avv-vorlage.pdf': ['Vertrag zur Auftragsverarbeitung nach Art. 28 DSGVO -- Vorlage', 'Mustermann Bau GmbH', INVENTED],
}
for (const [name, lines] of Object.entries(SAMPLE_PAPERS)) put(`examples/documents/${name}`, samplePdf(lines))

const sources = readdirSync(join(root, 'examples/src')).filter((f) => f.endsWith('.json')).sort()
const cases: unknown[] = []
for (const src of sources) {
  const payload = JSON.parse(readFileSync(join(root, 'examples/src', src), 'utf8')) as BixPayload
  const file: BixFile = { bix: versionFor(payload), payload }
  const problems = validate(file)
  if (problems.length) throw new Error(`examples/src/${src}: ${JSON.stringify(problems)}`)
  const domain = payload.trust!.domain!
  const signed = sign(file, { domain, privateKey: TEST_KEY.private, at: AT })
  const name = fileName(payload)
  put(`examples/unsigned/${name}`, serialize(file))
  put(`examples/signed/${name}`, serialize(signed))
  put(`examples/keys/${domain}/bix-keys.json`, json(keysFile(domain, [{ kid: TEST_KEY.kid, alg: 'Ed25519', key: TEST_KEY.public, from: '2026-12-01' }])))
  const s = signed.signatures![0]
  cases.push({
    name: src.replace(/\.json$/, ''),
    payload,
    canonical: canonical(payload),
    hash: payloadHash(payload),
    fileName: name,
    signature: s,
    signedMessageHex: hex(signedMessage(payloadHash(payload), s)),
  })
}

// Strings that go wrong first in a second implementation: escapes, non-ASCII, a character
// outside the basic plane, and keys whose order differs between UTF-16 and code point sorting.
const hard: BixPayload = {
  meta: { issued: '2026-12-05', revision: 7 },
  entity: { name: 'Søren & Żółć "Æther" S.à r.l.', address: { line1: 'Rue de l’Église 5\tBât. B', city: 'Luxembourg', country: 'LU' } },
  ext: { 'example.test': { '😀': 'astral key', '￮': 'high basic-plane key', a: [1, 0, -5, true, false, null], 'back\\slash': 'line\nfeed "quoted" \u0001 \u007f é' } },
}
{
  const signed = sign({ bix: versionFor(hard), payload: hard }, { domain: 'hard.example', privateKey: OTHER_KEY.private, at: AT })
  const s = signed.signatures![0]
  cases.push({ name: 'hard-strings', payload: hard, canonical: canonical(hard), hash: payloadHash(hard), fileName: fileName(hard), signature: s, signedMessageHex: hex(signedMessage(payloadHash(hard), s)) })
}

// The DNS digest vectors: a fixed salt, single values in the forms people write them, records
// made from the examples, and records a reader must read, refuse or ignore.
function digestVectors(): unknown {
  const salt = b64u(seed(0).slice(0, 16))
  const domain = 'muster-gmbh.example'
  const inputs: [DigestTag, string][] = [
    ['iban', 'DE89370400440532013000'],
    ['iban', 'DE89 3704 0044 0532 0130 00'],
    ['iban', 'de89370400440532013000'],
    ['iban', 'DE02500105170137075030'],
    ['iban', 'DE89370400440532013001'],
    ['vat', 'DE 123 456 789'],
    ['vat', 'DE123.456.789'],
    ['vat', '123456789'],
    ['tax', '30/123/45678'],
    ['bid', 'DE123456789-00001'],
    ['reg', 'HRB 123456 B'],
    ['peppol', '9930:DE123456789'],
    ['peppol', 'iso6523-actorid-upis::9930:de123456789'],
    ['leitweg', '991-12345-67'],
    ['leitweg', '04011000-1234512345-06'],
    ['cid', 'DE98 ZZZ 09999999999'],
    ['mail', 'Rechnung@Muster-GmbH.example'],
    ['mail', 'no-at-sign.example'],
  ]
  const values = inputs.map(([tag, input]) => {
    const normalised = normalizeDigestValue(tag, input)
    return { tag, input, normalised, ...(normalised === null ? {} : { digest: digestValue(domain, tag, normalised, seed(0).slice(0, 16)) }) }
  })
  // The same value under another domain or tag gives another digest.
  values.push({ tag: 'iban', input: 'DE89370400440532013000', normalised: 'DE89370400440532013000', digest: digestValue('andere.example', 'iban', 'DE89370400440532013000', seed(0).slice(0, 16)), domain: 'andere.example' } as any)

  const gmbh = JSON.parse(readFileSync(join(root, 'examples/src/muster-gmbh.json'), 'utf8')) as BixPayload
  const bau = JSON.parse(readFileSync(join(root, 'examples/src/mustermann-bau.json'), 'utf8')) as BixPayload
  const make = [
    { name: 'muster-gmbh, all fields, with f', example: 'muster-gmbh', domain, fields: [...DIGEST_TAGS], current: true, record: digestRecord(gmbh, { domain, salt, fields: DIGEST_TAGS, current: true }) },
    { name: 'muster-gmbh, iban only, no f', example: 'muster-gmbh', domain, fields: ['iban'], current: false, record: digestRecord(gmbh, { domain, salt, fields: ['iban'], current: false }) },
    { name: 'mustermann-bau, default fields', example: 'mustermann-bau', domain: 'mustermann-bau.example', fields: ['iban', 'vat', 'tax'], current: true, record: digestRecord(bau, { domain: 'mustermann-bau.example', salt, fields: ['iban', 'vat', 'tax'], current: true }) },
  ]
  const full = make[0].record
  const ibanOnly = make[1].record
  const gmbhValues = digestValuesOf(gmbh)
  const forged = { ...gmbhValues, iban: ['DE02120300000000202051'] }
  const records: { name: string; domain: string; txt: string[][]; status: string; values?: Partial<Record<DigestTag, string[]>>; fileHash?: string; expect?: unknown; current?: boolean }[] = []
  // Each TXT record is a list of DNS character-strings, which a reader joins without a separator.
  const add = (name: string, raw: (string | string[])[], vals?: Partial<Record<DigestTag, string[]>>, fileHash?: string): void => {
    const txt = raw.map((r) => (Array.isArray(r) ? r : [r]))
    const lookup = readDigestRecords(txt.map((r) => r.join('')))
    const c = checkDigest(domain, lookup, vals ?? {}, fileHash)
    records.push({ name, domain, txt, status: lookup.status, ...(vals ? { values: vals } : {}), ...(fileHash ? { fileHash } : {}), ...(lookup.status === 'found' && vals ? { expect: c.values } : {}), ...(c.current !== undefined ? { current: c.current } : {}) })
  }
  add('all values of the file match, two IBANs, file is current', ['v=spf1 -all', full], gmbhValues, payloadHash(gmbh))
  add('a forged IBAN does not match; the file is not the current one', [full], forged, '0'.repeat(64))
  add('iban published, the rest not published', [ibanOnly], gmbhValues)
  add('the record split into two strings and joined', [[full.slice(0, 100), full.slice(100)]], { iban: ['DE89370400440532013000'] })
  add('unknown tags are ignored; extra spaces and a final semicolon are allowed', [ibanOnly.replace('v=BIX1D; ', 'v=BIX1D;  zz=anything goes here ; x2=1;').replace(/$/, ' ;')], { iban: ['DE89370400440532013000'] })
  add('no record at all', [], { iban: ['DE89370400440532013000'] })
  add('only records of other kinds', ['v=spf1 -all', 'v=BIX1; k=ed25519; p=A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg', 'v=BIX1D2; s=x'], { iban: ['DE89370400440532013000'] })
  add('two digest records', [ibanOnly, full])
  add('no salt', [ibanOnly.replace(/s=[^;]+; /, '')])
  add('salt too short', [ibanOnly.replace(/s=[^;]+;/, 's=AAECAwQFBgcICQoLDA0O;')])
  add('salt not canonical base64url', [ibanOnly.replace(/s=[^;]+;/, 's=AAECAwQFBgcICQoLDA0ODx;')])
  add('upper-case hex digest', [ibanOnly.replace(/iban=([0-9a-f]+)/, (_, x: string) => `iban=${x.toUpperCase()}`)])
  add('digest of 7 hex digits', [ibanOnly.replace(/iban=([0-9a-f]{8})/, (_, x: string) => `iban=${x.slice(0, 7)}`)])
  add('a tag twice', [ibanOnly + '; iban=00000000'])
  add('a digest twice in one tag', [ibanOnly.replace(/iban=([0-9a-f]{8})/, (_, x: string) => `iban=${x},${x}`)])
  add('f not 16 hex digits', [full.replace(/f=[0-9a-f]+/, 'f=211df962')])
  add('a part without =', [ibanOnly + '; garbage'])
  add('v=BIX1D not first: not a digest record, ignored', [ibanOnly.replace('v=BIX1D; ', '') + '; v=BIX1D'])
  add('longer than 1000 bytes', [ibanOnly + '; pad=' + 'x'.repeat(1000)])
  add('21 IBAN digests', [`v=BIX1D; s=${salt}; iban=${Array.from({ length: 21 }, (_, i) => i.toString(16).padStart(8, '0')).join(',')}`])
  return {
    about: 'BIX DNS digest vectors (spec section 13). digest = first 8 hex digits of scrypt(N=2^15, r=8, p=1, dkLen=32) over "BIX1D|domain|tag|normalised value" with the 16 salt bytes. A value whose normalised is null cannot be checked. A record case gives the TXT records found at _bix-digest.<domain>, each as its list of character-strings, to be joined without a separator; status is found, invalid or none; expect lists the result of each value.',
    salt,
    saltHex: hex(seed(0).slice(0, 16)),
    domain,
    values: values.map((v: any) => ({ domain: v.domain ?? domain, ...v })),
    make,
    records,
  }
}

// The transparency log vectors (spec section 14): salted commitments, signed entries, the leaf
// hashes, a tree of seven entries with every inclusion and consistency proof, signed checkpoints,
// and histories a receiver must judge as written.
function logVectors(): unknown {
  const K1 = TEST_KEY
  const K2 = OTHER_KEY
  const LOG = newKey(seed(96))
  const WITNESS = newKey(seed(200))
  const origin = 'log.example/test'
  const salt = (start: number): string => b64u(seed(start))
  const src = (n: string): BixPayload => JSON.parse(readFileSync(join(root, 'examples/src', n + '.json'), 'utf8'))
  const withSalt = (p: BixPayload, s: string): BixPayload => ({ ...p, trust: { ...p.trust, logSalt: s } })
  const gmbh1 = withSalt(src('muster-gmbh'), salt(128))
  const gmbh2: BixPayload = structuredClone(gmbh1)
  gmbh2.meta = { ...gmbh2.meta, issued: '2027-03-01', revision: 2, supersedes: payloadHash(src('muster-gmbh')) }
  gmbh2.payment!.accounts = [{ iban: 'DE02120300000000202051', bic: 'BYLADEM1001', holder: 'Muster GmbH', default: true }]
  gmbh2.trust!.logSalt = salt(160)
  const forged: BixPayload = structuredClone(gmbh2)
  forged.payment!.accounts = [{ iban: 'GB82WEST12345698765432', holder: 'Muster GmbH', default: true }]
  forged.trust!.logSalt = salt(64)
  const bau = withSalt(src('mustermann-bau'), salt(192))
  const commit = (p: BixPayload, domain: string): string => paymentCommitment(domain, p.payment!.accounts!.map((a) => a.iban), p.trust!.logSalt!)

  const commitments = [
    { name: 'muster-gmbh revision 1, two accounts', domain: 'muster-gmbh.example', ibans: gmbh1.payment!.accounts!.map((a) => a.iban), salt: gmbh1.trust!.logSalt! },
    { name: 'muster-gmbh revision 2, new account, new salt', domain: 'muster-gmbh.example', ibans: ['DE02120300000000202051'], salt: gmbh2.trust!.logSalt! },
    { name: 'the same accounts in another order and with spaces', domain: 'muster-gmbh.example', ibans: [...gmbh1.payment!.accounts!.map((a) => a.iban)].reverse().map((i) => i.replace(/(.{4})/g, '$1 ').trim()), salt: gmbh1.trust!.logSalt! },
    { name: 'the same accounts under another domain', domain: 'andere.example', ibans: gmbh1.payment!.accounts!.map((a) => a.iban), salt: gmbh1.trust!.logSalt! },
  ].map((c) => {
    const list = [...new Set(c.ibans.map((i) => i.toUpperCase().replace(/[^A-Z0-9]/g, '')))].sort()
    const message = LOG_COMMIT_PREFIX + canonical({ domain: c.domain, ibans: list, salt: c.salt })
    return { ...c, saltHex: hex(unb64u(c.salt)), message, commitment: paymentCommitment(c.domain, c.ibans, c.salt) }
  })

  const leafHex = (e: LogEntry): string => hex(leafHash(entryBytes(e)))
  const raw: [LogEntryBody, string[]][] = []
  const entries: LogEntry[] = []
  const add = (body: Omit<LogEntryBody, 'v' | 'prev'>, signers: string[]): LogEntry => {
    const before = [...entries].reverse().find((e) => e.domain === body.domain)
    const full: LogEntryBody = { v: 'BIX1L', ...body, ...(before ? { prev: leafHex(before) } : {}) }
    const e = signEntry(full, signers)
    raw.push([full, signers])
    entries.push(e)
    return e
  }
  const G = 'muster-gmbh.example'
  const B = 'mustermann-bau.example'
  add({ kind: 'key-publish', domain: G, keys: [K1.public], payment: commit(gmbh1, G), issued: '2026-12-14T09:00:00Z' }, [K1.private])
  add({ kind: 'key-publish', domain: B, keys: [K1.public], payment: commit(bau, B), issued: '2026-12-14T09:05:00Z' }, [K1.private])
  add({ kind: 'key-rotate', domain: G, keys: [K2.public], payment: commit(gmbh1, G), issued: '2027-01-10T10:00:00Z' }, [K1.private, K2.private])
  add({ kind: 'payment-change', domain: G, keys: [K2.public], payment: commit(gmbh2, G), issued: '2027-03-01T08:30:00Z' }, [K2.private])
  add({ kind: 'key-publish', domain: B, keys: [K1.public, K2.public], payment: commit(bau, B), issued: '2027-03-02T07:00:00Z' }, [K1.private, K2.private])
  add({ kind: 'key-revoke', domain: B, keys: [K2.public], revoked: [K1.public], payment: commit(bau, B), issued: '2027-03-03T07:00:00Z' }, [K2.private])
  // A domain that lists no account logs its keys only.
  add({ kind: 'key-publish', domain: 'musterstadt.example', keys: [K1.public], issued: '2027-03-04T12:00:00Z' }, [K1.private])
  entries.forEach((e, i) => {
    const prev = [...entries.slice(0, i)].reverse().find((x) => x.domain === e.domain)
    const c = checkEntry(e, prev)
    if (c.problems.length || c.reset) throw new Error(`log entry ${i}: ${c.problems}`)
  })

  const leaves = entries.map((e) => leafHash(entryBytes(e)))
  const roots = leaves.map((_, i) => ({ size: i + 1, root: hex(merkleRoot(leaves.slice(0, i + 1))) }))
  const inclusion: unknown[] = []
  const consistency: unknown[] = []
  for (let n = 1; n <= leaves.length; n++) {
    for (let i = 0; i < n; i++) inclusion.push({ index: i, size: n, proof: inclusionProof(leaves.slice(0, n), i).map(hex) })
    for (let m = 1; m < n; m++) consistency.push({ from: m, to: n, proof: consistencyProof(leaves.slice(0, n), m).map(hex) })
  }
  const checkpoints = [4, 7].map((n) => {
    const text = checkpointText(origin, n, merkleRoot(leaves.slice(0, n)))
    return { size: n, text, note: signCheckpoint(text, origin, LOG.private) }
  })
  // A note with a second signature line, of a witness: the log key still opens it, and the witness line does not count for the log.
  const cosigned = checkpoints[1].note + signCheckpoint(checkpoints[1].text, 'witness.example/w1', WITNESS.private).split('\n\n')[1]

  const histories: unknown[] = []
  const history = (name: string, domain: string, idx: number[], payload: BixPayload, now: string, signerKeys: string[] = [], list?: LogEntry[]): void => {
    const es = list ?? idx.map((i) => entries[i])
    const h = checkHistory(domain, es, { payload, signerKeys }, now)
    histories.push({ name, domain, entries: list ? undefined : idx, ...(list ? { entryList: list } : {}), payload, signerKeys, now, status: h.status, ...(h.since ? { since: h.since, changed: h.changed } : {}), warnings: h.warnings.map((w) => w.code) })
  }
  history('the current file, changed four days ago', G, [0, 2, 3], gmbh2, '2027-03-05T09:00:00Z', [K2.public])
  history('the current file, a month after the change', G, [0, 2, 3], gmbh2, '2027-04-01T09:00:00Z', [K2.public])
  history('an older file: the company has changed its accounts since', G, [0, 2, 3], gmbh1, '2027-03-05T09:00:00Z', [K1.public])
  history('a forged file: its accounts were never logged', G, [0, 2, 3], forged, '2027-03-05T09:00:00Z')
  history('first logging is not a change', G, [0], gmbh1, '2026-12-20T09:00:00Z', [K1.public])
  history('signed with a key the log shows revoked', B, [1, 4, 5], bau, '2027-04-01T09:00:00Z', [K1.public])
  history('no entries: the domain does not log', 'erika-mustermann.example', [], gmbh1, '2027-04-01T09:00:00Z')
  history('a file without logSalt', G, [0, 2, 3], src('muster-gmbh'), '2027-04-01T09:00:00Z')
  history('an entry left out: the chain breaks', G, [0, 3], gmbh2, '2027-04-01T09:00:00Z')
  history('entries of another domain', G, [0, 1], gmbh1, '2027-04-01T09:00:00Z')
  const altered = structuredClone(entries[3])
  altered.payment = commit(forged, G)
  history('a changed commitment: the signature breaks', G, [], forged, '2027-04-01T09:00:00Z', [], [entries[0], entries[2], altered])
  // The domain lost all its keys and starts over with a new one, signed by that key alone.
  const K3 = newKey(seed(232))
  const reset = signEntry({ v: 'BIX1L', kind: 'key-rotate', domain: G, keys: [K3.public], payment: commit(gmbh2, G), issued: '2027-03-20T08:00:00Z', prev: leafHex(entries[3]) }, [K3.private])
  history('a key reset: no signature of the earlier keys', G, [], gmbh2, '2027-03-25T09:00:00Z', [], [entries[0], entries[2], entries[3], reset])

  return {
    about: 'Transparency log vectors (spec section 14). commitment = SHA-256 over UTF-8 of message. An entry is signed over "BIX1L\\n" + the canonical form of the entry without sigs; its leaf is the UTF-8 of the canonical form of the whole entry; leaf hash = SHA-256(0x00 || leaf), node hash = SHA-256(0x01 || left || right) (RFC 6962). Proofs are RFC 9162 audit paths, hashes in hex. Checkpoints are C2SP tlog-checkpoint signed notes; the signature line starts with U+2014. A history names the entries by their index in entries (or lists them in entryList) and gives the status and the warning codes of section 14.7.',
    logKey: { seedHex: hex(seed(96)), public: LOG.public, origin, verifierKey: noteVerifierKey(origin, LOG.public) },
    witnessKey: { seedHex: hex(seed(200)), public: WITNESS.public, name: 'witness.example/w1', verifierKey: noteVerifierKey('witness.example/w1', WITNESS.public) },
    commitments,
    entries: entries.map((e, i) => ({ index: i, entry: e, signedMessage: new TextDecoder().decode(entrySignedMessage(e)), canonical: new TextDecoder().decode(entryBytes(e)), leafHash: hex(leaves[i]) })),
    roots,
    inclusion,
    consistency,
    checkpoints: [...checkpoints, { size: 7, text: checkpoints[1].text, note: cosigned, cosigned: true }],
    histories,
  }
}

// The invoice signature vectors (spec section 15): the sample invoices of examples/invoices (written
// by hand, they are sources), their statements, signatures and cases a receiver must judge as written.
const INVOICE_AT = '2026-12-14T10:00:00Z'
async function invoiceVectors(): Promise<unknown> {
  const G = 'muster-gmbh.example'
  const gmbh = JSON.parse(readFileSync(join(root, 'examples/src/muster-gmbh.json'), 'utf8')) as BixPayload
  const card = sign({ bix: versionFor(gmbh), payload: gmbh }, { domain: G, privateKey: TEST_KEY.private, at: AT })
  const held = heldOf(card)
  const UBL = 'examples/invoices/RE-2026-0042.xml'
  const CII = 'examples/invoices/RE-2026-0043.xml'
  const bytes = (p: string): Uint8Array => new Uint8Array(readFileSync(join(root, p)))
  const ubl = bytes(UBL)
  const cii = bytes(CII)
  const by = (k: { private: string }, domain = G) => ({ domain, privateKey: k.private, at: INVOICE_AT })
  const st0 = invoiceStatement(ubl, { format: 'xrechnung-ubl', bix: payloadHash(gmbh) })
  const sig0 = signInvoice(st0, by(TEST_KEY))
  const st1 = invoiceStatement(cii, { format: 'zugferd-en16931', bix: payloadHash(gmbh) })
  const sig1 = signInvoice(st1, by(TEST_KEY))
  put(invoiceSigName(UBL), serializeInvoiceSig(sig0))

  // A PDF that carries the CII invoice as factur-x.xml, the seller's card and the signature beside the XML.
  // A plain PDF, not a conforming PDF/A-3: it shows where the parts go, nothing more.
  {
    const when = new Date(INVOICE_AT)
    const doc = await pdfLib.PDFDocument.load(samplePdf(['Rechnung RE-2026-0043', 'Muster GmbH an Mustermann Bau GmbH', 'Betrag 595,00 EUR', INVENTED]), { updateMetadata: false })
    await doc.attach(cii, 'factur-x.xml', { mimeType: 'text/xml', description: 'Factur-X/ZUGFeRD invoice', afRelationship: pdfLib.AFRelationship.Alternative, creationDate: when, modificationDate: when })
    let pdf: Uint8Array = await doc.save({ useObjectStreams: false })
    pdf = await attachBix(pdf, utf8(serialize(card)), fileName(gmbh), when)
    pdf = await attachInvoiceSignature(pdf, utf8(serializeInvoiceSig(sig1)), invoiceSigName('factur-x.xml'), when)
    put('examples/invoices/RE-2026-0043.pdf', pdf)
  }

  const keys = (more: Partial<PublishedKey> = {}) => ({ [G]: [{ kid: TEST_KEY.kid, alg: 'Ed25519' as const, key: TEST_KEY.public, from: '2026-12-01', ...more }] })
  const cases: unknown[] = []
  const add = (name: string, c: { xml: string; edit?: { from: string; to: string }; sig?: InvoiceSigFile; published: Record<string, PublishedKey[] | null>; held?: typeof held; knownDomain?: string }): void => {
    let x = bytes(c.xml)
    if (c.edit) {
      const t = new TextDecoder().decode(x)
      if (!t.includes(c.edit.from)) throw new Error(`${name}: edit not found`)
      x = utf8(t.replace(c.edit.from, c.edit.to))
    }
    const v = verifyInvoice(c.sig, x, { published: c.published, today: '2026-12-15', held: c.held, knownDomain: c.knownDomain })
    cases.push({ name, ...c, today: '2026-12-15', result: v.result, ...(v.reason ? { reason: v.reason } : {}), differs: v.differs, warnings: v.warnings.map((w) => w.code) })
  }
  const NEW = 'DE02120300000000202051'
  const amountTag = '<cbc:PayableAmount currencyID="EUR">1190.00</cbc:PayableAmount>'
  add('XRechnung UBL, signed by the domain, key published', { xml: UBL, sig: sig0, published: keys(), held })
  add('CII as in a ZUGFeRD PDF, signed by the domain', { xml: CII, sig: sig1, published: keys(), held })
  add('the XML changed after signing: the amount due', { xml: UBL, edit: { from: amountTag, to: amountTag.replace('1190.00', '1910.00') }, sig: sig0, published: keys(), held })
  add('the statement names another account than the XML', { xml: UBL, sig: signInvoice({ ...st0, accounts: [NEW] }, by(TEST_KEY)), published: keys(), held })
  {
    const t = new TextDecoder().decode(ubl).replace('DE89370400440532013000', NEW)
    const st = invoiceStatement(utf8(t), { format: 'xrechnung-ubl', bix: payloadHash(gmbh) })
    add('a new account, signed with the domain key: still stop (a stolen key must not bring in an account)', { xml: UBL, edit: { from: 'DE89370400440532013000', to: NEW }, sig: signInvoice(st, by(TEST_KEY)), published: keys(), held })
  }
  {
    const edited = structuredClone(sig0)
    edited.invoice.due.amount = '1910.00'
    add('the statement edited after signing', { xml: UBL, sig: edited, published: keys(), held })
  }
  add('the keys of the domain could not be looked up', { xml: UBL, sig: sig0, published: {}, held })
  add('the domain has revoked the key', { xml: UBL, sig: sig0, published: keys({ revoked: true }), held })
  add('a forger signs in the name of the domain with his own key', { xml: UBL, sig: signInvoice(st0, by(OTHER_KEY)), published: keys(), held })
  add('no signature', { xml: UBL, published: keys(), held })
  add('signed by a look-alike domain that publishes its key', { xml: UBL, sig: signInvoice(st0, by(OTHER_KEY, 'muster-gmbh-rechnung.example')), published: { 'muster-gmbh-rechnung.example': [{ kid: OTHER_KEY.kid, alg: 'Ed25519', key: OTHER_KEY.public }] }, held })
  add('no file of the seller is held', { xml: UBL, sig: sig0, published: keys() })
  add('a held file of an older revision: the signature names another card', { xml: UBL, sig: signInvoice({ ...st0, bix: '0'.repeat(64) }, by(TEST_KEY)), published: keys(), held })
  add('a malformed signature file: a member 1.1 does not know', { xml: UBL, sig: { ...sig0, invoice: { ...sig0.invoice, iban: 'DE89370400440532013000' } as any }, published: keys(), held })

  return {
    about: 'Invoice signature vectors (spec section 15). The statement is signed over "BIX1-invoice\\n" + the canonical form of { alg, at, domain, invoice, key, kid }. xml in a case is the path of the sample invoice from the repository root; edit replaces the first occurrence of from by to in its bytes before the check. held is what the receiver keeps of the seller\'s file (section 8). Each case gives the result, the reason, the statement members that differ from the XML, and the warning codes.',
    samples: [
      { file: UBL, sha256: st0.xml, values: invoiceValues(ubl) },
      { file: CII, sha256: st1.xml, values: invoiceValues(cii) },
    ],
    statements: [sig0, sig1].map((f) => ({ statement: f.invoice, signature: f.signatures[0], signedMessage: new TextDecoder().decode(invoiceSignedMessage(f.invoice, f.signatures[0])) })),
    cases,
  }
}

// The EUID vectors (spec section 3.2.1).
function euidVectors(): unknown {
  const valid = [
    'DEK1101R.HRB116737',
    'DEF1103R.HRB253966B',
    'DEF1103R.HRB123456B',
    'DEX1517R.VR1503KI',
    'BEKBOBCE.1014.559.919',
    'HUOCCSZ.01-09-123456',
    'ROONRC.J40/1234/2020',
    'ELGEMI.077700527000',
    'MTROC.C22796',
    'CYDRCOR.HE139104',
    'DKCVR.11845118',
  ]
  const invalid = [
    ['DE K1101R.HRB116737', 'a space'],
    ['DEK1101R HRB116737', 'no full stop'],
    ['DEK1101R.HRB 116737', 'a space in the number'],
    ['GRGEMI.077700527000', 'Greece is EL in BRIS, not GR'],
    ['USABC.123', 'not a country connected to BRIS'],
    ['DE.HRB116737', 'no register identifier'],
    ['DEK1101R.', 'no number'],
    ['dek1101r.HRB116737', 'lower-case country and register'],
    ['DEK1101R.-HRB116737', 'the number starts with a hyphen'],
    ['DEK1101R.' + '1'.repeat(72), 'longer than 80 characters'],
  ]
  const p = (register: string | undefined, euid: string): BixPayload => ({ meta: { issued: '2026-12-14', revision: 1 }, entity: { name: 'Muster GmbH', address: { line1: 'Musterstraße 12', city: 'Berlin', country: 'DE' }, ...(register ? { register: { court: 'Amtsgericht Charlottenburg', number: register } } : {}), ids: [{ scheme: 'EUID', id: euid }] } })
  const register = [
    ['DEF1103R.HRB123456B', 'HRB 123456 B'],
    ['DEF1103R.HRB123457B', 'HRB 123456 B'],
    ['DEK1101R.GnR42', 'GnR 42'],
    ['BEKBOBCE.1014.559.919', 'HRB 123456 B'],
    ['DEF1103R HRB123456B', 'HRB 123456 B'],
    ['DEF1103R.HRB123456B', undefined],
  ].map(([euid, reg]) => ({ euid, register: reg, warnings: euidWarnings(p(reg, euid!)).map((w) => w.code) }))
  return {
    about: 'EUID vectors (spec section 3.2.1). valid gives the parts of each EUID and whether it has the German form; invalid must be refused. register gives the warnings for an EUID in entity.ids beside entity.register.number.',
    valid: valid.map((e) => ({ euid: e, ...parseEuid(e)!, germanForm: EUID_PATTERN_DE.test(e) })),
    invalid: invalid.map(([euid, why]) => ({ euid, why })),
    register,
  }
}

put(
  'test/vectors.json',
  json({
    about: 'BIX 1.1 test vectors (1.0 cases unchanged). The keys are public test keys; a signature made with them proves nothing.',
    keys: [
      { seedHex: hex(unb64u(TEST_KEY.private)), public: TEST_KEY.public, kid: TEST_KEY.kid },
      { seedHex: hex(unb64u(OTHER_KEY.private)), public: OTHER_KEY.public, kid: OTHER_KEY.kid },
      { seedHex: hex(unb64u(DOCUMENT_KEY.private)), public: DOCUMENT_KEY.public, kid: DOCUMENT_KEY.kid, use: 'document signing in entity.powers of the construction example' },
    ],
    cases,
    digest: digestVectors(),
    log: logVectors(),
    invoice: await invoiceVectors(),
    euid: euidVectors(),
  }).replace(/\u2014/g, '\\u2014'),
)

// The well-formedness cases: one case per line, so a diff shows which case changed.
{
  const lines = wellFormedCases().map((c) => '    ' + JSON.stringify(c))
  put(
    'test/well-formed.json',
    `{\n  "about": "BIX 1.1 well-formedness vectors. A case with hash must be accepted by a reader of the given version, with that content hash; a case with problem must be refused, and the path must be among the problems reported.",\n  "cases": [\n${lines.join(',\n')}\n  ]\n}\n`,
  )
}

// A changed file: the signed Muster GmbH with another (valid) IBAN, under its old name.
{
  const payload = JSON.parse(readFileSync(join(root, 'examples/src/muster-gmbh.json'), 'utf8')) as BixPayload
  const good = sign({ bix: versionFor(payload), payload }, { domain: 'muster-gmbh.example', privateKey: TEST_KEY.private, at: AT })
  const bad = structuredClone(good)
  bad.payload.payment!.accounts![0].iban = 'DE02120300000000202051'
  put(`examples/tampered/${fileName(payload)}`, serialize(bad))

  // Revision 2 with new bank details: once from the company, once from a forger with his own key.
  const next: BixPayload = structuredClone(payload)
  next.meta = { ...next.meta, issued: '2027-03-01', revision: 2, supersedes: payloadHash(payload) }
  next.payment!.accounts = [{ iban: 'DE02120300000000202051', bic: 'BYLADEM1001', holder: 'Muster GmbH', default: true }]
  const at2 = '2027-03-01T09:00:00Z'
  put(`examples/revisions/genuine/${fileName(next)}`, serialize(sign({ bix: versionFor(next), payload: next }, { domain: 'muster-gmbh.example', privateKey: TEST_KEY.private, at: at2 })))
  put(`examples/revisions/forged/${fileName(next)}`, serialize(sign({ bix: versionFor(next), payload: next }, { domain: 'muster-gmbh.example', privateKey: OTHER_KEY.private, at: at2 })))
}

process.stdout.write(`schema, ${sources.length} examples and ${cases.length} vectors written (test key ${TEST_KEY.kid}, ${b64u(seed(0)).length} chars)\n`)
