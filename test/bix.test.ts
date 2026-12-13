import assert from 'node:assert/strict'
import { execFile } from 'node:child_process'
import { scryptSync } from 'node:crypto'
import { copyFileSync, mkdtempSync, readFileSync, readdirSync, writeFileSync } from 'node:fs'
import { createServer } from 'node:http'
import { tmpdir } from 'node:os'
import { dirname, join } from 'node:path'
import { test } from 'node:test'
import { fileURLToPath } from 'node:url'
import { promisify } from 'node:util'
import { Ajv2020 } from 'ajv/dist/2020.js'
import pdfLib from 'pdf-lib'
import {
  BIX_SCHEMA_1_0,
  BIX_SCHEMA_1_1,
  DIGEST_SCRYPT,
  EUID_PATTERN_DE,
  euidValid,
  euidWarnings,
  parseEuid,
  b64u,
  checkDigest,
  digestRecord,
  digestSummary,
  digestValue,
  digestValuesOf,
  digestWarnings,
  normalizeDigestValue,
  readDigestRecords,
  txtStrings,
  useScrypt,
  canonical,
  compare,
  dnsRecord,
  fileName,
  heldOf,
  hex,
  ibanValid,
  keysFile,
  matchDocument,
  nameSlug,
  newKey,
  parse,
  payloadHash,
  readDnsRecords,
  readKeysFile,
  serialize,
  sign,
  signatureHolds,
  signedMessage,
  unb64u,
  validate,
  vcard,
  verify,
  versionFor,
  type BixFile,
  type DigestTag,
  type PublishedKey,
} from '../tool/src/bix.ts'
import { attachBix, embeddedFiles, extractBix, invoiceParts } from '../tool/src/pdf.ts'
import { invoiceSignedMessage, invoiceStatement, invoiceValues, normalizeAmount, parseInvoiceSig, parseXml, signInvoice, verifyInvoice } from '../tool/src/invoice-sig.ts'
import { sha256 } from '@noble/hashes/sha2.js'
import { checkEntry, checkHistory, commitmentOf, consistencyProof, entryBytes, entrySignedMessage, inclusionProof, leafHash, merkleRoot, newLogSalt, noteVerifierKey, openCheckpoint, paymentCommitment, signCheckpoint, signEntry, verifyConsistency, verifyInclusion, type LogEntry } from '../tool/src/tlog.ts'

const root = join(dirname(fileURLToPath(import.meta.url)), '..')
const read = (p: string): string => readFileSync(join(root, p), 'utf8')
const load = (p: string): BixFile => parse(read(p)).file
const vectors = JSON.parse(read('test/vectors.json')) as {
  keys: { seedHex: string; public: string; kid: string }[]
  digest: {
    salt: string
    saltHex: string
    values: { domain: string; tag: DigestTag; input: string; normalised: string | null; digest?: string }[]
    make: { name: string; example: string; domain: string; fields: DigestTag[]; current: boolean; record: string }[]
    records: { name: string; domain: string; txt: string[][]; status: string; values?: Partial<Record<DigestTag, string[]>>; fileHash?: string; expect?: unknown; current?: boolean }[]
  }
  cases: { name: string; payload: BixFile['payload']; canonical: string; hash: string; fileName: string; signature: NonNullable<BixFile['signatures']>[number]; signedMessageHex: string }[]
}
const wellFormed = (JSON.parse(read('test/well-formed.json')) as { cases: { name: string; reader: '1.0' | '1.1'; file: BixFile; hash?: string; problem?: string }[] }).cases
const unhex = (s: string): Uint8Array => Uint8Array.from(s.match(/../g)!.map((b) => parseInt(b, 16)))
const KEY = newKey(unhex(vectors.keys[0].seedHex))
const OTHER = newKey(unhex(vectors.keys[1].seedHex))
const GMBH = 'Muster-GmbH-211df962.bix'
const BAU = 'Mustermann-Bau-GmbH-306bd38e.bix'
const published = (more: Partial<PublishedKey> = {}): Record<string, PublishedKey[]> => ({ 'muster-gmbh.example': [{ kid: KEY.kid, alg: 'Ed25519', key: KEY.public, from: '2026-12-01', ...more }] })
const TODAY = '2026-12-06'

test('the test vectors are reproduced', () => {
  assert.equal(KEY.public, vectors.keys[0].public)
  assert.equal(KEY.kid, vectors.keys[0].kid)
  for (const c of vectors.cases) {
    assert.equal(canonical(c.payload), c.canonical, c.name)
    assert.equal(payloadHash(c.payload), c.hash, c.name)
    assert.equal(fileName(c.payload), c.fileName, c.name)
    assert.equal(hex(signedMessage(c.hash, c.signature)), c.signedMessageHex, c.name)
    const seed = vectors.keys.find((k) => k.kid === c.signature.kid)!.seedHex
    const again = sign({ bix: versionFor(c.payload), payload: c.payload }, { domain: c.signature.domain, privateKey: b64u(unhex(seed)), at: c.signature.at })
    assert.deepEqual(again.signatures, [c.signature], c.name)
  }
})

test('base64url agrees with Node', () => {
  for (let n = 0; n < 70; n++) {
    const bytes = Uint8Array.from({ length: n }, (_, i) => (i * 37 + n) & 255)
    assert.equal(b64u(bytes), Buffer.from(bytes).toString('base64url'))
    assert.deepEqual(unb64u(b64u(bytes)), bytes)
  }
  assert.throws(() => unb64u('a+b/'))
  assert.throws(() => unb64u('abcde'))
})

test('canonical form: sorted keys, no floats', () => {
  assert.equal(canonical({ b: 1, a: [true, null, 'x'], c: undefined }), '{"a":[true,null,"x"],"b":1}')
  assert.throws(() => canonical({ a: 1.5 }))
  assert.throws(() => canonical({ a: 2 ** 53 }))
})

test('file names', () => {
  assert.equal(nameSlug('Müller & Söhne GmbH'), 'Mueller-Soehne-GmbH')
  assert.equal(nameSlug('  Żółć S.à r.l. / Æther  '), 'Zolc-S-a-r-l-Aether')
  assert.equal(nameSlug('株式会社'), 'bix')
  assert.equal(nameSlug('x'.repeat(100)).length, 60)
  assert.match(fileName(load(`examples/unsigned/${GMBH}`).payload), /^Muster-GmbH-[0-9a-f]{8}\.bix$/)
})

test('IBAN check digits', () => {
  assert.ok(ibanValid('DE89370400440532013000'))
  assert.ok(ibanValid('GB82WEST12345698765432'))
  assert.ok(!ibanValid('DE89370400440532013001'))
  assert.ok(!ibanValid('DE89 3704 0044 0532 0130 00'))
})

test('every example is well formed, for this reader, for a 1.0 reader and for Ajv', () => {
  const ajv = new Ajv2020({ allErrors: true, strict: true })
  const onDisk = { '1.0': JSON.parse(read('spec/bix-1.0.schema.json')), '1.1': JSON.parse(read('spec/bix-1.1.schema.json')) }
  assert.equal(read('spec/bix-1.0.schema.json'), JSON.stringify(BIX_SCHEMA_1_0, null, 2) + '\n', 'the 1.0 schema is frozen')
  assert.deepEqual(onDisk['1.1'], JSON.parse(JSON.stringify(BIX_SCHEMA_1_1)), 'run npm run build:spec')
  const check = { '1.0': ajv.compile(onDisk['1.0']), '1.1': ajv.compile(onDisk['1.1']) }
  let n = 0
  for (const dir of ['unsigned', 'signed', 'tampered', 'revisions/genuine', 'revisions/forged'])
    for (const f of readdirSync(join(root, 'examples', dir))) {
      const { file, problems } = parse(read(`examples/${dir}/${f}`))
      assert.deepEqual(problems, [], f)
      assert.deepEqual(validate(file, { reader: '1.0' }), [], `${f} as a 1.0 reader`)
      assert.equal(file.bix, versionFor(file.payload), `${f}: the lowest version that holds the payload`)
      const c = check[file.bix as '1.0' | '1.1']
      assert.ok(c(file), `${f}: ${JSON.stringify(c.errors)}`)
      if (dir !== 'tampered') assert.equal(f, fileName(file.payload))
      n++
    }
  assert.equal(n, 11)
})

test('the well-formedness vectors are reproduced, and Ajv agrees where the schema decides', () => {
  const ajv = new Ajv2020({ allErrors: true, strict: true })
  const check11 = ajv.compile(JSON.parse(read('spec/bix-1.1.schema.json')))
  for (const c of wellFormed) {
    const problems = validate(c.file, { reader: c.reader })
    if (c.problem) assert.ok(problems.some((p) => p.path === c.problem), `${c.name}: ${JSON.stringify(problems)}`)
    else {
      assert.deepEqual(problems, [], c.name)
      assert.equal(payloadHash(c.file.payload), c.hash, c.name)
      if (c.file.bix === '1.1') assert.ok(check11(c.file), `${c.name}: ${JSON.stringify(check11.errors)}`)
    }
  }
})

test('1.1: a 1.0 reader reads a 1.1 file, and sees the same hash', () => {
  const bau = load(`examples/signed/${BAU}`)
  assert.equal(bau.bix, '1.1')
  assert.deepEqual(validate(bau, { reader: '1.0' }), [])
  assert.deepEqual(validate(bau), [])
  // The 1.0 reader keeps the members it does not know in the hash: the signature still holds.
  assert.equal(verify(bau, { 'mustermann-bau.example': [{ kid: KEY.kid, alg: 'Ed25519', key: KEY.public }] }, TODAY).result, 'confirmed')
  // The same payload under "1.0" is not well formed: a file that uses 1.1 members says 1.1.
  assert.ok(validate({ ...bau, bix: '1.0' }).some((p) => p.path === '$.payload.documents' && p.unknown))
  // The version is outside the hash: the signature made over the 1.1 file still holds under any label.
  assert.ok(signatureHolds({ ...bau, bix: '1.0' }, bau.signatures![0]))
})

test('1.1: singular and list, document hash, fractions', () => {
  const f = (): any => structuredClone(load(`examples/unsigned/${BAU}`))
  const paths = (x: any): string[] => validate(x).map((p) => p.path)
  let x = f()
  x.payload.channels.phones.push({ value: '+49 711 000000 0', label: 'office' })
  assert.deepEqual(paths(x), ['$.payload.channels.phones[1].value'])
  x = f()
  delete x.payload.contacts[0].email
  assert.deepEqual(paths(x), ['$.payload.contacts[0].emails'])
  x = f()
  x.payload.documents[0].hash = x.payload.documents[0].hash.toUpperCase()
  assert.deepEqual(paths(x), ['$.payload.documents[0].hash'])
  x = f()
  x.payload.payment.discounts[0].percent = 2.5
  assert.deepEqual(paths(x), ['$.payload.payment.discounts[0].percent', '$.payload'])
})

test('1.1: listed papers, an expired document, the vCard lines', () => {
  const bau = load(`examples/signed/${BAU}`).payload
  const found = matchDocument(bau, readFileSync(join(root, 'examples/documents/freistellung-48b.pdf')))
  assert.deepEqual(found.map((d) => d.type), ['de-freistellung-48b'])
  assert.deepEqual(matchDocument(bau, new TextEncoder().encode('%PDF-1.4 other')), [])
  for (const d of bau.documents!) assert.ok(readdirSync(join(root, 'examples/documents')).some((n) => matchDocument({ ...bau, documents: [d] }, readFileSync(join(root, 'examples/documents', n))).length), d.type)
  const v = verify(load(`examples/signed/${BAU}`), {}, '2027-02-15')
  assert.deepEqual(v.warnings.map((w) => w.code), ['document-expired'])
  assert.match(v.warnings[0].text, /de-unbedenklichkeit-kk was valid until 2027-01-31/)
  const card = vcard(bau)
  assert.ok(card.includes('TEL;TYPE=work,voice;PREF=1;VALUE=uri:tel:+497110000000\r\n'))
  assert.ok(card.includes('TEL;TYPE=work,cell;VALUE=uri:tel:+491700000000\r\n'))
  assert.ok(card.includes('EMAIL;TYPE=work:angebote@mustermann-bau.example\r\n'))
})

test('1.1: new document-signing keys need the same signer', () => {
  const held = load(`examples/signed/${BAU}`)
  const next = structuredClone(held.payload)
  next.meta = { ...next.meta, revision: 2, supersedes: payloadHash(held.payload) }
  next.entity.powers![0].keys = [{ alg: 'Ed25519', kid: OTHER.kid, key: OTHER.public }]
  const codes = (incoming: BixFile): string[] => compare(heldOf(held), incoming, verify(incoming, {}, TODAY)).map((w) => w.code)
  assert.deepEqual(codes(sign({ bix: '1.1', payload: next }, { domain: 'mustermann-bau.example', privateKey: KEY.private, at: '2026-12-13T09:00:00Z' })), [])
  assert.deepEqual(codes(sign({ bix: '1.1', payload: next }, { domain: 'mustermann-bau.example', privateKey: OTHER.private, at: '2026-12-13T09:00:00Z' })), ['document-keys-changed-unproven', 'signer-changed'])
  assert.deepEqual(codes({ bix: '1.1', payload: next }), ['document-keys-changed-unproven', 'signer-changed'])
})

test('malformed files are refused where they are wrong, and Ajv agrees on the schema part', () => {
  const ajv = new Ajv2020({ allErrors: true, strict: true })
  const check = ajv.compile(JSON.parse(read('spec/bix-1.0.schema.json')))
  const base = (): any => JSON.parse(read(`examples/signed/${GMBH}`))
  assert.equal(base().bix, '1.0')
  const cases: [string, (f: any) => void, string, boolean][] = [
    ['no name', (f) => delete f.payload.entity.name, '$.payload.entity.name', true],
    ['no meta', (f) => delete f.payload.meta, '$.payload.meta', true],
    ['wrong version', (f) => (f.bix = '2.0'), '$.bix', true],
    ['typo member', (f) => (f.payload.entity.vatID = 'DE1'), '$.payload.entity.vatID', true],
    ['iban with spaces', (f) => (f.payload.payment.accounts[0].iban = 'DE89 3704 0044 0532 0130 00'), '$.payload.payment.accounts[0].iban', true],
    ['lower-case country', (f) => (f.payload.entity.address.country = 'de'), '$.payload.entity.address.country', true],
    ['revision zero', (f) => (f.payload.meta.revision = 0), '$.payload.meta.revision', true],
    ['unknown role', (f) => (f.payload.contacts[0].role = 'boss'), '$.payload.contacts[0].role', true],
    ['bare ext name', (f) => (f.payload.ext = { note: 'x' }), '$.payload.ext.note', true],
    ['short signature', (f) => (f.signatures[0].sig = 'abc'), '$.signatures[0].sig', true],
    ['upper-case domain', (f) => (f.signatures[0].domain = 'Muster-GmbH.example'), '$.signatures[0].domain', true],
    ['iban check digits', (f) => (f.payload.payment.accounts[0].iban = 'DE89370400440532013001'), '$.payload.payment.accounts[0].iban', false],
    ['30 February', (f) => (f.payload.meta.issued = '2026-02-30'), '$.payload.meta.issued', false],
    ['two defaults', (f) => (f.payload.payment.accounts[1].default = true), '$.payload.payment.accounts', false],
    ['fraction in ext', (f) => (f.payload.ext = { 'example.x': 1.5 }), '$.payload', false],
    ['not NFC', (f) => (f.payload.entity.name = 'Müller'), '$.payload.entity.name', false],
  ]
  for (const [label, change, path, schemaLevel] of cases) {
    const f = base()
    change(f)
    const problems = validate(f)
    assert.ok(problems.some((p) => p.path === path), `${label}: ${JSON.stringify(problems)}`)
    assert.equal(!check(f), schemaLevel, `${label}: Ajv`)
  }
  assert.throws(() => parse('{not json'))
})

test('a later minor version is read, its new members ignored', () => {
  const f: any = JSON.parse(read(`examples/unsigned/${GMBH}`))
  f.bix = '1.3'
  f.payload.entity.futureMember = 'x'
  assert.deepEqual(validate(f), [])
  f.payload.entity.name = ''
  assert.equal(validate(f).length, 1)
})

test('signing leaves hash and file name alone', () => {
  const plain = load(`examples/unsigned/${GMBH}`)
  const signed = sign(plain, { domain: 'muster-gmbh.example', privateKey: KEY.private, at: '2026-12-05T10:00:00Z' })
  assert.equal(fileName(signed.payload), fileName(plain.payload))
  assert.equal(serialize(signed), read(`examples/signed/${GMBH}`))
  const twice = sign(signed, { domain: 'steuerberater.example', privateKey: OTHER.private, at: '2026-12-05T11:00:00Z' })
  assert.equal(twice.signatures!.length, 2)
  assert.ok(twice.signatures!.every((s) => signatureHolds(twice, s)))
  assert.equal(sign(twice, { domain: 'muster-gmbh.example', privateKey: KEY.private, at: '2026-12-06T10:00:00Z' }).signatures!.length, 2)
})

test('the four results', () => {
  const signed = load(`examples/signed/${GMBH}`)
  assert.equal(verify(signed, published(), TODAY).result, 'confirmed')
  assert.equal(verify(signed, {}, TODAY).result, 'unknown')
  assert.equal(verify(signed, { 'muster-gmbh.example': null }, TODAY).result, 'unknown')
  assert.equal(verify(load(`examples/unsigned/${GMBH}`), {}, TODAY).result, 'unsigned')
  const tampered = verify(load(`examples/tampered/${GMBH}`), published(), TODAY)
  assert.equal(tampered.result, 'invalid')
  assert.equal(tampered.signatures[0].reason, 'signature-broken')
})

test('invalid: key revoked, expired, too young, or not the one the domain publishes', () => {
  const signed = load(`examples/signed/${GMBH}`)
  const reason = (p: Record<string, PublishedKey[]>): string => verify(signed, p, TODAY).signatures[0].reason
  assert.equal(reason(published({ revoked: true })), 'key-revoked')
  assert.equal(reason(published({ until: '2026-12-05' })), 'key-expired')
  assert.equal(reason(published({ until: TODAY })), 'key-published')
  assert.equal(reason(published({ from: '2026-12-06' })), 'key-not-yet-valid')
  assert.equal(reason({ 'muster-gmbh.example': [] }), 'key-not-published')
  assert.equal(reason({ 'muster-gmbh.example': [{ kid: OTHER.kid, alg: 'Ed25519', key: OTHER.public }] }), 'key-not-published')
  // A signature moved under another domain name is broken: the domain is signed too.
  const moved = structuredClone(signed)
  moved.signatures![0].domain = 'boese.example'
  assert.equal(verify(moved, {}, TODAY).result, 'invalid')
  // One bad signature spoils the file, even beside a good one.
  const mixed = structuredClone(signed)
  mixed.signatures!.push({ ...mixed.signatures![0], domain: 'boese.example' })
  assert.equal(verify(mixed, published(), TODAY).result, 'invalid')
})

test('warnings: expired file, foreign addresses, declared domain', () => {
  const signed = load(`examples/signed/${GMBH}`)
  assert.deepEqual(verify(signed, published(), TODAY).warnings, [])
  assert.deepEqual(verify(signed, published(), '2028-01-01').warnings.map((w) => w.code), ['expired'])
  const odd = structuredClone(load(`examples/unsigned/${GMBH}`))
  odd.payload.channels!.email = 'muster-gmbh@gmail.example'
  const v = verify(sign(odd, { domain: 'andere.example', privateKey: KEY.private, at: '2026-12-05T10:00:00Z' }), {}, TODAY)
  assert.deepEqual(v.warnings.map((w) => w.code), ['declared-domain-differs', 'domain-differs'])
})

test('a change of bank details: genuine and forged', () => {
  const held = load(`examples/signed/${GMBH}`)
  const genuine = load('examples/revisions/genuine/Muster-GmbH-de7acf8e.bix')
  const forged = load('examples/revisions/forged/Muster-GmbH-de7acf8e.bix')
  const codes = (incoming: BixFile, p: Record<string, PublishedKey[] | null>): string[] => compare(heldOf(held), incoming, verify(incoming, p, '2027-03-02')).map((w) => w.code)
  assert.deepEqual(codes(genuine, {}), ['iban-changed'])
  assert.deepEqual(codes(genuine, published()), ['iban-changed'])
  // The forger copies everything, including the supersedes link, but cannot sign with the company key.
  assert.deepEqual(codes(forged, {}), ['iban-changed-unproven'])
  assert.deepEqual(codes(forged, published()), ['iban-changed-unproven'])
  assert.equal(verify(forged, published(), '2027-03-02').result, 'invalid')
  // Stripping the signature does not help him either.
  assert.deepEqual(codes({ bix: '1.0', payload: forged.payload }, {}), ['iban-changed-unproven'])
  // The same file again: nothing to say. An old revision on top of a new one: said.
  assert.deepEqual(codes(held, {}), [])
  assert.deepEqual(compare(heldOf(genuine), held, verify(held, {}, TODAY)).map((w) => w.code), ['iban-changed', 'older-revision'])
  // Key rotation: new key, but the domain confirms it.
  const rotated = sign({ bix: '1.0', payload: genuine.payload }, { domain: 'muster-gmbh.example', privateKey: OTHER.private, at: '2027-03-01T09:00:00Z' })
  assert.deepEqual(codes(rotated, { 'muster-gmbh.example': [{ kid: OTHER.kid, alg: 'Ed25519', key: OTHER.public }] }), ['iban-changed'])
  // Same revision number, other content.
  const twin = structuredClone(held)
  twin.payload.channels!.phone = '+49 30 7654321'
  assert.deepEqual(codes(sign({ bix: '1.0', payload: twin.payload }, { domain: 'muster-gmbh.example', privateKey: KEY.private, at: '2026-12-05T12:00:00Z' }), {}), ['same-revision'])
  // No link to the held file.
  const unlinked = structuredClone(genuine)
  delete unlinked.payload.meta.supersedes
  const resigned = sign({ bix: '1.0', payload: unlinked.payload }, { domain: 'muster-gmbh.example', privateKey: KEY.private, at: '2027-03-01T09:00:00Z' })
  assert.deepEqual(codes(resigned, {}), ['iban-changed', 'not-linked'])
})

test('published keys: file and DNS', () => {
  const body = JSON.stringify(keysFile('Muster-GmbH.example', published()['muster-gmbh.example']))
  assert.deepEqual(readKeysFile(body, 'muster-gmbh.example'), published()['muster-gmbh.example'])
  assert.throws(() => readKeysFile(body, 'andere.example'))
  assert.throws(() => readKeysFile('{"keys":[]}', 'muster-gmbh.example'))
  assert.deepEqual(readDnsRecords(['v=spf1 -all', dnsRecord(KEY.public), 'v=BIX1; k=ed25519; p=']), [{ kid: KEY.kid, alg: 'Ed25519', key: KEY.public }])
})

test('vCard export', () => {
  const v = vcard(load(`examples/unsigned/${GMBH}`).payload)
  assert.ok(v.startsWith('BEGIN:VCARD\r\nVERSION:4.0\r\n'))
  assert.ok(v.includes('ORG:Muster GmbH\r\n'))
  assert.ok(v.includes('ADR;TYPE=work:;Hinterhaus;Musterstraße 12;Berlin;;10115;DE\r\n'))
  assert.ok(v.includes('TEL;TYPE=work,voice;VALUE=uri:tel:+493012345670\r\n'))
  assert.ok(v.replace(/\r\n /g, '').includes('IBAN: DE89370400440532013000\\, BIC: COBADEFFXXX'))
  for (const line of v.split('\r\n')) assert.ok(Buffer.byteLength(line) <= 75, line)
})

test('PDF: attach beside an e-invoice XML, extract the same bytes', async () => {
  const doc = await pdfLib.PDFDocument.create()
  doc.addPage([300, 200])
  await doc.attach(new TextEncoder().encode('<rsm:CrossIndustryInvoice/>'), 'factur-x.xml', { mimeType: 'text/xml', afRelationship: pdfLib.AFRelationship.Alternative })
  const invoice = await doc.save()
  const bix = readFileSync(join(root, 'examples/signed', GMBH))
  const out = await attachBix(invoice, bix, GMBH, new Date('2026-12-05T10:00:00Z'))
  const files = await embeddedFiles(out)
  assert.deepEqual(files.map((f) => f.name).sort(), ['Muster-GmbH-211df962.bix', 'factur-x.xml'])
  const found = await extractBix(out)
  assert.equal(found.length, 1)
  assert.deepEqual(Buffer.from(found[0].bytes), bix)
  assert.equal(new TextDecoder().decode(files.find((f) => f.name === 'factur-x.xml')!.bytes), '<rsm:CrossIndustryInvoice/>')
  assert.deepEqual(await extractBix(invoice), [])
})

test('the command-line tool, end to end, against a local key server', async () => {
  const run = promisify(execFile)
  const dir = mkdtempSync(join(tmpdir(), 'bix-test-'))
  const bin = join(root, 'tool/bin/bix.mjs')
  let keysBody = ''
  const server = createServer((req, res) => {
    if (req.url === '/.well-known/bix-keys.json' && keysBody) res.writeHead(200, { 'content-type': 'application/json' }).end(keysBody)
    else res.writeHead(404).end()
  })
  await new Promise<void>((done) => server.listen(0, '127.0.0.1', done))
  const env = { ...process.env, BIX_TEST_DNS: '{}', BIX_TEST_ORIGIN: `http://127.0.0.1:${(server.address() as { port: number }).port}` }
  const bix = async (...argv: string[]): Promise<{ code: number; out: string }> => {
    try {
      const r = await run(process.execPath, [bin, ...argv], { cwd: dir, env })
      return { code: 0, out: r.stdout }
    } catch (e) {
      const err = e as { code: number; stdout: string; stderr: string }
      return { code: err.code, out: err.stdout + err.stderr }
    }
  }
  try {
    copyFileSync(join(root, 'examples/src/muster-gmbh.json'), join(dir, 'draft.json'))
    const made = await bix('new', '--from', 'draft.json')
    assert.equal(made.code, 0, made.out)
    const name = made.out.trim()
    assert.equal(name, GMBH)
    assert.equal((await bix('verify', name)).code, 3)

    assert.equal((await bix('keygen', '--domain', 'muster-gmbh.example')).code, 0)
    assert.equal((await bix('keygen', '--domain', 'muster-gmbh.example')).code, 1, 'a key file is not overwritten')
    assert.equal((await bix('sign', name, '--key', 'muster-gmbh.example.bixkey')).out.trim(), name)
    assert.equal((await bix('name', name)).out.trim(), name)
    assert.equal((await bix('hash', name)).out.trim().slice(0, 8), '211df962')

    assert.equal((await bix('verify', name, '--offline')).code, 2)
    assert.equal((await bix('verify', name)).code, 2, 'the server has no key file yet')
    keysBody = (await bix('keys', '--key', 'muster-gmbh.example.bixkey')).out
    const ok = await bix('verify', name)
    assert.equal(ok.code, 0, ok.out)
    assert.match(ok.out, /^VALID, DOMAIN CONFIRMED/)

    // One digit of the IBAN changed to another valid IBAN.
    writeFileSync(join(dir, 'changed.bix'), readFileSync(join(dir, name), 'utf8').replace('DE89370400440532013000', 'DE02120300000000202051'))
    const bad = await bix('verify', 'changed.bix')
    assert.equal(bad.code, 1)
    assert.match(bad.out, /^INVALID/)

    // The domain revokes the key.
    const k = JSON.parse(keysBody)
    k.keys[0].revoked = true
    keysBody = JSON.stringify(k)
    assert.equal((await bix('verify', name)).code, 1)
    keysBody = JSON.stringify({ ...k, keys: [{ ...k.keys[0], revoked: false }] })

    // Into a PDF and out again.
    const doc = await pdfLib.PDFDocument.create()
    doc.addPage([300, 200])
    writeFileSync(join(dir, 'rechnung.pdf'), await doc.save())
    assert.equal((await bix('attach', name, 'rechnung.pdf')).out.trim(), 'rechnung.bix.pdf')
    assert.equal((await bix('verify', 'rechnung.bix.pdf')).code, 0)
    const outDir = mkdtempSync(join(tmpdir(), 'bix-out-'))
    assert.equal((await bix('extract', 'rechnung.bix.pdf', '--out', outDir)).code, 0)
    assert.deepEqual(readFileSync(join(outDir, name)), readFileSync(join(dir, name)))

    // A forged change of bank details against the held file.
    copyFileSync(join(root, 'examples/revisions/forged/Muster-GmbH-de7acf8e.bix'), join(dir, 'forged.bix'))
    const forged = await bix('verify', 'forged.bix', '--held', name, '--offline')
    assert.match(forged.out, /Confirm the change by phone/)

    assert.match((await bix('vcard', name)).out, /^BEGIN:VCARD/)

    // 1.1: written as 1.1 because it uses 1.1 members; a listed paper is found by its hash.
    copyFileSync(join(root, 'examples/src/mustermann-bau.json'), join(dir, 'bau.json'))
    const bau = await bix('new', '--from', 'bau.json')
    assert.equal(bau.out.trim(), BAU, bau.out)
    assert.equal(JSON.parse(readFileSync(join(dir, BAU), 'utf8')).bix, '1.1')
    const paper = join(root, 'examples/documents/haftpflicht.pdf')
    assert.equal((await bix('sha256', paper)).out.trim(), load(`examples/unsigned/${BAU}`).payload.documents![4].hash)
    const m = await bix('match', BAU, paper)
    assert.equal(m.code, 0, m.out)
    assert.match(m.out, /^MATCH -- liability-insurance, Muster Versicherung AG/)
    assert.equal((await bix('match', BAU, 'rechnung.pdf')).code, 1)
    assert.match((await bix('verify', BAU, '--offline')).out, /document  de-freistellung-48b, Finanzamt Musterstadt, FB-2026-004711, valid until 2028-12-31/)
    assert.match((await bix('keys', '--key', 'muster-gmbh.example.bixkey', '--dns')).out, /^_bix\.muster-gmbh\.example\. IN TXT "v=BIX1; k=ed25519; p=/)
  } finally {
    server.close()
  }
})


// ---------------------------------------------------------------------------------------------
// DNS digest record (spec section 13)

const nodeScrypt = (password: Uint8Array, salt: Uint8Array): Uint8Array => new Uint8Array(scryptSync(password, salt, DIGEST_SCRYPT.dkLen, { N: DIGEST_SCRYPT.N, r: DIGEST_SCRYPT.r, p: DIGEST_SCRYPT.p, maxmem: 64 * 1024 * 1024 }))
const D = vectors.digest
const SALT = unhex(D.saltHex)

test('digest: the pure scrypt and the platform scrypt give the same digest', () => {
  const v = D.values[0]
  assert.equal(digestValue(v.domain, v.tag, v.normalised!, SALT), v.digest, 'pure')
  useScrypt(nodeScrypt)
  assert.equal(digestValue(v.domain, v.tag, v.normalised!, SALT), v.digest, 'platform')
})

test('digest: the value vectors are reproduced', () => {
  useScrypt(nodeScrypt)
  for (const v of D.values) {
    assert.equal(normalizeDigestValue(v.tag, v.input), v.normalised, `${v.tag} ${v.input}`)
    if (v.normalised !== null) assert.equal(digestValue(v.domain, v.tag, v.normalised, SALT), v.digest, `${v.tag} ${v.input}`)
  }
})

test('digest: records made from the examples are reproduced', () => {
  useScrypt(nodeScrypt)
  for (const m of D.make) {
    const payload = JSON.parse(read(`examples/src/${m.example}.json`))
    assert.equal(digestRecord(payload, { domain: m.domain, salt: D.salt, fields: m.fields, current: m.current }), m.record, m.name)
    assert.ok(Buffer.byteLength(m.record) < 1000)
  }
  assert.throws(() => digestRecord(load(`examples/unsigned/${GMBH}`).payload, { domain: 'muster-gmbh.example', salt: 'short', fields: ['iban'] }))
})

test('digest: the record vectors are read, refused or ignored as written', () => {
  useScrypt(nodeScrypt)
  for (const r of D.records) {
    const lookup = readDigestRecords(r.txt.map((x) => x.join('')))
    assert.equal(lookup.status, r.status, r.name)
    if (r.status !== 'found') continue
    const c = checkDigest(r.domain, lookup, r.values ?? {}, r.fileHash)
    if (r.expect) assert.deepEqual(c.values, r.expect, r.name)
    assert.equal(c.current, r.current, r.name)
  }
})

test('digest: warnings and what a reader may say', () => {
  useScrypt(nodeScrypt)
  const rec = D.make[0].record
  const gmbh = load(`examples/unsigned/${GMBH}`).payload
  const ok = checkDigest('muster-gmbh.example', readDigestRecords([rec]), digestValuesOf(gmbh), payloadHash(gmbh))
  assert.deepEqual(digestWarnings(ok), [])
  assert.match(digestSummary(ok)!, /^IBAN, VAT ID, .* and invoice e-mail confirmed by DNS of muster-gmbh\.example$/)
  assert.ok(!/valid|verified/i.test(digestSummary(ok)!))
  const forged = load('examples/revisions/forged/Muster-GmbH-de7acf8e.bix').payload
  const bad = checkDigest('muster-gmbh.example', readDigestRecords([rec]), digestValuesOf(forged), payloadHash(forged))
  assert.deepEqual(digestWarnings(bad).map((w) => w.code), ['iban-not-in-dns', 'file-not-current'])
  assert.equal(digestSummary(bad), null, 'no confirmation line while any value does not match')
  const vat = checkDigest('muster-gmbh.example', readDigestRecords([rec]), { vat: ['DE999999999'] })
  assert.deepEqual(digestWarnings(vat).map((w) => w.code), ['value-not-in-dns'])
  const broken = checkDigest('muster-gmbh.example', readDigestRecords([rec, rec]), digestValuesOf(gmbh))
  assert.deepEqual(digestWarnings(broken).map((w) => w.code), ['digest-record-invalid'])
  assert.equal(digestSummary(broken), null)
  const none = checkDigest('muster-gmbh.example', readDigestRecords([]), digestValuesOf(gmbh))
  assert.deepEqual([none.status, digestWarnings(none), digestSummary(none)], ['none', [], null])
  // The same record under another domain name: nothing matches, because the domain is hashed in.
  const moved = checkDigest('andere.example', readDigestRecords([rec]), { iban: ['DE89370400440532013000'] })
  assert.equal(moved.values[0].result, 'mismatch')
  // A long record is split into strings of at most 255 bytes.
  const long = `v=BIX1D; s=${D.salt}; pad=${'x'.repeat(400)}`
  assert.deepEqual(txtStrings(long).split('" "').map((x) => x.replace(/"/g, '').length), [255, long.length - 255])
})

test('digest: a new IBAN in the DNS digest record of the held domain is continuity for the IBAN only', () => {
  useScrypt(nodeScrypt)
  const held = load(`examples/signed/${GMBH}`)
  const forged = load('examples/revisions/forged/Muster-GmbH-de7acf8e.bix')
  const genuineNext = load('examples/revisions/genuine/Muster-GmbH-de7acf8e.bix').payload
  const newRecord = digestRecord(genuineNext, { domain: 'muster-gmbh.example', salt: D.salt, fields: ['iban'] })
  const check = (domain: string, record: string, file: BixFile): ReturnType<typeof checkDigest> => checkDigest(domain, readDigestRecords([record]), digestValuesOf(file.payload), payloadHash(file.payload))
  const codes = (incoming: BixFile, digest?: ReturnType<typeof checkDigest>, h = heldOf(held)): string[] => compare(h, incoming, verify(incoming, {}, '2027-03-02'), digest).map((w) => w.code)
  // Same data, stripped of its signature: without DNS unproven; with the domain's record the IBAN change is told, the signer change stays.
  const stripped: BixFile = { bix: '1.0', payload: forged.payload }
  assert.deepEqual(codes(stripped), ['iban-changed-unproven'])
  assert.deepEqual(codes(stripped, check('muster-gmbh.example', newRecord, stripped)), ['iban-changed'])
  // A record of another domain counts for nothing, even if it publishes the IBAN.
  const other = digestRecord(genuineNext, { domain: 'muster-gmbh-rechnung.example', salt: D.salt, fields: ['iban'] })
  assert.deepEqual(codes(stripped, check('muster-gmbh-rechnung.example', other, stripped)), ['iban-changed-unproven'])
  // The old record, which does not list the new account: unproven.
  assert.deepEqual(codes(stripped, check('muster-gmbh.example', D.make[1].record, stripped)), ['iban-changed-unproven'])
  // An unsigned held file: only a domain the receiver recorded counts.
  const heldPlain = load(`examples/unsigned/${GMBH}`)
  assert.deepEqual(codes(stripped, check('muster-gmbh.example', newRecord, stripped), heldOf(heldPlain)), ['iban-changed-unproven'])
  assert.deepEqual(codes(stripped, check('muster-gmbh.example', newRecord, stripped), heldOf(heldPlain, { digestDomain: 'muster-gmbh.example' })), ['iban-changed'])
  // Document keys gain nothing from DNS.
  const bau = load(`examples/signed/${BAU}`)
  const next = structuredClone(bau.payload)
  next.meta = { ...next.meta, revision: 2 }
  next.payment!.accounts = [{ iban: 'DE02120300000000202051' }]
  next.entity.powers![0].keys = [{ alg: 'Ed25519', kid: OTHER.kid, key: OTHER.public }]
  const plainNext: BixFile = { bix: '1.1', payload: next }
  const rec = digestRecord(next, { domain: 'mustermann-bau.example', salt: D.salt, fields: ['iban'] })
  const c = compare(heldOf(bau), plainNext, verify(plainNext, {}, TODAY), check('mustermann-bau.example', rec, plainNext)).map((w) => w.code)
  assert.deepEqual(c, ['iban-changed', 'document-keys-changed-unproven', 'not-linked'])
})

test('digest: the command line, with DNS answers injected', async () => {
  const run = promisify(execFile)
  const dir = mkdtempSync(join(tmpdir(), 'bix-digest-'))
  const bin = join(root, 'tool/bin/bix.mjs')
  const bix = async (dns: Record<string, string[]>, ...argv: string[]): Promise<{ code: number; out: string }> => {
    const env = { ...process.env, BIX_TEST_DNS: JSON.stringify(dns), BIX_TEST_ORIGIN: 'http://127.0.0.1:9' }
    try {
      const r = await run(process.execPath, [bin, ...argv], { cwd: dir, env })
      return { code: 0, out: r.stdout + r.stderr }
    } catch (e) {
      const err = e as { code: number; stdout: string; stderr: string }
      return { code: err.code, out: err.stdout + err.stderr }
    }
  }
  const plain = join(root, 'examples/unsigned', GMBH)
  const made = await bix({}, 'digest', plain, '--salt', D.salt, '--fields', 'all')
  assert.equal(made.code, 0, made.out)
  assert.equal(made.out.split('\n')[0], `_bix-digest.muster-gmbh.example. IN TXT "${D.make[0].record}"`)
  assert.equal((await bix({}, 'digest', plain, '--salt', D.salt, '--fields', 'iban', '--no-current')).out.split('\n')[0], `_bix-digest.muster-gmbh.example. IN TXT "${D.make[1].record}"`)
  assert.match((await bix({}, 'digest', plain, '--new-salt')).out, /^_bix-digest\.muster-gmbh\.example\. IN TXT "v=BIX1D; s=[A-Za-z0-9_-]{22}; f=211df962142520ab; iban=[0-9a-f]{8},[0-9a-f]{8}; vat=[0-9a-f]{8}; tax=[0-9a-f]{8}"/)
  assert.equal((await bix({}, 'digest', plain, '--salt', D.salt, '--fields', 'nonsense')).code, 1)
  assert.match((await bix({}, 'digest', join(root, 'examples/unsigned/Erika-Mustermann-Uebersetzungen-f57fff50.bix'), '--new-salt')).out, /private account, it is personal data/)

  const dns = { '_bix-digest.muster-gmbh.example': ['v=spf1 -all', D.make[0].record] }
  const ok = await bix(dns, 'digest-check', 'Muster-GmbH.example.', '--iban', 'DE89 3704 0044 0532 0130 00', '--vat', 'DE 123 456 789')
  assert.equal(ok.code, 0, ok.out)
  assert.match(ok.out, /^MATCH -- IBAN and VAT ID confirmed by DNS of muster-gmbh\.example/)
  const no = await bix(dns, 'digest-check', 'muster-gmbh.example', '--iban', 'DE02120300000000202051')
  assert.equal(no.code, 1)
  assert.match(no.out, /Confirm by phone/)
  assert.equal((await bix(dns, 'digest-check', 'muster-gmbh.example', '--leitweg', '991-12345-67')).code, 3)
  assert.equal((await bix({}, 'digest-check', 'muster-gmbh.example', '--iban', 'DE89370400440532013000')).code, 3)
  assert.equal((await bix({ '_bix-digest.muster-gmbh.example': ['v=BIX1D; iban=00000000'] }, 'digest-check', 'muster-gmbh.example', '--iban', 'DE89370400440532013000')).code, 2)
  assert.equal((await bix(dns, 'digest-check', 'muster-gmbh.example', '--iban', 'DE89370400440532013001')).code, 1, 'a typed IBAN with bad check digits is an error')

  // verify: the result stays UNSIGNED and its exit code stays 3; the first line names what DNS confirms.
  const v = await bix(dns, 'verify', plain)
  assert.equal(v.code, 3, v.out)
  assert.match(v.out, /^UNSIGNED, IBAN CONFIRMED BY DNS OF muster-gmbh\.example\n/)
  assert.ok(!/VALID/.test(v.out.split('\n')[0]))
  const json = JSON.parse((await bix(dns, 'verify', plain, '--json')).out)
  assert.equal(json.result, 'unsigned')
  assert.equal(json.digest.values.length, 10)
  assert.equal((await bix(dns, 'verify', plain, '--offline')).out.split('\n')[0], 'UNSIGNED')
  // A forged revision against the held file: DNS does not know the new account.
  const forged = await bix(dns, 'verify', join(root, 'examples/revisions/forged/Muster-GmbH-de7acf8e.bix'), '--held', join(root, 'examples/signed', GMBH))
  assert.match(forged.out, /^VALID, KEY UNKNOWN\n/)
  for (const code of ['not among the accounts muster-gmbh.example publishes', 'names another file as current', 'not signed by the same sender']) assert.ok(forged.out.includes(code), code)
})


// ---------------------------------------------------------------------------------------------
// Transparency log (spec section 14)

const L = (JSON.parse(read('test/vectors.json')) as { log: any }).log
const fromHex = (s: string): Uint8Array => unhex(s)

test('log: commitments, entries and leaf hashes are reproduced', () => {
  for (const c of L.commitments) {
    assert.equal(paymentCommitment(c.domain, c.ibans, c.salt), c.commitment, c.name)
    assert.equal(hex(sha256(new TextEncoder().encode(c.message))), c.commitment, c.name)
  }
  assert.throws(() => paymentCommitment('muster-gmbh.example', ['DE89370400440532013000'], 'AAECAwQFBgcICQoLDA0ODw'), /logSalt/)
  const seeds = new Map(vectors.keys.map((k) => [k.public, b64u(unhex(k.seedHex))]))
  for (const x of L.entries) {
    const e: LogEntry = x.entry
    assert.equal(new TextDecoder().decode(entryBytes(e)), x.canonical)
    assert.equal(new TextDecoder().decode(entrySignedMessage(e)), x.signedMessage)
    assert.equal(hex(leafHash(entryBytes(e))), x.leafHash)
    const { sigs, ...body } = e
    assert.deepEqual(signEntry(body, sigs.map((s) => seeds.get(s.key)!)), e, `entry ${x.index} signs the same`)
  }
})

test('log: roots, inclusion and consistency proofs are reproduced, and changed proofs fail', () => {
  const leaves: Uint8Array[] = L.entries.map((x: any) => fromHex(x.leafHash))
  const roots = new Map<number, Uint8Array>(L.roots.map((r: any) => [r.size, fromHex(r.root)]))
  for (const [n, root] of roots) assert.equal(hex(merkleRoot(leaves.slice(0, n))), hex(root))
  for (const p of L.inclusion) {
    const proof = p.proof.map(fromHex)
    assert.deepEqual(inclusionProof(leaves.slice(0, p.size), p.index).map(hex), p.proof)
    assert.ok(verifyInclusion(leaves[p.index], p.index, p.size, proof, roots.get(p.size)!))
    if (proof.length) assert.ok(!verifyInclusion(leaves[p.index], p.index, p.size, [...proof.slice(0, -1), new Uint8Array(32)], roots.get(p.size)!))
    if (p.size > 1) assert.ok(!verifyInclusion(leaves[p.index], (p.index + 1) % p.size, p.size, proof, roots.get(p.size)!), "another index")
  }
  for (const p of L.consistency) {
    const proof = p.proof.map(fromHex)
    assert.deepEqual(consistencyProof(leaves.slice(0, p.to), p.from).map(hex), p.proof)
    assert.ok(verifyConsistency(p.from, p.to, proof, roots.get(p.from)!, roots.get(p.to)!))
    assert.ok(!verifyConsistency(p.from, p.to, proof, roots.get(p.from)!, new Uint8Array(32)), 'a split view: another tree of the same size')
  }
})

test('log: checkpoints open with the log key only, and sign the same', () => {
  const k = L.logKey
  assert.equal(noteVerifierKey(k.origin, k.public), k.verifierKey)
  for (const c of L.checkpoints) {
    const cp = openCheckpoint(c.note, k.origin, k.public)
    assert.equal(cp.size, c.size)
    assert.equal(hex(cp.root), L.roots[c.size - 1].root)
    if (!c.cosigned) assert.equal(signCheckpoint(c.text, k.origin, b64u(unhex(k.seedHex))), c.note)
    assert.throws(() => openCheckpoint(c.note, k.origin, L.witnessKey.public), /no valid signature/)
    assert.throws(() => openCheckpoint(c.note.replace(`\n${c.size}\n`, `\n${c.size + 1}\n`), k.origin, k.public), /no valid signature/)
  }
  // The witness line alone does not open a checkpoint for the log.
  const w = L.checkpoints[2].note.split('\n')
  assert.throws(() => openCheckpoint([...w.slice(0, 4), w[5], ''].join('\n'), k.origin, k.public), /no valid signature/)
})

test('log: histories are judged as written', () => {
  const entries: LogEntry[] = L.entries.map((x: any) => x.entry)
  for (const h of L.histories) {
    const es = h.entryList ?? h.entries.map((i: number) => entries[i])
    const r = checkHistory(h.domain, es, { payload: h.payload, signerKeys: h.signerKeys }, h.now)
    assert.equal(r.status, h.status, h.name)
    assert.deepEqual(r.warnings.map((w) => w.code), h.warnings, h.name)
    assert.equal(r.since, h.since, h.name)
  }
})

test('log: entry rules refuse what the log must refuse', () => {
  const entries: LogEntry[] = L.entries.map((x: any) => x.entry)
  const [g0, , g2, g3] = entries
  const problems = (body: Omit<LogEntry, 'sigs'>, by: string[], prev?: LogEntry): string[] => checkEntry(signEntry(body, by), prev).problems
  const { sigs: _s, ...b3 } = g3
  assert.deepEqual(problems(b3, [OTHER.private], g2), [])
  assert.ok(problems({ ...b3, keys: [KEY.public, OTHER.public] }, [OTHER.private], g2).includes('payment-change changes the keys'))
  assert.ok(problems({ ...b3, kind: 'key-rotate' }, [OTHER.private], g2).includes('key-rotate changes the payment'))
  assert.ok(problems(b3, [KEY.private], g2).includes('signed by a key not in force'), 'the rotated-out key no longer signs')
  assert.ok(problems({ ...b3, prev: undefined }, [OTHER.private]).includes('the first entry of a domain is key-publish'))
  assert.ok(problems({ ...b3, prev: '0'.repeat(64) }, [OTHER.private], g2).includes('prev is not the previous entry of the domain'))
  assert.ok(problems({ ...b3, issued: '2026-01-01T00:00:00Z' }, [OTHER.private], g2).includes('issued before the previous entry'))
  const { sigs: _t, ...b0 } = g0
  assert.ok(problems({ ...b0, kind: 'key-revoke', revoked: [OTHER.public] }, [KEY.private]).length > 0)
  // A key-revoke must not be signed by the key it revokes.
  const bauRevoke = entries[5]
  const { sigs: _u, ...b5 } = bauRevoke
  assert.ok(problems(b5, [KEY.private], entries[4]).includes('signed by a key not in force'))
})

test('log: a file carrying logSalt is 1.1, and its commitment needs the salt', () => {
  const p = structuredClone(load(`examples/unsigned/${GMBH}`).payload)
  assert.equal(commitmentOf(p, 'muster-gmbh.example'), null)
  p.trust = { ...p.trust, logSalt: L.commitments[0].salt }
  assert.equal(versionFor(p), '1.1')
  assert.equal(commitmentOf(p, 'muster-gmbh.example'), L.commitments[0].commitment)
  assert.match(newLogSalt(), /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/)
})

// ---------------------------------------------------------------------------------------------
// EUID (section 3.2.1) and invoice signatures (section 15)

const inv = (JSON.parse(read('test/vectors.json')) as { invoice: any; euid: any })
const bytesOf = (p: string): Uint8Array => new Uint8Array(readFileSync(join(root, p)))

test('euid: the vectors are reproduced', () => {
  for (const v of inv.euid.valid) {
    assert.deepEqual(parseEuid(v.euid), { country: v.country, register: v.register, number: v.number }, v.euid)
    assert.equal(EUID_PATTERN_DE.test(v.euid), v.germanForm, v.euid)
  }
  for (const v of inv.euid.invalid) assert.equal(euidValid(v.euid), false, `${v.euid}: ${v.why}`)
  for (const v of inv.euid.register) {
    const payload = { meta: { issued: '2026-12-14', revision: 1 }, entity: { name: 'Muster GmbH', address: { line1: 'Musterstraße 12', city: 'Berlin', country: 'DE' }, ...(v.register ? { register: { number: v.register } } : {}), ids: [{ scheme: 'EUID', id: v.euid }] } }
    assert.deepEqual(euidWarnings(payload).map((w) => w.code), v.warnings, v.euid)
  }
})

test('euid: an EUID needs no 1.1 member, and verify warns about a wrong one', () => {
  const payload = structuredClone(load('examples/unsigned/' + GMBH).payload)
  payload.entity.ids!.push({ scheme: 'EUID', id: 'DEF1103R.HRB123456B' })
  assert.equal(versionFor(payload), '1.0')
  assert.deepEqual(validate({ bix: '1.0', payload }, { reader: '1.0' }), [])
  assert.deepEqual(verify({ bix: '1.0', payload }, {}, TODAY).warnings.map((w) => w.code), [])
  payload.entity.ids![2].id = 'DEF1103R.HRB654321B'
  assert.deepEqual(verify({ bix: '1.0', payload }, {}, TODAY).warnings.map((w) => w.code), ['euid-register-differs'])
  payload.entity.ids![2].id = 'Amtsgericht Charlottenburg HRB 123456 B'
  assert.deepEqual(verify({ bix: '1.0', payload }, {}, TODAY).warnings.map((w) => w.code), ['euid-malformed'])
})

test('invoice: samples, statements and signatures are reproduced', () => {
  for (const s of inv.invoice.samples) {
    const x = bytesOf(s.file)
    assert.equal(hex(sha256(x)), s.sha256, s.file)
    assert.deepEqual(JSON.parse(JSON.stringify(invoiceValues(x))), s.values, s.file)
  }
  for (const t of inv.invoice.statements) {
    const sample = inv.invoice.samples.find((s: any) => s.sha256 === t.statement.xml)
    assert.deepEqual(invoiceStatement(bytesOf(sample.file), { format: t.statement.format, bix: t.statement.bix }), t.statement)
    assert.equal(new TextDecoder().decode(invoiceSignedMessage(t.statement, t.signature)), t.signedMessage)
    const again = signInvoice(t.statement, { domain: t.signature.domain, privateKey: KEY.private, at: t.signature.at })
    assert.deepEqual(again.signatures, [t.signature])
    // A file signature over the same bytes after the file prefix does not verify: the prefixes separate them.
    assert.equal(signatureHolds({ bix: '1.0', payload: t.statement } as any, t.signature), false)
  }
})

test('invoice: the cases are judged as written', () => {
  for (const c of inv.invoice.cases) {
    let x = bytesOf(c.xml)
    if (c.edit) x = new TextEncoder().encode(new TextDecoder().decode(x).replace(c.edit.from, c.edit.to))
    const v = verifyInvoice(c.sig, x, { published: c.published, today: c.today, held: c.held, knownDomain: c.knownDomain })
    assert.equal(v.result, c.result, c.name)
    assert.equal(v.reason, c.reason, c.name)
    assert.deepEqual(v.differs, c.differs, c.name)
    assert.deepEqual(v.warnings.map((w) => w.code), c.warnings, c.name)
  }
})

test('invoice: the sidecar of the example and the PDF of the example verify', async () => {
  const held = heldOf(load('examples/signed/' + GMBH))
  const side = parseInvoiceSig(read('examples/invoices/RE-2026-0042.xml.bixsig'))
  assert.deepEqual(side.problems, [])
  assert.equal(verifyInvoice(side.file, bytesOf('examples/invoices/RE-2026-0042.xml'), { published: published(), today: TODAY, held }).result, 'confirmed')

  const pdf = bytesOf('examples/invoices/RE-2026-0043.pdf')
  const parts = await invoiceParts(pdf)
  assert.deepEqual(parts.all.map((f) => f.name).sort(), [GMBH, 'factur-x.xml', 'factur-x.xml.bixsig'])
  assert.deepEqual(Buffer.from(parts.xml!.bytes), Buffer.from(bytesOf('examples/invoices/RE-2026-0043.xml')), 'the XML inside is the XML as written')
  const sig = parseInvoiceSig(new TextDecoder().decode(parts.sig!.bytes))
  assert.deepEqual(sig.problems, [])
  assert.equal(sig.file.invoice.pdf, undefined, 'an embedded signature carries no PDF hash')
  const v = verifyInvoice(sig.file, parts.xml!.bytes, { published: published(), today: TODAY, held })
  assert.equal(v.result, 'confirmed')
  assert.deepEqual(v.warnings, [])
  assert.equal((await extractBix(pdf)).length, 1)
})

test('invoice: a sidecar beside a PDF also binds the PDF bytes', async () => {
  const pdf = bytesOf('examples/invoices/RE-2026-0043.pdf')
  const xml = (await invoiceParts(pdf)).xml!.bytes
  const sig = signInvoice(invoiceStatement(xml, { pdf }), { domain: 'muster-gmbh.example', privateKey: KEY.private, at: '2026-12-14T10:00:00Z' })
  assert.equal(verifyInvoice(sig, xml, { published: published(), today: TODAY, pdf }).result, 'confirmed')
  const changed = Uint8Array.from(pdf)
  changed[changed.length - 10] ^= 1
  const v = verifyInvoice(sig, xml, { published: published(), today: TODAY, pdf: changed })
  assert.equal(v.result, 'mismatch')
  assert.equal(v.reason, 'pdf-hash-differs')
})

test('invoice: the XML reader refuses a DOCTYPE and reads entities, CDATA and default namespaces', () => {
  const doctype = '<?xml version="1.0"?><!DOCTYPE x [<!ENTITY a "b">]><Invoice xmlns="urn:oasis:names:specification:ubl:schema:xsd:Invoice-2"/>'
  assert.throws(() => invoiceValues(new TextEncoder().encode(doctype)), /DOCTYPE/)
  const ubl = read('examples/invoices/RE-2026-0042.xml')
    .replace(/<ubl:Invoice xmlns:ubl=/, '<Invoice xmlns=')
    .replace('</ubl:Invoice>', '</Invoice>')
    .replace('<cbc:ID>RE-2026-0042</cbc:ID>', '<cbc:ID><![CDATA[RE-2026-]]>&#48;042</cbc:ID>')
  const v = invoiceValues(new TextEncoder().encode(ubl))
  assert.equal(v.number, 'RE-2026-0042')
  assert.equal(v.amount, '1190.00')
  assert.throws(() => parseXml(new TextEncoder().encode('<a><b></a>')))
  assert.throws(() => parseXml(new TextEncoder().encode('<a>&ext;</a>')), /entity/)
  assert.equal(normalizeAmount('1190'), '1190.00')
  assert.equal(normalizeAmount('-0.5'), '-0.50')
  assert.equal(normalizeAmount('-0.00'), '0.00')
  assert.equal(normalizeAmount('1.234'), null)
})

test('invoice: the command line signs an XML and a PDF, and checks them against a local key server', async () => {
  const run = promisify(execFile)
  const dir = mkdtempSync(join(tmpdir(), 'bix-invoice-'))
  const bin = join(root, 'tool/bin/bix.mjs')
  let keysBody = ''
  const server = createServer((req, res) => {
    if (req.url === '/.well-known/bix-keys.json' && keysBody) res.writeHead(200, { 'content-type': 'application/json' }).end(keysBody)
    else res.writeHead(404).end()
  })
  await new Promise<void>((done) => server.listen(0, '127.0.0.1', done))
  const env = { ...process.env, BIX_TEST_DNS: '{}', BIX_TEST_ORIGIN: `http://127.0.0.1:${(server.address() as { port: number }).port}` }
  const bix = async (...argv: string[]): Promise<{ code: number; out: string }> => {
    try {
      const r = await run(process.execPath, [bin, ...argv], { cwd: dir, env })
      return { code: 0, out: r.stdout }
    } catch (e) {
      const err = e as { code: number; stdout: string; stderr: string }
      return { code: err.code, out: err.stdout + err.stderr }
    }
  }
  try {
    copyFileSync(join(root, 'examples/invoices/RE-2026-0042.xml'), join(dir, 'rechnung.xml'))
    copyFileSync(join(root, 'examples/signed', GMBH), join(dir, GMBH))
    assert.equal((await bix('invoice-verify', 'rechnung.xml', '--offline')).code, 3)
    assert.equal((await bix('keygen', '--domain', 'muster-gmbh.example')).code, 0)
    const signed = await bix('invoice-sign', 'rechnung.xml', '--key', 'muster-gmbh.example.bixkey', '--format', 'xrechnung-ubl')
    assert.equal(signed.out.trim(), 'rechnung.xml.bixsig', signed.out)
    assert.equal((await bix('invoice-verify', 'rechnung.xml', '--offline')).code, 2)
    keysBody = (await bix('keys', '--key', 'muster-gmbh.example.bixkey')).out
    const ok = await bix('invoice-verify', 'rechnung.xml')
    assert.equal(ok.code, 0, ok.out)
    assert.match(ok.out, /^INVOICE SIGNED, DOMAIN CONFIRMED/)
    // The held file is signed with the test key, not with this new key: the domain is the same, so no warning.
    const withHeld = await bix('invoice-verify', 'rechnung.xml', '--held', GMBH)
    assert.equal(withHeld.code, 0, withHeld.out)
    assert.doesNotMatch(withHeld.out, /WARNING/)

    writeFileSync(join(dir, 'rechnung.xml'), read('examples/invoices/RE-2026-0042.xml').replace('1190.00</cbc:PayableAmount>', '1910.00</cbc:PayableAmount>'))
    const bad = await bix('invoice-verify', 'rechnung.xml')
    assert.equal(bad.code, 1)
    assert.match(bad.out, /^SIGNATURE DOES NOT MATCH THE INVOICE \(xml-hash-differs\)/)

    // A PDF that carries factur-x.xml: the signature goes in beside it, the XML stays byte for byte.
    const doc = await pdfLib.PDFDocument.create()
    doc.addPage([300, 200])
    const cii = readFileSync(join(root, 'examples/invoices/RE-2026-0043.xml'))
    await doc.attach(cii, 'factur-x.xml', { mimeType: 'text/xml', afRelationship: pdfLib.AFRelationship.Alternative })
    writeFileSync(join(dir, 'zugferd.pdf'), await doc.save())
    const embedded = await bix('invoice-sign', 'zugferd.pdf', '--key', 'muster-gmbh.example.bixkey')
    assert.equal(embedded.out.trim(), 'zugferd.signed.pdf', embedded.out)
    const parts = await invoiceParts(readFileSync(join(dir, 'zugferd.signed.pdf')))
    assert.deepEqual(Buffer.from(parts.xml!.bytes), cii)
    assert.equal(parts.sig!.name, 'factur-x.xml.bixsig')
    assert.equal((await bix('invoice-verify', 'zugferd.signed.pdf')).code, 0)
    assert.equal((await bix('invoice-sign', 'zugferd.signed.pdf', '--key', 'muster-gmbh.example.bixkey')).code, 1, 'signed once')
  } finally {
    server.close()
  }
})
