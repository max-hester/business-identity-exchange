// Writes everything that is derived, so nothing derived is ever typed by hand:
//   spec/bix-1.0.schema.json   from BIX_SCHEMA_1_0 (frozen: it must come out as published)
//   spec/bix-1.1.schema.json   from BIX_SCHEMA_1_1
//   examples/**                from examples/src/*.json, signed with the public test keys
//   examples/documents/*.pdf   invented sample papers whose hashes the construction example lists
//   test/vectors.json          the test vectors a second implementation must reproduce
//   test/well-formed.json      files a reader must accept or refuse (tool/scripts/well-formed-cases.ts)
//
// The keys here are test keys. Their seeds are printed in test/vectors.json. Never trust a
// signature made with them.

import { mkdirSync, readFileSync, readdirSync, rmSync, writeFileSync } from 'node:fs'
import { dirname, join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { BIX_SCHEMA_1_0, BIX_SCHEMA_1_1, b64u, canonical, fileName, hex, keysFile, newKey, payloadHash, serialize, sign, signedMessage, unb64u, validate, versionFor, type BixFile, type BixPayload } from '../src/bix.ts'
import { wellFormedCases } from './well-formed-cases.ts'

const root = join(dirname(fileURLToPath(import.meta.url)), '..', '..')
const put = (path: string, body: string | Uint8Array): void => {
  mkdirSync(dirname(join(root, path)), { recursive: true })
  writeFileSync(join(root, path), body)
}
const json = (v: unknown): string => JSON.stringify(v, null, 2) + '\n'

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
  }),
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
