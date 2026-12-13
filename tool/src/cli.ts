// The command-line tool `bix`. Everything that touches files, DNS or HTTPS is here; the format
// itself is in bix.ts.

import { chmodSync, existsSync, readFileSync, statSync, writeFileSync } from 'node:fs'
import { scryptSync } from 'node:crypto'
import { resolveTxt } from 'node:dns/promises'
import { domainToASCII } from 'node:url'
import { basename, join } from 'node:path'
import { createInterface } from 'node:readline/promises'
import {
  DIGEST_LABELS,
  DIGEST_SCRYPT,
  DIGEST_TAGS,
  checkDigest,
  compare,
  digestRecord,
  digestSummary,
  digestValuesOf,
  digestWarnings,
  dnsRecord,
  newDigestSalt,
  normalizeDigestValue,
  normalizeDomain,
  readDigestRecords,
  txtStrings,
  useScrypt,
  fileName,
  heldOf,
  keysFile,
  matchDocument,
  newKey,
  parse,
  payloadHash,
  readDnsRecords,
  readKeysFile,
  serialize,
  sha256Hex,
  sign,
  timestamp,
  validate,
  vcard,
  verify,
  versionFor,
  type BixFile,
  type BixPayload,
  type DigestCheck,
  type DigestLookup,
  type DigestTag,
  type Problem,
  type PublishedKey,
} from './bix.ts'
import { attachBix, attachInvoiceSignature, extractBix, invoiceParts } from './pdf.ts'
import { invoiceSigName, invoiceStatement, parseInvoiceSig, serializeInvoiceSig, signInvoice, verifyInvoice, type InvoiceResult, type InvoiceSigFile } from './invoice-sig.ts'

// The platform's scrypt is about a third faster than the pure one in bix.ts, and gives the same bytes.
useScrypt((password, salt) => new Uint8Array(scryptSync(password, salt, DIGEST_SCRYPT.dkLen, { N: DIGEST_SCRYPT.N, r: DIGEST_SCRYPT.r, p: DIGEST_SCRYPT.p, maxmem: 64 * 1024 * 1024 })))

const HELP = `bix -- Business Identity Exchange 1.1 draft 4 (reads 1.0 and 1.1)

  bix new [--from draft.json] [--out dir]     make a .bix (asks questions without --from)
  bix revise old.bix --from draft.json        next revision, linked to the old one
  bix keygen --domain firma.de [--out file]   make a signing key (keep the file secret)
  bix keys --key file [--until YYYY-MM-DD] [--add old-keys.json] [--dns]
                                              print the bix-keys.json to publish
  bix sign file.bix --key file                add your signature (the file name stays)
  bix verify file.bix|file.pdf [--offline] [--held old.bix] [--domain d] [--json]
                                              --domain: the partner's domain as you know it,
                                              for the DNS digest check
  bix hash file.bix                           print the content hash
  bix name file.bix                           print the default file name
  bix attach file.bix in.pdf [--out out.pdf]  put the file into a PDF (default: in.bix.pdf)
  bix extract in.pdf [--out dir]              take .bix files out of a PDF
  bix vcard file.bix [--out file.vcf]         export a vCard for address books
  bix sha256 paper.pdf                        print the hash to list a document under documents[]
  bix match file.bix paper.pdf                say which listed document a PDF copy is
  bix digest file.bix --salt s|--new-salt [--fields iban,vat,...|all] [--domain d] [--no-current]
                                              print the DNS digest record (default fields iban,vat,tax)
  bix digest-check domain --iban DE.. [--vat ..] [--tax ..] [--bid ..] [--reg ..] [--peppol ..]
                   [--leitweg ..] [--cid ..] [--mail ..] [--json]
                                              check single values against the domain's digest record
  bix invoice-sign invoice.xml|invoice.pdf --key file [--bix card.bix] [--format f] [--sidecar] [--out path]
                                              sign an e-invoice: an XML gets a sidecar invoice.xml.bixsig;
                                              a PDF gets the signature embedded beside its XML (with
                                              --sidecar: a file beside the PDF that also hashes the PDF)
  bix invoice-verify invoice.xml|invoice.pdf [--sig file.bixsig] [--held card.bix] [--domain d]
                     [--offline] [--json]     check an invoice signature (section 15)

A file is written as version 1.1 only if it uses a member that 1.1 adds; else as 1.0.

verify ends with 0 = signed and confirmed by the domain, 1 = invalid or malformed,
2 = signed but the key could not be looked up, 3 = unsigned. The DNS digest check
does not change these codes.

invoice-verify ends with 0 = signed and confirmed by the domain, 1 = invalid, revoked or
not matching the invoice, 2 = signed but the key could not be looked up, 3 = unsigned.
Warnings (such as an account not in the held file) do not change these codes.

digest-check ends with 0 = every value matches, 1 = a value does not match,
2 = the record could not be looked up or is malformed, 3 = no record, or a field
is not published.`

interface Args {
  rest: string[]
  opt: Record<string, string | true>
}

function args(argv: string[]): Args {
  const rest: string[] = []
  const opt: Record<string, string | true> = {}
  const flags = new Set(['offline', 'json', 'dns', 'help', 'force', 'new-salt', 'no-current', 'no-digest', 'sidecar'])
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i]
    if (!a.startsWith('--')) rest.push(a)
    else if (flags.has(a.slice(2))) opt[a.slice(2)] = true
    else if (i + 1 < argv.length) opt[a.slice(2)] = argv[++i]
    else throw new Error(`${a} needs a value`)
  }
  return { rest, opt }
}

const text = (v: string | true | undefined): string | undefined => (typeof v === 'string' ? v : undefined)
const say = (s: string): void => void process.stdout.write(s + '\n')
const warn = (s: string): void => void process.stderr.write(s + '\n')
const today = (): string => new Date().toISOString().slice(0, 10)

function listProblems(problems: Problem[]): void {
  for (const p of problems) warn(`  ${p.path} ${p.message}`)
}

/** Read a .bix, or the first .bix inside a PDF. */
async function readBix(path: string): Promise<{ file: BixFile; problems: Problem[] }> {
  const bytes = readFileSync(path)
  if (path.toLowerCase().endsWith('.pdf') || bytes.subarray(0, 5).toString('latin1') === '%PDF-') {
    const found = await extractBix(bytes)
    if (!found.length) throw new Error(`${path} carries no .bix file`)
    if (found.length > 1) warn(`${path} carries ${found.length} .bix files; reading ${found[0].name}`)
    return parse(new TextDecoder('utf-8', { fatal: true }).decode(found[0].bytes))
  }
  return parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes))
}

function writeOut(target: string | undefined, name: string, body: string | Uint8Array): string {
  const path = !target ? name : existsSync(target) && statSync(target).isDirectory() ? join(target, name) : target
  writeFileSync(path, body)
  return path
}

interface KeyFile {
  bixkey: string
  domain: string
  kid: string
  public: string
  private: string
  created: string
}

function readKey(path: string | undefined): KeyFile {
  if (!path) throw new Error('give the key file with --key')
  const k = JSON.parse(readFileSync(path, 'utf8')) as KeyFile
  if (!k || typeof k.private !== 'string' || typeof k.domain !== 'string') throw new Error(`${path} is not a BIX key file`)
  return k
}

// ---------------------------------------------------------------------------------------------
// Key lookup

const KEYS_PATH = '/.well-known/bix-keys.json'
const MAX_KEYS_BYTES = 64 * 1024

export interface Lookup {
  keys: PublishedKey[] | null
  source: 'https' | 'dns' | 'none'
  note: string
}

/**
 * The keys a domain publishes. First https://<domain>/.well-known/bix-keys.json; redirects are
 * followed only over HTTPS and only to the domain itself or a subdomain. If that yields no key
 * file, the TXT records of _bix.<domain>. BIX_TEST_ORIGIN replaces "https://<domain>" and is for
 * the tests only.
 */
export async function lookupKeys(domain: string): Promise<Lookup> {
  const test = process.env.BIX_TEST_ORIGIN
  let url = `${test ?? `https://${domain}`}${KEYS_PATH}`
  let httpsNote = ''
  try {
    for (let hop = 0; hop < 4; hop++) {
      const res = await fetch(url, { redirect: 'manual', signal: AbortSignal.timeout(8000), headers: { accept: 'application/json' } })
      if (res.status >= 300 && res.status < 400 && res.headers.get('location')) {
        const next = new URL(res.headers.get('location')!, url)
        const ok = next.protocol === 'https:' && (next.hostname === domain || next.hostname.endsWith(`.${domain}`))
        if (!ok) throw new Error(`redirect to ${next.origin} refused`)
        url = next.href
        continue
      }
      if (res.status !== 200) throw new Error(`HTTP ${res.status}`)
      const body = new Uint8Array(await res.arrayBuffer())
      if (body.length > MAX_KEYS_BYTES) throw new Error('key file too large')
      return { keys: readKeysFile(new TextDecoder().decode(body), domain), source: 'https', note: url }
    }
    throw new Error('too many redirects')
  } catch (e) {
    httpsNote = `${url}: ${(e as Error).message}`
  }
  if (!test) {
    try {
      const keys = readDnsRecords(await txtRecords(`_bix.${domain}`))
      if (keys.length) return { keys, source: 'dns', note: `_bix.${domain}` }
    } catch {
      // no record
    }
  }
  return { keys: null, source: 'none', note: httpsNote }
}

/**
 * The TXT values at a name, each with its strings joined. BIX_TEST_DNS, a JSON object of name to
 * list of values, replaces DNS; it is for the tests only. Throws with code ENOTFOUND or ENODATA
 * when there is no record.
 */
async function txtRecords(name: string): Promise<string[]> {
  const test = process.env.BIX_TEST_DNS
  if (test !== undefined) {
    const v = (JSON.parse(test) as Record<string, string[]>)[name]
    if (!v) throw Object.assign(new Error(`no record at ${name}`), { code: 'ENOTFOUND' })
    return v
  }
  return (await resolveTxt(name)).map((chunks) => chunks.join(''))
}

/** The DNS digest record of a domain (spec section 13): found, malformed, none, or not available. */
export async function lookupDigest(domain: string): Promise<DigestLookup> {
  try {
    return readDigestRecords(await txtRecords(`_bix-digest.${domain}`))
  } catch (e) {
    const code = (e as { code?: string }).code
    if (code === 'ENOTFOUND' || code === 'ENODATA') return { status: 'none' }
    return { status: 'not-available', problem: (e as Error).message }
  }
}

/** A domain as typed, in its ASCII form. */
function domainArg(d: string): string {
  const ascii = domainToASCII(d.trim().replace(/\.$/, ''))
  if (!ascii) throw new Error(`${d} is not a domain name`)
  return normalizeDomain(ascii)
}

const RESULT_WORD = { match: 'match', mismatch: 'NOT IN DNS', 'not-published': 'not published' } as const

function sayDigest(c: DigestCheck): void {
  const at = `_bix-digest.${c.domain}`
  if (c.status === 'none') return say(`  dns       no digest record at ${at}`)
  if (c.status === 'not-available') return say(`  dns       the digest record at ${at} could not be looked up (${c.problem})`)
  if (c.status === 'invalid') return say(`  dns       the digest record at ${at} is malformed: ${c.problem}`)
  for (const v of c.values) if (v.result !== 'not-published') say(`  dns       ${DIGEST_LABELS[v.tag]} ${v.value}: ${RESULT_WORD[v.result]}`)
  const unpublished = [...new Set(c.values.filter((v) => v.result === 'not-published').map((v) => DIGEST_LABELS[v.tag]))]
  if (unpublished.length) say(`  dns       not published: ${unpublished.join(', ')}`)
  if (c.current !== undefined) say(`  dns       ${c.current ? 'this is the file the domain names as current' : 'the domain names another file as current'}`)
}

// ---------------------------------------------------------------------------------------------
// Commands

async function ask(): Promise<BixPayload> {
  const rl = createInterface({ input: process.stdin, output: process.stderr })
  const q = async (label: string, fallback = ''): Promise<string> => ((await rl.question(`${label}${fallback ? ` [${fallback}]` : ''}: `)).trim() || fallback).normalize('NFC')
  try {
    warn('Leave a line empty to skip it.')
    const name = await q('Company name as registered')
    const legalForm = await q('Legal form (GmbH, e.K., ...)')
    const line1 = await q('Street and number')
    const postCode = await q('Post code')
    const city = await q('City')
    const country = (await q('Country, two letters', 'DE')).toUpperCase()
    const vatId = (await q('USt-IdNr / VAT ID')).replace(/\s/g, '').toUpperCase()
    const taxNumber = await q('Steuernummer / tax number')
    const court = await q('Register court')
    const number = await q('Register number')
    const iban = (await q('IBAN')).replace(/\s/g, '').toUpperCase()
    const bic = (await q('BIC')).replace(/\s/g, '').toUpperCase()
    const bank = await q('Bank')
    const invoiceMail = await q('Mailbox for incoming e-invoices')
    const leitwegId = await q('Leitweg-ID')
    const website = await q('Website (https://...)')
    const email = await q('General e-mail')
    const phone = await q('Phone (+49 ...)')
    const mobile = await q('Mobile phone (+49 ...)')
    const termsDays = await q('Payment term in days')
    const skonto = await q('Early-payment discount: percent and days, such as 2 10')
    const domain = (await q('Your domain for signing (firma.de)')).toLowerCase()
    const some = <T extends object>(o: T): T | undefined => {
      const kept = Object.fromEntries(Object.entries(o).filter(([, v]) => v !== '' && v !== undefined))
      return Object.keys(kept).length ? (kept as T) : undefined
    }
    const payload: BixPayload = {
      meta: { issued: today(), revision: 1 },
      entity: {
        name,
        ...some({ legalForm }),
        address: { line1, ...some({ postCode }), city, country },
        ...some({ vatId, taxNumber }),
        ...(number ? { register: { ...some({ court }), number } } : {}),
      },
    }
    const receive = some({ email: invoiceMail, leitwegId })
    if (receive) payload.einvoice = { receive }
    const payment: NonNullable<BixPayload['payment']> = {}
    if (iban) payment.accounts = [{ iban, ...some({ bic, bank }), holder: name, default: true }]
    if (/^\d+$/.test(termsDays)) payment.termsDays = +termsDays
    const sk = /^(\d+(?:[.,]\d{1,2})?)\s*%?\s+(\d+)$/.exec(skonto)
    if (sk) payment.discounts = [{ percent: sk[1].replace(',', '.'), days: +sk[2] }]
    else if (skonto) warn(`  "${skonto}" is not "percent days"; no discount written.`)
    if (Object.keys(payment).length) payload.payment = payment
    const channels: BixPayload['channels'] = some({ website, email, phone }) ?? {}
    if (mobile && phone) channels.phones = [{ value: mobile, label: 'mobile' }]
    else if (mobile) channels.phone = mobile
    if (Object.keys(channels).length) payload.channels = channels
    if (domain) payload.trust = { domain }
    return payload
  } finally {
    rl.close()
  }
}

function payloadFrom(path: string): BixPayload {
  const o = JSON.parse(readFileSync(path, 'utf8').replace(/^﻿/, '')) as BixFile | BixPayload
  return 'payload' in o && 'bix' in o ? o.payload : (o as BixPayload)
}

async function cmdNew(a: Args): Promise<number> {
  const from = text(a.opt.from)
  const payload = from ? payloadFrom(from) : await ask()
  const file: BixFile = { bix: versionFor(payload), payload }
  const problems = validate(file)
  if (problems.length) {
    warn('Not written. The data has problems:')
    listProblems(problems)
    return 1
  }
  say(writeOut(text(a.opt.out), fileName(payload), serialize(file)))
  return 0
}

async function cmdRevise(a: Args): Promise<number> {
  const from = text(a.opt.from)
  if (!a.rest[0] || !from) throw new Error('usage: bix revise old.bix --from draft.json')
  const old = (await readBix(a.rest[0])).file
  const draft = payloadFrom(from)
  const payload: BixPayload = { ...draft, meta: { ...draft.meta, issued: today(), revision: old.payload.meta.revision + 1, supersedes: payloadHash(old.payload) } }
  const file: BixFile = { bix: versionFor(payload), payload }
  const problems = validate(file)
  if (problems.length) {
    warn('Not written. The data has problems:')
    listProblems(problems)
    return 1
  }
  say(writeOut(text(a.opt.out), fileName(payload), serialize(file)))
  return 0
}

function cmdKeygen(a: Args): number {
  const domain = text(a.opt.domain)?.toLowerCase()
  if (!domain) throw new Error('usage: bix keygen --domain firma.de')
  const path = text(a.opt.out) ?? `${domain}.bixkey`
  if (existsSync(path) && !a.opt.force) throw new Error(`${path} exists. A new key does not replace an old one: publish both, or pass --force.`)
  const k = newKey()
  const body: KeyFile = { bixkey: '1.0', domain, kid: k.kid, public: k.public, private: k.private, created: today() }
  writeFileSync(path, JSON.stringify(body, null, 2) + '\n', { mode: 0o600 })
  chmodSync(path, 0o600)
  say(path)
  warn(`Key ${k.kid} for ${domain}. Keep this file secret and backed up.`)
  warn(`Next: bix keys --key ${path}   and publish the output at https://${domain}/.well-known/bix-keys.json`)
  return 0
}

function cmdKeys(a: Args): number {
  const k = readKey(text(a.opt.key))
  if (a.opt.dns) {
    say(`_bix.${k.domain}. IN TXT "${dnsRecord(k.public)}"`)
    return 0
  }
  const add = text(a.opt.add)
  const older = add ? readKeysFile(readFileSync(add, 'utf8'), k.domain).filter((x) => x.kid !== k.kid) : []
  const until = text(a.opt.until)
  const mine: PublishedKey = { kid: k.kid, alg: 'Ed25519', key: k.public, from: k.created, ...(until ? { until } : {}) }
  const out = JSON.stringify(keysFile(k.domain, [...older, mine]), null, 2) + '\n'
  if (text(a.opt.out)) say(writeOut(text(a.opt.out), 'bix-keys.json', out))
  else process.stdout.write(out)
  return 0
}

async function cmdSign(a: Args): Promise<number> {
  if (!a.rest[0]) throw new Error('usage: bix sign file.bix --key file')
  const k = readKey(text(a.opt.key))
  if (a.rest[0].toLowerCase().endsWith('.pdf')) throw new Error('sign the .bix, then attach it to the PDF')
  const { file, problems } = await readBix(a.rest[0])
  if (problems.length) {
    warn('Not signed. The file has problems:')
    listProblems(problems)
    return 1
  }
  const signed = sign(file, { domain: k.domain, privateKey: k.private, at: timestamp(new Date()) })
  say(writeOut(text(a.opt.out), a.rest[0], serialize(signed)))
  return 0
}

const RESULT_TEXT = {
  confirmed: 'VALID, DOMAIN CONFIRMED',
  unknown: 'VALID, KEY UNKNOWN',
  unsigned: 'UNSIGNED',
  invalid: 'INVALID',
} as const

const REASON_TEXT = {
  'key-published': 'the domain publishes this key',
  'keys-not-available': 'the keys of the domain could not be looked up',
  'signature-broken': 'the signature does not fit the content',
  'key-not-published': 'the domain publishes keys, but not this one',
  'key-revoked': 'the domain has revoked this key',
  'key-expired': 'the key is past its end date',
  'key-not-yet-valid': 'the signature is older than the key',
} as const

async function cmdVerify(a: Args): Promise<number> {
  if (!a.rest[0]) throw new Error('usage: bix verify file.bix')
  const { file, problems } = await readBix(a.rest[0])
  if (problems.length) {
    if (a.opt.json) say(JSON.stringify({ result: 'invalid', problems }, null, 2))
    else {
      say('INVALID -- the file is malformed:')
      listProblems(problems)
    }
    return 1
  }
  const published: Record<string, PublishedKey[] | null> = {}
  const notes: string[] = []
  if (!a.opt.offline)
    for (const d of new Set((file.signatures ?? []).map((s) => s.domain))) {
      const l = await lookupKeys(d)
      published[d] = l.keys
      notes.push(l.keys ? `keys of ${d} from ${l.source}: ${l.note}` : `no keys found for ${d} (${l.note})`)
    }
  const day = text(a.opt.today) ?? today()
  const v = verify(file, published, day)
  const held = text(a.opt.held)
  const heldFile = held ? (await readBix(held)).file : undefined
  const known = text(a.opt.domain) ? domainArg(text(a.opt.domain)!) : undefined
  // The DNS digest check (spec section 13.5): the domain the receiver knows, else a domain that
  // signed the held file, else a confirmed signer, else any signer, else trust.domain of the file.
  let digest: DigestCheck | undefined
  if (!a.opt.offline && !a.opt['no-digest']) {
    const domain =
      known ??
      heldFile?.signatures?.[0]?.domain ??
      v.signatures.find((s) => s.result === 'confirmed')?.domain ??
      v.signatures[0]?.domain ??
      file.payload.trust?.domain
    if (domain) digest = checkDigest(domain, await lookupDigest(domain), digestValuesOf(file.payload), v.hash)
  }
  const warnings = [
    ...v.warnings,
    ...(digest ? digestWarnings(digest) : []),
    ...(heldFile ? compare(heldOf(heldFile, { digestDomain: known }), file, v, digest) : []),
  ]
  const summary = digest ? digestSummary(digest) : null
  if (a.opt.json) say(JSON.stringify({ ...v, warnings, ...(digest ? { digest } : {}), name: fileName(file.payload) }, null, 2))
  else {
    // The first line names the IBAN when the record confirms it, else what it confirms; the dns lines give each value.
    const head = !summary || v.result === 'invalid' ? '' : digest!.values.some((x) => x.tag === 'iban') ? `IBAN CONFIRMED BY DNS OF ${digest!.domain}` : `${summary.replace(/ confirmed by DNS of .*$/, '').toUpperCase()} CONFIRMED BY DNS OF ${digest!.domain}`
    say(`${RESULT_TEXT[v.result]}${head ? `, ${head}` : ''}`)
    say(`  company   ${file.payload.entity.name}`)
    say(`  revision  ${file.payload.meta.revision}, issued ${file.payload.meta.issued}`)
    say(`  hash      ${v.hash}`)
    for (const s of v.signatures) say(`  signature ${s.domain} (key ${s.kid}): ${s.result} -- ${REASON_TEXT[s.reason]}`)
    for (const d of file.payload.documents ?? [])
      say(`  document  ${[d.type, d.issuer, d.number, d.validUntil && `valid until ${d.validUntil}`].filter(Boolean).join(', ')}${d.hash ? ` (hash ${d.hash.slice(0, 8)})` : ''}`)
    if (digest) sayDigest(digest)
    for (const n of notes) say(`  note      ${n}`)
    for (const w of warnings) say(`  WARNING   ${w.text}`)
    const expected = fileName(file.payload)
    if (!a.rest[0].toLowerCase().endsWith('.pdf') && basename(a.rest[0]) !== expected) say(`  note      the default name of this file is ${expected}`)
  }
  return { confirmed: 0, invalid: 1, unknown: 2, unsigned: 3 }[v.result]
}

async function cmdAttach(a: Args): Promise<number> {
  const [bixPath, pdfPath] = a.rest
  if (!bixPath || !pdfPath) throw new Error('usage: bix attach file.bix in.pdf [--out out.pdf]')
  const { file, problems } = await readBix(bixPath)
  if (problems.length) {
    warn('Not attached. The file has problems:')
    listProblems(problems)
    return 1
  }
  const out = await attachBix(readFileSync(pdfPath), readFileSync(bixPath), fileName(file.payload), new Date())
  say(writeOut(text(a.opt.out), pdfPath.replace(/(\.pdf)?$/i, '.bix.pdf'), out))
  return 0
}

async function cmdExtract(a: Args): Promise<number> {
  if (!a.rest[0]) throw new Error('usage: bix extract in.pdf [--out dir]')
  const found = await extractBix(readFileSync(a.rest[0]))
  if (!found.length) {
    warn('The PDF carries no .bix file.')
    return 1
  }
  for (const f of found) say(writeOut(text(a.opt.out), basename(f.name), f.bytes))
  return 0
}

async function cmdMatch(a: Args): Promise<number> {
  const [bixPath, paper] = a.rest
  if (!bixPath || !paper) throw new Error('usage: bix match file.bix paper.pdf')
  const { file, problems } = await readBix(bixPath)
  if (problems.length) {
    warn('The file has problems:')
    listProblems(problems)
    return 1
  }
  const found = matchDocument(file.payload, readFileSync(paper))
  if (!found.length) {
    say(`NO MATCH -- no document in ${basename(bixPath)} has the hash ${sha256Hex(readFileSync(paper))}`)
    return 1
  }
  for (const d of found) say(`MATCH -- ${[d.type, d.issuer, d.number, d.validUntil && `valid until ${d.validUntil}`].filter(Boolean).join(', ')}`)
  say('  The file lists this paper. It does not prove that the issuer made it: check the paper with the issuer.')
  return 0
}

function digestFields(v: string | true | undefined): DigestTag[] {
  if (v === undefined) return ['iban', 'vat', 'tax']
  if (v === 'all') return [...DIGEST_TAGS]
  if (v === true) throw new Error('--fields needs a value, such as iban,vat')
  const out = v.split(',').map((x) => x.trim())
  for (const t of out) if (!(DIGEST_TAGS as readonly string[]).includes(t)) throw new Error(`unknown field ${t}; known: ${DIGEST_TAGS.join(', ')}`)
  return out as DigestTag[]
}

async function cmdDigest(a: Args): Promise<number> {
  if (!a.rest[0]) throw new Error('usage: bix digest file.bix --salt s|--new-salt [--fields iban,vat,...]')
  const { file, problems } = await readBix(a.rest[0])
  if (problems.length) {
    warn('No record. The file has problems:')
    listProblems(problems)
    return 1
  }
  const salt = a.opt['new-salt'] ? newDigestSalt() : text(a.opt.salt)
  if (!salt) throw new Error('give the salt of your current record with --salt, or make a new one with --new-salt')
  const d = text(a.opt.domain) ?? file.payload.trust?.domain ?? file.signatures?.[0]?.domain
  if (!d) throw new Error('give the domain with --domain; the file names none in trust.domain')
  const domain = domainArg(d)
  const fields = digestFields(a.opt.fields)
  const record = digestRecord(file.payload, { domain, salt, fields, current: !a.opt['no-current'] })
  say(`_bix-digest.${domain}. IN TXT ${txtStrings(record)}`)
  const values = digestValuesOf(file.payload)
  const missing = fields.filter((t) => !values[t])
  if (missing.length && a.opt.fields !== 'all') warn(`The file has no value for: ${missing.join(', ')}. Left out.`)
  if (fields.includes('iban') && values.iban && !file.payload.entity.register) warn('The file has no register entry. If an account is a private account, it is personal data: publish iban only for business accounts (specification, section 9), or leave it out with --fields.')
  if (a.opt['new-salt']) warn('A new salt. Keep it (s=...) if you want to update the record later with --salt; a new salt is allowed any time.')
  return 0
}

async function cmdDigestCheck(a: Args): Promise<number> {
  if (!a.rest[0]) throw new Error('usage: bix digest-check domain --iban DE... [--vat ...]')
  const domain = domainArg(a.rest[0])
  const values: Partial<Record<DigestTag, string[]>> = {}
  for (const tag of DIGEST_TAGS) {
    const raw = text(a.opt[tag])
    if (raw === undefined) continue
    const list = raw.split(',').map((x) => x.trim()).filter(Boolean)
    values[tag] = list.map((x) => {
      const n = normalizeDigestValue(tag, x)
      if (n === null) throw new Error(`"${x}" is not a ${DIGEST_LABELS[tag]} that can be checked${tag === 'iban' ? ' (check digits?)' : ''}`)
      return n
    })
  }
  if (!Object.keys(values).length) throw new Error(`give at least one value: ${DIGEST_TAGS.map((t) => `--${t}`).join(', ')}`)
  const c = checkDigest(domain, await lookupDigest(domain), values)
  const warnings = digestWarnings(c)
  if (a.opt.json) say(JSON.stringify({ ...c, warnings }, null, 2))
  else {
    const summary = digestSummary(c)
    const allMatch = c.status === 'found' && c.values.every((v) => v.result === 'match')
    say(c.status !== 'found' ? 'NOT CHECKED' : allMatch ? `MATCH -- ${summary}` : c.values.some((v) => v.result === 'mismatch') ? 'NO MATCH' : 'PARTLY NOT PUBLISHED')
    sayDigest(c)
    for (const w of warnings) say(`  WARNING   ${w.text}`)
    if (allMatch) say(`  This says only that whoever controls the DNS of ${domain} publishes these values. Make sure ${domain} is your partner's domain.`)
  }
  if (c.status === 'not-available' || c.status === 'invalid') return 2
  if (c.status === 'none') return 3
  if (c.values.some((v) => v.result === 'mismatch')) return 1
  return c.values.some((v) => v.result === 'not-published') ? 3 : 0
}

// ---------------------------------------------------------------------------------------------
// Invoice signatures (section 15)

const isPdf = (path: string, bytes: Uint8Array): boolean => path.toLowerCase().endsWith('.pdf') || Buffer.from(bytes.subarray(0, 5)).toString('latin1') === '%PDF-'

async function cmdInvoiceSign(a: Args): Promise<number> {
  const path = a.rest[0]
  if (!path) throw new Error('usage: bix invoice-sign invoice.xml|invoice.pdf --key file [--bix card.bix]')
  const k = readKey(text(a.opt.key))
  const bytes = new Uint8Array(readFileSync(path))
  const card = text(a.opt.bix) ? (await readBix(text(a.opt.bix)!)).file : undefined
  const opts = { format: text(a.opt.format), bix: card ? payloadHash(card.payload) : undefined }
  const by = { domain: k.domain, privateKey: k.private, at: timestamp(new Date()) }
  if (!isPdf(path, bytes)) {
    const sig = signInvoice(invoiceStatement(bytes, opts), by)
    say(writeOut(text(a.opt.out), invoiceSigName(basename(path)), serializeInvoiceSig(sig)))
    return 0
  }
  const parts = await invoiceParts(bytes)
  if (!parts.xml) throw new Error(`${path} carries no e-invoice XML (factur-x.xml, zugferd-invoice.xml or xrechnung.xml)`)
  const xml = parts.xml.bytes
  if (a.opt.sidecar) {
    const sig = signInvoice(invoiceStatement(xml, { ...opts, pdf: bytes }), by)
    say(writeOut(text(a.opt.out), invoiceSigName(basename(path)), serializeInvoiceSig(sig)))
    return 0
  }
  if (parts.sig) throw new Error(`${path} already carries ${parts.sig.name}; sign the PDF before the signature is embedded, once`)
  const sig = signInvoice(invoiceStatement(xml, opts), by)
  const out = await attachInvoiceSignature(bytes, new TextEncoder().encode(serializeInvoiceSig(sig)), invoiceSigName(parts.xml.name), new Date())
  say(writeOut(text(a.opt.out), path.replace(/(\.pdf)?$/i, '.signed.pdf'), out))
  return 0
}

const INVOICE_TEXT: Record<InvoiceResult, string> = {
  confirmed: 'INVOICE SIGNED, DOMAIN CONFIRMED',
  'unknown-key': 'INVOICE SIGNED, KEY UNKNOWN',
  mismatch: 'SIGNATURE DOES NOT MATCH THE INVOICE',
  revoked: 'SIGNED WITH A REVOKED KEY',
  invalid: 'INVALID SIGNATURE',
  unsigned: 'INVOICE UNSIGNED',
}

async function cmdInvoiceVerify(a: Args): Promise<number> {
  const path = a.rest[0]
  if (!path) throw new Error('usage: bix invoice-verify invoice.xml|invoice.pdf [--sig file.bixsig]')
  const bytes = new Uint8Array(readFileSync(path))
  let xml: Uint8Array = bytes
  let sigText: string | undefined
  let pdf: Uint8Array | undefined
  const sidecar = text(a.opt.sig) ?? (existsSync(invoiceSigName(path)) ? invoiceSigName(path) : undefined)
  if (isPdf(path, bytes)) {
    const parts = await invoiceParts(bytes)
    if (!parts.xml) throw new Error(`${path} carries no e-invoice XML`)
    xml = parts.xml.bytes
    if (sidecar) {
      sigText = readFileSync(sidecar, 'utf8')
      pdf = bytes
    } else if (parts.sig) sigText = new TextDecoder('utf-8', { fatal: true }).decode(parts.sig.bytes)
  } else if (sidecar) sigText = readFileSync(sidecar, 'utf8')
  let sig: InvoiceSigFile | undefined
  if (sigText !== undefined) {
    const parsed = parseInvoiceSig(sigText)
    sig = parsed.file
    if (parsed.problems.length) {
      warn('The signature file is malformed:')
      listProblems(parsed.problems)
    }
  }
  const published: Record<string, PublishedKey[] | null> = {}
  const notes: string[] = []
  if (!a.opt.offline && sig && Array.isArray(sig.signatures))
    for (const d of new Set(sig.signatures.map((s) => s?.domain).filter((x): x is string => typeof x === 'string'))) {
      const l = await lookupKeys(d)
      published[d] = l.keys
      notes.push(l.keys ? `keys of ${d} from ${l.source}: ${l.note}` : `no keys found for ${d} (${l.note})`)
    }
  const held = text(a.opt.held) ? heldOf((await readBix(text(a.opt.held)!)).file) : undefined
  const knownDomain = text(a.opt.domain) ? domainArg(text(a.opt.domain)!) : undefined
  const v = verifyInvoice(sig, xml, { published, today: text(a.opt.today) ?? today(), pdf, held, knownDomain })
  if (a.opt.json) say(JSON.stringify(v, null, 2))
  else {
    say(`${INVOICE_TEXT[v.result]}${v.reason && v.result !== 'confirmed' ? ` (${v.reason})` : ''}`)
    const i = v.invoice
    if (i) {
      say(`  invoice   ${i.number ?? '?'} of ${i.issued ?? '?'}, from ${i.seller.name ?? '?'}${i.seller.vatId ? ` (${i.seller.vatId})` : ''}`)
      say(`  pay       ${i.amount ?? '?'} ${i.currency ?? ''} to ${i.accounts.join(', ') || 'no account given'} -- pay from these XML values, not from the PDF text`)
    } else say('  invoice   the XML could not be read')
    for (const s of v.signatures) say(`  signature ${s.domain} (key ${s.kid}): ${s.result} -- ${REASON_TEXT[s.reason]}`)
    if (v.differs.length) say(`  differs   the signature says other values than the XML: ${v.differs.join(', ')}`)
    for (const n of notes) say(`  note      ${n}`)
    for (const w of v.warnings) say(`  WARNING   ${w.text}`)
  }
  return { confirmed: 0, 'unknown-key': 2, unsigned: 3, mismatch: 1, revoked: 1, invalid: 1 }[v.result]
}

export async function main(argv: string[]): Promise<number> {
  try {
    const [cmd, ...more] = argv
    const a = args(more)
    if (!cmd || cmd === 'help' || cmd === '--help' || a.opt.help) {
      say(HELP)
      return 0
    }
    if (cmd === 'new') return await cmdNew(a)
    if (cmd === 'revise') return await cmdRevise(a)
    if (cmd === 'keygen') return cmdKeygen(a)
    if (cmd === 'keys') return cmdKeys(a)
    if (cmd === 'sign') return await cmdSign(a)
    if (cmd === 'verify') return await cmdVerify(a)
    if (cmd === 'attach') return await cmdAttach(a)
    if (cmd === 'extract') return await cmdExtract(a)
    if (cmd === 'sha256') {
      if (!a.rest[0]) throw new Error('usage: bix sha256 paper.pdf')
      say(sha256Hex(readFileSync(a.rest[0])))
      return 0
    }
    if (cmd === 'match') return await cmdMatch(a)
    if (cmd === 'digest') return await cmdDigest(a)
    if (cmd === 'digest-check') return await cmdDigestCheck(a)
    if (cmd === 'invoice-sign') return await cmdInvoiceSign(a)
    if (cmd === 'invoice-verify') return await cmdInvoiceVerify(a)
    if (cmd === 'hash' || cmd === 'name' || cmd === 'vcard') {
      if (!a.rest[0]) throw new Error(`usage: bix ${cmd} file.bix`)
      const { file } = await readBix(a.rest[0])
      if (cmd === 'hash') say(payloadHash(file.payload))
      else if (cmd === 'name') say(fileName(file.payload))
      else if (text(a.opt.out)) say(writeOut(text(a.opt.out), fileName(file.payload).replace(/\.bix$/, '.vcf'), vcard(file.payload)))
      else process.stdout.write(vcard(file.payload))
      return 0
    }
    warn(`Unknown command "${cmd}".\n\n${HELP}`)
    return 1
  } catch (e) {
    warn(`bix: ${(e as Error).message}`)
    return 1
  }
}
