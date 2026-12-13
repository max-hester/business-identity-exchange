// The invoice signature of spec 1.1 draft 4, section 15: a detached signature by a domain's key over
// one e-invoice. It binds the exact bytes of the EN 16931 XML (XRechnung UBL or CII, or the XML inside
// a ZUGFeRD or Factur-X PDF) to the domain, and repeats in clear what a receiver is about to pay: the
// payment accounts (BT-84) and the amount due (BT-115). It never changes the XML.
//
// Pure code like bix.ts: no files, no network. The XML reader below is small on purpose: it reads the
// handful of business terms the statement repeats, refuses a DOCTYPE, and expands no entity other
// than the five of XML and character references.

import { ed25519 } from '@noble/curves/ed25519.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { b64u, canonical, hex, judgeSignature, keyId, unb64u, type BixHeld, type BixSignature, type Problem, type PublishedKey, type SignatureVerdict } from './bix.ts'

const utf8 = new TextEncoder()

/** Starts the signed message of an invoice signature, so it never verifies as a file signature (section 5.2) or a log entry. */
export const INVOICE_SIGN_PREFIX = 'BIX1-invoice\n'
export const INVOICE_SIG_VERSION = '1.1'
export const INVOICE_SIG_EXTENSION = '.bixsig'
/** Provisional, like the media type of the file (section 1). */
export const INVOICE_SIG_MEDIA_TYPE = 'application/vnd.taktwert.bixsig+json'
/** The names under which ZUGFeRD, Factur-X and XRechnung-in-PDF carry the XML. */
export const INVOICE_XML_NAMES = ['factur-x.xml', 'zugferd-invoice.xml', 'xrechnung.xml'] as const

const NS = {
  ublInvoice: 'urn:oasis:names:specification:ubl:schema:xsd:Invoice-2',
  ublCreditNote: 'urn:oasis:names:specification:ubl:schema:xsd:CreditNote-2',
  cac: 'urn:oasis:names:specification:ubl:schema:xsd:CommonAggregateComponents-2',
  cbc: 'urn:oasis:names:specification:ubl:schema:xsd:CommonBasicComponents-2',
  rsm: 'urn:un:unece:uncefact:data:standard:CrossIndustryInvoice:100',
  ram: 'urn:un:unece:uncefact:data:standard:ReusableAggregateBusinessInformationEntity:100',
  udt: 'urn:un:unece:uncefact:data:standard:UnqualifiedDataType:100',
} as const

// ---------------------------------------------------------------------------------------------
// Types

export interface InvoiceSeller {
  /** BT-27 Seller name. */
  name: string
  /** BT-31 Seller VAT identifier. */
  vatId?: string
  /** BT-32 Seller tax registration identifier. */
  taxNumber?: string
  /** BT-30 Seller legal registration identifier. */
  legalId?: string
}

/** What is signed: section 15.2. */
export interface InvoiceStatement {
  /** SHA-256 of the exact XML bytes, 64 lower-case hex digits. */
  xml: string
  /** SHA-256 of the PDF as sent. Only in a signature that travels outside the PDF. */
  pdf?: string
  /** The format, as in einvoice.receive.formats (section 3.3). */
  format?: string
  /** BT-1 Invoice number. */
  number: string
  /** BT-2 Invoice issue date, YYYY-MM-DD. */
  issued: string
  seller: InvoiceSeller
  /** BT-84 Payment account identifiers, upper case, only A-Z and 0-9, sorted. Absent when the invoice has none. */
  accounts?: string[]
  /** BT-115 Amount due for payment with two decimals, and BT-5 Invoice currency code. */
  due: { amount: string; currency: string }
  /** The content hash (section 2.2) of the seller's BIX file this invoice goes with. */
  bix?: string
}

export interface InvoiceSigFile {
  bixsig: string
  invoice: InvoiceStatement
  signatures: BixSignature[]
}

/** The business terms the statement repeats, as read from the XML. */
export interface InvoiceValues {
  syntax: 'ubl' | 'cii'
  number?: string
  issued?: string
  currency?: string
  amount?: string
  accounts: string[]
  seller: { name?: string; vatId?: string; taxNumber?: string; legalId?: string }
}

// ---------------------------------------------------------------------------------------------
// A small XML reader: elements, attributes, namespaces, text. Enough for EN 16931 syntaxes.

export interface XmlElement {
  ns: string
  local: string
  attrs: Record<string, string>
  children: XmlElement[]
  text: string
}

const ENTITIES: Record<string, string> = { lt: '<', gt: '>', amp: '&', quot: '"', apos: "'" }
function decodeEntities(s: string): string {
  return s.replace(/&(#x[0-9A-Fa-f]+|#[0-9]+|[a-z]+);/g, (all, e: string) => {
    if (e[0] === '#') return String.fromCodePoint(e[1] === 'x' ? parseInt(e.slice(2), 16) : parseInt(e.slice(1), 10))
    if (e in ENTITIES) return ENTITIES[e]
    throw new Error(`unknown entity ${all}`)
  })
}

/** Parse XML bytes (UTF-8). Throws on a DOCTYPE, on unbalanced tags and on unknown prefixes. */
export function parseXml(bytes: Uint8Array): XmlElement {
  let s = new TextDecoder('utf-8', { fatal: true }).decode(bytes)
  if (s.charCodeAt(0) === 0xfeff) s = s.slice(1)
  if (/<!DOCTYPE/i.test(s)) throw new Error('a DOCTYPE is not allowed in an invoice')
  const stack: { el: XmlElement; scope: Record<string, string> }[] = []
  let rootEl: XmlElement | null = null
  let i = 0
  const nameOf = (q: string, scope: Record<string, string>, attr: boolean): { ns: string; local: string } => {
    const c = q.indexOf(':')
    if (c < 0) return { ns: attr ? '' : (scope[''] ?? ''), local: q }
    const prefix = q.slice(0, c)
    if (prefix === 'xml') return { ns: 'http://www.w3.org/XML/1998/namespace', local: q.slice(c + 1) }
    if (!(prefix in scope)) throw new Error(`unknown namespace prefix ${prefix}`)
    return { ns: scope[prefix], local: q.slice(c + 1) }
  }
  while (i < s.length) {
    const lt = s.indexOf('<', i)
    const textPart = lt < 0 ? s.slice(i) : s.slice(i, lt)
    if (textPart) {
      if (stack.length) stack[stack.length - 1].el.text += decodeEntities(textPart)
      else if (textPart.trim()) throw new Error('text outside the root element')
    }
    if (lt < 0) break
    if (s.startsWith('<?', lt)) {
      const end = s.indexOf('?>', lt)
      if (end < 0) throw new Error('unclosed processing instruction')
      i = end + 2
    } else if (s.startsWith('<!--', lt)) {
      const end = s.indexOf('-->', lt)
      if (end < 0) throw new Error('unclosed comment')
      i = end + 3
    } else if (s.startsWith('<![CDATA[', lt)) {
      const end = s.indexOf(']]>', lt)
      if (end < 0 || !stack.length) throw new Error('misplaced CDATA')
      stack[stack.length - 1].el.text += s.slice(lt + 9, end)
      i = end + 3
    } else if (s[lt + 1] === '/') {
      const end = s.indexOf('>', lt)
      const q = s.slice(lt + 2, end).trim()
      const top = stack.pop()
      if (!top) throw new Error(`unexpected </${q}>`)
      const n = nameOf(q, top.scope, false)
      if (n.ns !== top.el.ns || n.local !== top.el.local) throw new Error(`</${q}> closes another element`)
      i = end + 1
    } else {
      const m = /^<([A-Za-z_][\w.:-]*)((?:\s+[A-Za-z_][\w.:-]*\s*=\s*(?:"[^"]*"|'[^']*'))*)\s*(\/?)>/.exec(s.slice(lt))
      if (!m) throw new Error(`malformed tag at ${lt}`)
      const raw: [string, string][] = []
      for (const a of m[2].matchAll(/([A-Za-z_][\w.:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)')/g)) raw.push([a[1], decodeEntities(a[2] ?? a[3])])
      const scope = { ...(stack.length ? stack[stack.length - 1].scope : {}) }
      for (const [k, v] of raw) {
        if (k === 'xmlns') scope[''] = v
        else if (k.startsWith('xmlns:')) scope[k.slice(6)] = v
      }
      const n = nameOf(m[1], scope, false)
      const attrs: Record<string, string> = {}
      for (const [k, v] of raw) if (k !== 'xmlns' && !k.startsWith('xmlns:')) attrs[nameOf(k, scope, true).local] = v
      const el: XmlElement = { ...n, attrs, children: [], text: '' }
      if (stack.length) stack[stack.length - 1].el.children.push(el)
      else if (rootEl) throw new Error('a second root element')
      else rootEl = el
      if (!m[3]) stack.push({ el, scope })
      i = lt + m[0].length
    }
  }
  if (stack.length || !rootEl) throw new Error('the XML is not complete')
  return rootEl
}

const kids = (el: XmlElement | undefined, ns: string, local: string): XmlElement[] => (el ? el.children.filter((c) => c.ns === ns && c.local === local) : [])
/** Every element at the end of the path, below el. */
function at(el: XmlElement | undefined, path: [string, string][]): XmlElement[] {
  let level = el ? [el] : []
  for (const [ns, local] of path) level = level.flatMap((e) => kids(e, ns, local))
  return level
}
const textOf = (e: XmlElement | undefined): string | undefined => {
  const t = e?.text.replace(/\s+/g, ' ').trim()
  return t ? t : undefined
}

/** A BT-84 value as the statement holds it: upper case, only A-Z and 0-9 (as the digest tag iban, section 13.3). */
export const normalizeAccount = (s: string): string => s.toUpperCase().replace(/[^A-Z0-9]/g, '')

/** The amount with exactly two decimals, as the statement holds it, or null if it is not an EN 16931 amount. */
export function normalizeAmount(s: string): string | null {
  const m = /^\s*([+-]?)([0-9]+)(?:\.([0-9]{0,2}))?\s*$/.exec(s)
  if (!m) return null
  const whole = m[2].replace(/^0+(?=[0-9])/, '')
  const frac = (m[3] ?? '').padEnd(2, '0')
  const zero = /^0+$/.test(whole + frac)
  return `${m[1] === '-' && !zero ? '-' : ''}${whole}.${frac}`
}

/**
 * The business terms of section 15.2 from an EN 16931 invoice in UBL (Invoice or CreditNote) or CII.
 * Throws if the XML cannot be read or is neither.
 */
export function invoiceValues(xml: Uint8Array): InvoiceValues {
  const r = parseXml(xml)
  const { cac, cbc, ram, rsm, udt } = NS
  if ((r.ns === NS.ublInvoice && r.local === 'Invoice') || (r.ns === NS.ublCreditNote && r.local === 'CreditNote')) {
    const party = at(r, [[cac, 'AccountingSupplierParty'], [cac, 'Party']])[0]
    const schemes = kids(party, cac, 'PartyTaxScheme')
    const scheme = (vat: boolean): string | undefined => textOf(kids(schemes.find((x) => (textOf(at(x, [[cac, 'TaxScheme'], [cbc, 'ID']])[0]) === 'VAT') === vat), cbc, 'CompanyID')[0])
    return {
      syntax: 'ubl',
      number: textOf(kids(r, cbc, 'ID')[0]),
      issued: textOf(kids(r, cbc, 'IssueDate')[0]),
      currency: textOf(kids(r, cbc, 'DocumentCurrencyCode')[0]),
      amount: textOf(at(r, [[cac, 'LegalMonetaryTotal'], [cbc, 'PayableAmount']])[0]),
      accounts: at(r, [[cac, 'PaymentMeans'], [cac, 'PayeeFinancialAccount'], [cbc, 'ID']]).map(textOf).filter((x): x is string => !!x),
      seller: {
        name: textOf(at(party, [[cac, 'PartyLegalEntity'], [cbc, 'RegistrationName']])[0]),
        vatId: scheme(true),
        taxNumber: scheme(false),
        legalId: textOf(at(party, [[cac, 'PartyLegalEntity'], [cbc, 'CompanyID']])[0]),
      },
    }
  }
  if (r.ns === rsm && r.local === 'CrossIndustryInvoice') {
    const doc = kids(r, rsm, 'ExchangedDocument')[0]
    const tx = kids(r, rsm, 'SupplyChainTradeTransaction')[0]
    const settlement = kids(tx, ram, 'ApplicableHeaderTradeSettlement')[0]
    const seller = at(tx, [[ram, 'ApplicableHeaderTradeAgreement'], [ram, 'SellerTradeParty']])[0]
    const reg = (scheme: string): string | undefined => textOf(at(seller, [[ram, 'SpecifiedTaxRegistration'], [ram, 'ID']]).find((x) => x.attrs.schemeID === scheme))
    const date = at(doc, [[ram, 'IssueDateTime'], [udt, 'DateTimeString']])[0]
    const d = textOf(date)
    const means = at(settlement, [[ram, 'SpecifiedTradeSettlementPaymentMeans'], [ram, 'PayeePartyCreditorFinancialAccount']])
    return {
      syntax: 'cii',
      number: textOf(kids(doc, ram, 'ID')[0]),
      issued: d && date.attrs.format === '102' && /^\d{8}$/.test(d) ? `${d.slice(0, 4)}-${d.slice(4, 6)}-${d.slice(6)}` : d,
      currency: textOf(kids(settlement, ram, 'InvoiceCurrencyCode')[0]),
      amount: textOf(at(settlement, [[ram, 'SpecifiedTradeSettlementHeaderMonetarySummation'], [ram, 'DuePayableAmount']])[0]),
      accounts: means.map((m) => textOf(kids(m, ram, 'IBANID')[0]) ?? textOf(kids(m, ram, 'ProprietaryID')[0])).filter((x): x is string => !!x),
      seller: { name: textOf(kids(seller, ram, 'Name')[0]), vatId: reg('VA'), taxNumber: reg('FC'), legalId: textOf(at(seller, [[ram, 'SpecifiedLegalOrganization'], [ram, 'ID']])[0]) },
    }
  }
  throw new Error('neither a UBL Invoice or CreditNote nor a CII CrossIndustryInvoice')
}

// ---------------------------------------------------------------------------------------------
// Making and signing a statement

/** The statement for an invoice. `pdf` only for a signature that travels outside the PDF. */
export function invoiceStatement(xml: Uint8Array, opts: { pdf?: Uint8Array; format?: string; bix?: string } = {}): InvoiceStatement {
  const v = invoiceValues(xml)
  const missing = (['number', 'issued', 'currency', 'amount'] as const).filter((k) => !v[k])
  if (!v.seller.name) missing.push('seller name' as never)
  if (missing.length) throw new Error(`the invoice has no ${missing.join(', ')}`)
  const amount = normalizeAmount(v.amount!)
  if (amount === null) throw new Error(`the amount due ${v.amount} is not an EN 16931 amount`)
  const accounts = [...new Set(v.accounts.map(normalizeAccount))].sort()
  const s = v.seller
  return {
    xml: hex(sha256(xml)),
    ...(opts.pdf ? { pdf: hex(sha256(opts.pdf)) } : {}),
    ...(opts.format ? { format: opts.format } : {}),
    number: v.number!,
    issued: v.issued!,
    seller: { name: s.name!, ...(s.vatId ? { vatId: s.vatId.replace(/\s/g, '').toUpperCase() } : {}), ...(s.taxNumber ? { taxNumber: s.taxNumber } : {}), ...(s.legalId ? { legalId: s.legalId } : {}) },
    ...(accounts.length ? { accounts } : {}),
    due: { amount, currency: v.currency! },
    ...(opts.bix ? { bix: opts.bix } : {}),
  }
}

/** The bytes an invoice signature covers: the prefix, then the canonical form of the statement and the signature's own fields. */
export function invoiceSignedMessage(statement: InvoiceStatement, s: Pick<BixSignature, 'alg' | 'domain' | 'kid' | 'key' | 'at'>): Uint8Array {
  return utf8.encode(INVOICE_SIGN_PREFIX + canonical({ alg: s.alg, at: s.at, domain: s.domain, invoice: statement, key: s.key, kid: s.kid }))
}

/** A signature file with one signature, or the given file with one more (a signature of the same domain and key is replaced). */
export function signInvoice(statement: InvoiceStatement, by: { domain: string; privateKey: string; at: string }, file?: InvoiceSigFile): InvoiceSigFile {
  const priv = unb64u(by.privateKey)
  const pub = ed25519.getPublicKey(priv)
  const head = { alg: 'Ed25519' as const, domain: by.domain.toLowerCase(), kid: keyId(pub), key: b64u(pub), at: by.at }
  const sig = b64u(ed25519.sign(invoiceSignedMessage(statement, head), priv))
  const others = (file?.signatures ?? []).filter((s) => !(s.domain === head.domain && s.kid === head.kid))
  return { bixsig: INVOICE_SIG_VERSION, invoice: statement, signatures: [...others, { ...head, sig }] }
}

export function invoiceSignatureHolds(file: InvoiceSigFile, s: BixSignature): boolean {
  try {
    if (s.alg !== 'Ed25519') return false
    const pub = unb64u(s.key)
    if (pub.length !== 32 || keyId(pub) !== s.kid) return false
    return ed25519.verify(unb64u(s.sig), invoiceSignedMessage(file.invoice, s), pub)
  } catch {
    return false
  }
}

/** The signature file as text: two-space indent, a final line feed. */
export function serializeInvoiceSig(file: InvoiceSigFile): string {
  return JSON.stringify(file, null, 2) + '\n'
}

/** The default name of a signature file: the name of the signed XML (or PDF, for a sidecar) and .bixsig. */
export function invoiceSigName(signedFileName: string): string {
  return signedFileName + INVOICE_SIG_EXTENSION
}

// ---------------------------------------------------------------------------------------------
// Well-formedness (section 15.3)

const HEX64 = /^[0-9a-f]{64}$/
const DATE = /^\d{4}-\d{2}-\d{2}$/
const TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/
const DOMAIN = /^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$/
const AMOUNT = /^-?(0|[1-9][0-9]*)\.[0-9]{2}$/

function realDate(d: string): boolean {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(d)
  if (!m) return false
  const t = new Date(Date.UTC(+m[1], +m[2] - 1, +m[3]))
  return t.getUTCFullYear() === +m[1] && t.getUTCMonth() === +m[2] - 1 && t.getUTCDate() === +m[3]
}

/** Everything wrong with a signature file as data. Empty means well formed. Says nothing about whether a signature holds. */
export function validateInvoiceSig(f: unknown): Problem[] {
  const out: Problem[] = []
  const bad = (path: string, message: string): void => void out.push({ path, message })
  const isObj = (v: unknown): v is Record<string, any> => !!v && typeof v === 'object' && !Array.isArray(v)
  const str = (v: unknown, max: number): boolean => typeof v === 'string' && v.length >= 1 && v.length <= max && v === v.normalize('NFC') && !/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(v)
  const only = (o: Record<string, unknown>, allowed: string[], path: string): void => {
    for (const k of Object.keys(o)) if (!allowed.includes(k)) bad(`${path}.${k}`, 'is not a member of an invoice signature')
  }
  if (!isObj(f)) return [{ path: '$', message: 'must be a JSON object' }]
  if (typeof f.bixsig !== 'string' || !/^1\.[0-9]+$/.test(f.bixsig) || f.bixsig === '1.0') return [{ path: '$.bixsig', message: 'must be "1.1" (a later 1.x is read by the rules of 1.1)' }]
  const strict = f.bixsig === '1.1'
  if (strict) only(f, ['bixsig', 'invoice', 'signatures'], '$')
  const st = f.invoice
  if (!isObj(st)) bad('$.invoice', 'is required and must be an object')
  else {
    if (strict) only(st, ['xml', 'pdf', 'format', 'number', 'issued', 'seller', 'accounts', 'due', 'bix'], '$.invoice')
    if (typeof st.xml !== 'string' || !HEX64.test(st.xml)) bad('$.invoice.xml', 'must be 64 lower-case hex digits')
    for (const k of ['pdf', 'bix']) if (st[k] !== undefined && (typeof st[k] !== 'string' || !HEX64.test(st[k]))) bad(`$.invoice.${k}`, 'must be 64 lower-case hex digits')
    if (st.format !== undefined && (typeof st.format !== 'string' || !/^[a-z0-9]+([.-][a-z0-9]+)*$/.test(st.format) || st.format.length > 40)) bad('$.invoice.format', 'must be a format name as in einvoice formats')
    if (!str(st.number, 200)) bad('$.invoice.number', 'is required: the invoice number (BT-1)')
    if (typeof st.issued !== 'string' || !DATE.test(st.issued) || !realDate(st.issued)) bad('$.invoice.issued', 'is required: the issue date (BT-2), YYYY-MM-DD')
    if (!isObj(st.seller)) bad('$.invoice.seller', 'is required and must be an object')
    else {
      if (strict) only(st.seller, ['name', 'vatId', 'taxNumber', 'legalId'], '$.invoice.seller')
      if (!str(st.seller.name, 200)) bad('$.invoice.seller.name', 'is required: the seller name (BT-27)')
      if (st.seller.vatId !== undefined && (typeof st.seller.vatId !== 'string' || !/^[A-Z]{2}[A-Z0-9+*]{2,12}$/.test(st.seller.vatId))) bad('$.invoice.seller.vatId', 'must be a VAT ID with its country prefix, no spaces')
      if (st.seller.taxNumber !== undefined && !str(st.seller.taxNumber, 40)) bad('$.invoice.seller.taxNumber', 'must be a text of at most 40 characters')
      if (st.seller.legalId !== undefined && !str(st.seller.legalId, 100)) bad('$.invoice.seller.legalId', 'must be a text of at most 100 characters')
    }
    if (st.accounts !== undefined) {
      if (!Array.isArray(st.accounts) || st.accounts.length < 1 || st.accounts.length > 10) bad('$.invoice.accounts', 'must be a list of 1 to 10 accounts')
      else {
        st.accounts.forEach((a: unknown, i: number) => {
          if (typeof a !== 'string' || !/^[A-Z0-9]{1,34}$/.test(a)) bad(`$.invoice.accounts[${i}]`, 'must be an account identifier, upper case, only A-Z and 0-9')
        })
        const sorted = [...new Set(st.accounts)].sort()
        if (sorted.length !== st.accounts.length || sorted.some((a, i) => a !== st.accounts[i])) bad('$.invoice.accounts', 'must be sorted, each account once')
      }
    }
    if (!isObj(st.due)) bad('$.invoice.due', 'is required: amount due (BT-115) and currency (BT-5)')
    else {
      if (strict) only(st.due, ['amount', 'currency'], '$.invoice.due')
      if (typeof st.due.amount !== 'string' || !AMOUNT.test(st.due.amount) || st.due.amount === '-0.00') bad('$.invoice.due.amount', 'must be a decimal text with two decimals, a minus sign allowed: "1190.00"')
      if (typeof st.due.currency !== 'string' || !/^[A-Z]{3}$/.test(st.due.currency)) bad('$.invoice.due.currency', 'must be an ISO 4217 code')
    }
  }
  if (!Array.isArray(f.signatures) || f.signatures.length < 1 || f.signatures.length > 4) bad('$.signatures', 'must be a list of 1 to 4 signatures')
  else
    f.signatures.forEach((s: unknown, i: number) => {
      const p = `$.signatures[${i}]`
      if (!isObj(s)) return bad(p, 'must be an object')
      if (strict) only(s, ['alg', 'domain', 'kid', 'key', 'at', 'sig'], p)
      if (s.alg !== 'Ed25519') bad(`${p}.alg`, 'must be Ed25519')
      if (typeof s.domain !== 'string' || !DOMAIN.test(s.domain) || s.domain.length > 253) bad(`${p}.domain`, 'must be a domain, lower case')
      if (typeof s.kid !== 'string' || !/^[0-9a-f]{16}$/.test(s.kid)) bad(`${p}.kid`, 'must be 16 lower-case hex digits')
      if (typeof s.key !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(s.key)) bad(`${p}.key`, 'must be 32 bytes, base64url')
      if (typeof s.at !== 'string' || !TIME.test(s.at)) bad(`${p}.at`, 'must be a UTC time, YYYY-MM-DDTHH:MM:SSZ')
      if (typeof s.sig !== 'string' || !/^[A-Za-z0-9_-]{86}$/.test(s.sig)) bad(`${p}.sig`, 'must be 64 bytes, base64url')
    })
  try {
    canonical(f.invoice)
  } catch (e) {
    bad('$.invoice', (e as Error).message)
  }
  return out
}

/** Parse a signature file. Problems are as validateInvoiceSig gives them; JSON errors are a problem at $. */
export function parseInvoiceSig(text: string): { file: InvoiceSigFile; problems: Problem[] } {
  try {
    const file = JSON.parse(text.replace(/^﻿/, '')) as InvoiceSigFile
    return { file, problems: validateInvoiceSig(file) }
  } catch (e) {
    return { file: {} as InvoiceSigFile, problems: [{ path: '$', message: `not JSON: ${(e as Error).message}` }] }
  }
}

// ---------------------------------------------------------------------------------------------
// Verification (section 15.5)

export type InvoiceResult = 'confirmed' | 'unknown-key' | 'mismatch' | 'revoked' | 'invalid' | 'unsigned'

export type InvoiceReason = SignatureVerdict['reason'] | 'malformed' | 'xml-unreadable' | 'xml-hash-differs' | 'pdf-hash-differs' | 'values-differ'

export interface InvoiceWarning {
  code: 'invoice-iban-not-in-file' | 'invoice-no-file-held' | 'invoice-seller-differs' | 'invoice-domain-differs' | 'invoice-card-differs'
  text: string
}

export interface InvoiceVerdict {
  result: InvoiceResult
  /** Why, for every result but confirmed, unknown-key and unsigned. */
  reason?: InvoiceReason
  signatures: SignatureVerdict[]
  /** The statement members that differ from the XML: number, issued, seller.name, seller.vatId, seller.taxNumber, seller.legalId, accounts, due.amount, due.currency. */
  differs: string[]
  /** The values read from the XML: what a receiver pays from. Absent if the XML cannot be read. */
  invoice?: InvoiceValues
  warnings: InvoiceWarning[]
}

const cents = (s: string | undefined): string | null => (s === undefined ? null : normalizeAmount(s))

/** The statement members that do not say what the XML says (section 15.5, step 3). */
export function statementDiffers(st: InvoiceStatement, v: InvoiceValues): string[] {
  const out: string[] = []
  const same = (a: string | undefined, b: string | undefined): boolean => (a ?? '') === (b ?? '')
  if (!same(st.number, v.number)) out.push('number')
  if (!same(st.issued, v.issued)) out.push('issued')
  if (!same(st.seller.name, v.seller.name)) out.push('seller.name')
  if (!same(st.seller.vatId, v.seller.vatId?.replace(/\s/g, '').toUpperCase())) out.push('seller.vatId')
  if (st.seller.taxNumber !== undefined && st.seller.taxNumber !== v.seller.taxNumber) out.push('seller.taxNumber')
  if (st.seller.legalId !== undefined && st.seller.legalId !== v.seller.legalId) out.push('seller.legalId')
  const xmlAccounts = [...new Set(v.accounts.map(normalizeAccount))].sort()
  if ((st.accounts ?? []).join(',') !== xmlAccounts.join(',')) out.push('accounts')
  if (cents(st.due.amount) === null || cents(st.due.amount) !== cents(v.amount)) out.push('due.amount')
  if (!same(st.due.currency, v.currency)) out.push('due.currency')
  return out
}

/**
 * Judge an invoice and its signature file.
 *
 * `sig` is the parsed signature file, or undefined if the invoice came without one. `xml` is the exact
 * XML bytes: the file of an XRechnung, or the decoded embedded file of a ZUGFeRD or Factur-X PDF.
 * `published` holds the keys of the signing domains as for verify() in bix.ts. `pdf` is the PDF the
 * signature travelled beside (a sidecar or a mail attachment); give it only then. `held` is what the
 * receiver keeps of the seller's BIX file (section 8), `knownDomain` the seller's domain as the
 * receiver knows it.
 */
export function verifyInvoice(
  sig: InvoiceSigFile | undefined,
  xml: Uint8Array,
  opts: { published: Record<string, PublishedKey[] | null | undefined>; today: string; pdf?: Uint8Array; held?: BixHeld; knownDomain?: string },
): InvoiceVerdict {
  let invoice: InvoiceValues | undefined
  try {
    invoice = invoiceValues(xml)
  } catch {
    invoice = undefined
  }
  const warnings = invoice ? invoiceWarnings(invoice, sig, opts) : []
  if (!sig) return { result: 'unsigned', signatures: [], differs: [], ...(invoice ? { invoice } : {}), warnings }
  if (validateInvoiceSig(sig).length) return { result: 'invalid', reason: 'malformed', signatures: [], differs: [], ...(invoice ? { invoice } : {}), warnings }

  const signatures = sig.signatures.map((s) => judgeSignature(invoiceSignatureHolds(sig, s), s, opts.published, opts.today))
  const differs = invoice ? statementDiffers(sig.invoice, invoice) : []
  const base = { signatures, differs, ...(invoice ? { invoice } : {}), warnings }
  const broken = signatures.find((s) => s.reason === 'signature-broken')
  if (broken) return { result: 'invalid', reason: 'signature-broken', ...base }
  if (signatures.some((s) => s.reason === 'key-revoked')) return { result: 'revoked', reason: 'key-revoked', ...base }
  const invalid = signatures.find((s) => s.result === 'invalid')
  if (invalid) return { result: 'invalid', reason: invalid.reason, ...base }
  if (hex(sha256(xml)) !== sig.invoice.xml) return { result: 'mismatch', reason: 'xml-hash-differs', ...base }
  if (opts.pdf && sig.invoice.pdf && hex(sha256(opts.pdf)) !== sig.invoice.pdf) return { result: 'mismatch', reason: 'pdf-hash-differs', ...base }
  if (!invoice) return { result: 'mismatch', reason: 'xml-unreadable', ...base }
  if (differs.length) return { result: 'mismatch', reason: 'values-differ', ...base }
  return { result: signatures.some((s) => s.result === 'confirmed') ? 'confirmed' : 'unknown-key', ...base }
}

/** The warnings of section 15.6: they hold whatever the result, so a stolen key cannot bring in a new account. */
function invoiceWarnings(v: InvoiceValues, sig: InvoiceSigFile | undefined, opts: { held?: BixHeld; knownDomain?: string }): InvoiceWarning[] {
  const out: InvoiceWarning[] = []
  const held = opts.held
  const accounts = [...new Set(v.accounts.map(normalizeAccount))]
  if (!held) {
    if (accounts.length) out.push({ code: 'invoice-no-file-held', text: `No file of this seller is held, so the account ${accounts.join(', ')} is not confirmed by one. Confirm a first payment by a way already known.` })
  } else {
    const known = new Set(held.ibans.map(normalizeAccount))
    for (const a of accounts)
      if (!known.has(a)) out.push({ code: 'invoice-iban-not-in-file', text: `The invoice asks for payment to ${a}, which is not in the seller's file. Do not pay before confirming by phone, on a number already known.` })
    const vat = v.seller.vatId?.replace(/\s/g, '').toUpperCase()
    if ((held.vatId && vat && held.vatId !== vat) || (!(held.vatId && vat) && v.seller.name && held.name !== v.seller.name))
      out.push({ code: 'invoice-seller-differs', text: `The invoice is from ${v.seller.name ?? '?'}${vat ? ` (${vat})` : ''}, the held file is for ${held.name}${held.vatId ? ` (${held.vatId})` : ''}.` })
    if (sig?.invoice?.bix && HEX64.test(sig.invoice.bix) && sig.invoice.bix !== held.hash) out.push({ code: 'invoice-card-differs', text: 'The invoice signature names another file of the seller than the one held. Ask the seller for its current file.' })
  }
  const domains = new Set([...(held?.signers ?? []).map((s) => s.split('|')[0]), ...(opts.knownDomain ? [opts.knownDomain.toLowerCase()] : [])])
  const signers = [...new Set((sig?.signatures ?? []).map((s) => s?.domain).filter((d): d is string => typeof d === 'string'))]
  if (domains.size && signers.length && !signers.some((d) => domains.has(d)))
    out.push({ code: 'invoice-domain-differs', text: `The invoice is signed by ${signers.join(', ')}, not by ${[...domains].join(', ')}, the domain known for this seller.` })
  return out
}
