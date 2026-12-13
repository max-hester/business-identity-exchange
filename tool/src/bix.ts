// BIX 1.1 -- Business Identity Exchange. The pure core of the reference implementation:
// canonical form, hash, file name, schema check, signing, verification, version comparison, the
// DNS digest record and the vCard export. No file access, no network and no platform crypto here, so
// the same file runs in Node, in a browser and on a phone. Files, DNS and HTTPS live in cli.ts.
//
// The normative text is spec/BIX-1.1.md, which keeps every rule of spec/BIX-1.0.md. Where this
// file and the spec disagree, the spec wins and this file has a bug.

import { ed25519 } from '@noble/curves/ed25519.js'
import { scrypt as nobleScrypt } from '@noble/hashes/scrypt.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { randomBytes } from '@noble/hashes/utils.js'

/** The highest version this tool reads and writes. */
export const BIX_VERSION = '1.1'
/** The versions this tool knows by their own rules. A later 1.x is read by the rules of 1.1. */
export const BIX_VERSIONS = ['1.0', '1.1'] as const
export type BixVersion = (typeof BIX_VERSIONS)[number]
export const BIX_EXTENSION = '.bix'
/** Provisional: a vendor-tree name until a media type is registered. */
export const BIX_MEDIA_TYPE = 'application/vnd.taktwert.bix+json'
/** Starts every signed message, so a BIX signature can never be mistaken for another one. */
const SIGN_PREFIX = 'BIX1\n'

// ---------------------------------------------------------------------------------------------
// Types

export interface BixAddress {
  line1: string
  line2?: string
  line3?: string
  postCode?: string
  city: string
  subdivision?: string
  country: string
}

export interface BixEntity {
  name: string
  tradingName?: string
  legalForm?: string
  address: BixAddress
  vatId?: string
  taxNumber?: string
  businessId?: string
  register?: { court?: string; number: string }
  smallBusiness?: boolean
  legalNotice?: string
  representatives?: string[]
  ids?: { scheme: string; id: string }[]
  /** 1.1: what each representative may do. */
  powers?: BixPower[]
}

/** 1.1: a phone number or e-mail address with an optional label such as mobile, office, fax, invoices. */
export interface BixLabelled {
  value: string
  label?: string
}

/** 1.1: an amount as a decimal text with at most two decimals, and its currency. */
export interface BixMoney {
  amount: string
  currency: string
}

/** 1.1: a public key for document signatures, encoded like a domain key. */
export interface BixDocumentKey {
  alg: 'Ed25519'
  kid: string
  key: string
  from?: string
  until?: string
}

/** 1.1: the power of one representative to act for the company. */
export interface BixPower {
  name: string
  /** Known: director, prokura, agent. */
  capacity?: string
  /** Known: sole, joint. */
  scope?: string
  limit?: BixMoney
  keys?: BixDocumentKey[]
  note?: string
}

/** 1.1: a certificate or paper a business partner needs. */
export interface BixDocument {
  type: string
  issuer?: string
  number?: string
  validFrom?: string
  validUntil?: string
  /** SHA-256 of the PDF, 64 lower-case hex digits. */
  hash?: string
  url?: string
  coverage?: BixMoney
  serverCountries?: string[]
  note?: string
}

/** 1.1: a site of the company: delivery, billing, site, office. */
export interface BixPlace {
  role: string
  name?: string
  address: BixAddress
  gln?: string
  /** OpenStreetMap opening_hours syntax, local time of the place. */
  hours?: string
  note?: string
}

export interface BixAccount {
  iban: string
  bic?: string
  holder?: string
  bank?: string
  currency?: string
  purpose?: string
  default?: boolean
}

export type BixRole = 'invoicing' | 'payables' | 'receivables' | 'purchasing' | 'sales' | 'management' | 'privacy' | 'support' | 'general' | 'other'

export interface BixContact {
  role: BixRole
  name?: string
  email?: string
  phone?: string
  languages?: string[]
  phones?: BixLabelled[]
  emails?: BixLabelled[]
}

export interface BixPayload {
  meta: { issued: string; revision: number; validUntil?: string; supersedes?: string; language?: string }
  entity: BixEntity
  einvoice?: {
    receive?: {
      formats?: string[]
      email?: string
      peppolId?: string
      leitwegId?: string
      buyerReference?: string
      note?: string
      orders?: { numberRequired?: boolean; references?: string[]; via?: string[]; url?: string }
    }
    send?: { formats?: string[] }
  }
  payment?: { accounts?: BixAccount[]; creditorId?: string; termsDays?: number; discounts?: { percent: string; days: number }[]; methods?: string[] }
  contacts?: BixContact[]
  channels?: { website?: string; email?: string; phone?: string; fax?: string; phones?: BixLabelled[]; emails?: BixLabelled[] }
  /** logSalt: 1.1 draft 3. The secret salt of the payment commitment in a transparency log (section 14). */
  trust?: { domain?: string; evidence?: { type: string; url?: string; id?: string }[]; logSalt?: string }
  documents?: BixDocument[]
  places?: BixPlace[]
  ext?: Record<string, unknown>
}

export interface BixSignature {
  alg: 'Ed25519'
  /** The domain that vouches for the file. Lower case; an international name in its xn-- form. */
  domain: string
  /** First 16 hex digits of SHA-256 over the raw public key. */
  kid: string
  /** The raw 32-byte public key, base64url without padding. */
  key: string
  /** When the signature was made, UTC, to the second: 2026-12-05T10:00:00Z. */
  at: string
  /** The 64-byte signature, base64url without padding. */
  sig: string
}

export interface BixFile {
  bix: string
  payload: BixPayload
  signatures?: BixSignature[]
}

/** One key as a domain publishes it. */
export interface PublishedKey {
  kid: string
  alg: 'Ed25519'
  key: string
  from?: string
  until?: string
  revoked?: boolean
}

export interface Problem {
  path: string
  message: string
  /** True for a member this version does not know. A reader of a later 1.x file ignores these. */
  unknown?: boolean
}

// ---------------------------------------------------------------------------------------------
// Bytes and text

const utf8 = new TextEncoder()

export function hex(b: Uint8Array): string {
  let s = ''
  for (const x of b) s += x.toString(16).padStart(2, '0')
  return s
}

const B64 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_'

/** base64url without padding (RFC 4648 section 5). */
export function b64u(b: Uint8Array): string {
  let s = ''
  for (let i = 0; i < b.length; i += 3) {
    const n = (b[i] << 16) | ((b[i + 1] ?? 0) << 8) | (b[i + 2] ?? 0)
    s += B64[n >> 18] + B64[(n >> 12) & 63]
    if (i + 1 < b.length) s += B64[(n >> 6) & 63]
    if (i + 2 < b.length) s += B64[n & 63]
  }
  return s
}

/** The bytes of a base64url text. Throws on any other character and on an impossible length. */
export function unb64u(s: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(s) || s.length % 4 === 1) throw new Error('not base64url')
  const out = new Uint8Array(Math.floor((s.length * 3) / 4))
  let o = 0
  for (let i = 0; i < s.length; i += 4) {
    const c = [0, 1, 2, 3].map((k) => (i + k < s.length ? B64.indexOf(s[i + k]) : 0))
    const n = (c[0] << 18) | (c[1] << 12) | (c[2] << 6) | c[3]
    out[o++] = n >> 16
    if (i + 2 < s.length) out[o++] = (n >> 8) & 255
    if (i + 3 < s.length) out[o++] = n & 255
  }
  return out
}

/**
 * The canonical text of a value (RFC 8785, JCS, limited to what every language writes the
 * same): objects with keys sorted by UTF-16 code units, arrays, strings, safe integers, true,
 * false and null; no white space. A fraction, NaN or a number beyond 2^53 throws, so a hash
 * never depends on how one language prints a float. A key whose value is undefined is left out.
 */
export function canonical(v: unknown): string {
  if (v === null || v === undefined) return 'null'
  if (typeof v === 'boolean') return v ? 'true' : 'false'
  if (typeof v === 'number') {
    if (!Number.isSafeInteger(v)) throw new Error(`${v} is not a whole number that every language keeps exact`)
    return String(v)
  }
  if (typeof v === 'string') return JSON.stringify(v)
  if (Array.isArray(v)) return `[${v.map((x) => canonical(x)).join(',')}]`
  if (typeof v !== 'object') throw new Error(`a ${typeof v} has no canonical form`)
  const o = v as Record<string, unknown>
  const keys = Object.keys(o).filter((k) => o[k] !== undefined).sort()
  return `{${keys.map((k) => `${JSON.stringify(k)}:${canonical(o[k])}`).join(',')}}`
}

/** SHA-256 of any bytes, 64 lower-case hex digits: the form of documents[].hash. */
export function sha256Hex(bytes: Uint8Array): string {
  return hex(sha256(bytes))
}

/** The listed documents whose hash is the SHA-256 of these bytes. Says only that the file lists them. */
export function matchDocument(payload: BixPayload, bytes: Uint8Array): BixDocument[] {
  const h = sha256Hex(bytes)
  return (payload.documents ?? []).filter((d) => d.hash === h)
}

/** The content hash: SHA-256 over the canonical payload, 64 lower-case hex digits. */
export function payloadHash(payload: BixPayload): string {
  return hex(sha256(utf8.encode(canonical(payload))))
}

const TRANSLIT: Record<string, string> = { ä: 'ae', ö: 'oe', ü: 'ue', Ä: 'Ae', Ö: 'Oe', Ü: 'Ue', ß: 'ss', æ: 'ae', Æ: 'Ae', ø: 'o', Ø: 'O', œ: 'oe', Œ: 'Oe', ł: 'l', Ł: 'L', đ: 'd', Đ: 'D' }

/** A company name as a file name part: ASCII letters and digits, single hyphens, at most 60 long. */
export function nameSlug(name: string): string {
  const ascii = [...name.normalize('NFC')]
    .map((ch) => TRANSLIT[ch] ?? ch)
    .join('')
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
  const slug = ascii.replace(/[^A-Za-z0-9]+/g, '-').replace(/^-+|-+$/g, '').slice(0, 60).replace(/-+$/, '')
  return slug || 'bix'
}

/** The default file name: company name, a hyphen, the first eight digits of the content hash. */
export function fileName(payload: BixPayload): string {
  return `${nameSlug(payload.entity.name)}-${payloadHash(payload).slice(0, 8)}${BIX_EXTENSION}`
}

// ---------------------------------------------------------------------------------------------
// Schemas. These objects are the source of spec/bix-1.0.schema.json and spec/bix-1.1.schema.json
// (tool/scripts/make-spec-files.ts). The 1.0 schema is frozen: it must stay byte for byte as
// published. 1.1 is the 1.0 schema plus optional members, never a change to an old one.

type Schema = { [k: string]: unknown }
const str = (maxLength: number, more: Schema = {}): Schema => ({ type: 'string', minLength: 1, maxLength, ...more })
const obj = (required: string[], properties: Record<string, Schema>, more: Schema = {}): Schema => ({ type: 'object', required, properties, additionalProperties: false, ...more })
const list = (items: Schema, maxItems: number): Schema => ({ type: 'array', items, minItems: 1, maxItems })
const ref = (name: string): Schema => ({ $ref: `#/$defs/${name}` })

export const BIX_SCHEMA_1_0: Schema = {
  $schema: 'https://json-schema.org/draft/2020-12/schema',
  $id: 'urn:bix:1.0:schema',
  title: 'BIX 1.0 -- Business Identity Exchange',
  ...obj(
    ['bix', 'payload'],
    {
      bix: { type: 'string', const: '1.0' },
      payload: ref('payload'),
      signatures: { type: 'array', items: ref('signature'), maxItems: 16 },
    },
  ),
  $defs: {
    date: { type: 'string', pattern: '^[0-9]{4}-[0-9]{2}-[0-9]{2}$' },
    timestamp: { type: 'string', pattern: '^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$' },
    hash: { type: 'string', pattern: '^[0-9a-f]{64}$' },
    country: { type: 'string', pattern: '^[A-Z]{2}$' },
    currency: { type: 'string', pattern: '^[A-Z]{3}$' },
    language: { type: 'string', pattern: '^[a-z]{2,3}(-[A-Z]{2})?$' },
    domain: { type: 'string', maxLength: 253, pattern: '^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$' },
    email: { type: 'string', maxLength: 254, pattern: '^[^\\s@]+@[^\\s@]+\\.[^\\s@]+$' },
    phone: { type: 'string', maxLength: 32, pattern: '^\\+[0-9][0-9 ()/-]{4,30}$' },
    url: { type: 'string', maxLength: 2000, pattern: '^https?://[^\\s]+$' },
    formats: list({ type: 'string', maxLength: 40, pattern: '^[a-z0-9]+([.-][a-z0-9]+)*$' }, 20),
    address: obj(['line1', 'city', 'country'], {
      line1: str(200),
      line2: str(200),
      line3: str(200),
      postCode: str(20),
      city: str(100),
      subdivision: str(100),
      country: ref('country'),
    }),
    entity: obj(['name', 'address'], {
      name: str(200),
      tradingName: str(200),
      legalForm: str(60),
      address: ref('address'),
      vatId: { type: 'string', pattern: '^[A-Z]{2}[A-Z0-9+*]{2,12}$' },
      taxNumber: str(40),
      businessId: str(40),
      register: obj(['number'], { court: str(100), number: str(40) }),
      smallBusiness: { type: 'boolean' },
      legalNotice: str(1000),
      representatives: list(str(200), 20),
      ids: list(obj(['scheme', 'id'], { scheme: { type: 'string', pattern: '^[A-Za-z0-9][A-Za-z0-9.-]{0,19}$' }, id: str(100) }), 20),
    }),
    account: obj(['iban'], {
      iban: { type: 'string', pattern: '^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$' },
      bic: { type: 'string', pattern: '^[A-Z]{6}[A-Z0-9]{2}([A-Z0-9]{3})?$' },
      holder: str(200),
      bank: str(200),
      currency: ref('currency'),
      purpose: str(100),
      default: { type: 'boolean' },
    }),
    contact: obj(['role'], {
      role: { type: 'string', enum: ['invoicing', 'payables', 'receivables', 'purchasing', 'sales', 'management', 'privacy', 'support', 'general', 'other'] },
      name: str(200),
      email: ref('email'),
      phone: ref('phone'),
      languages: list(ref('language'), 10),
    }),
    payload: obj(['meta', 'entity'], {
      meta: obj(['issued', 'revision'], {
        issued: ref('date'),
        revision: { type: 'integer', minimum: 1, maximum: 99999999 },
        validUntil: ref('date'),
        supersedes: ref('hash'),
        language: ref('language'),
      }),
      entity: ref('entity'),
      einvoice: obj([], {
        receive: obj([], {
          formats: ref('formats'),
          email: ref('email'),
          peppolId: { type: 'string', maxLength: 60, pattern: '^[0-9]{4}:[^\\s]+$' },
          leitwegId: { type: 'string', maxLength: 46, pattern: '^[0-9]{2,12}(-[A-Za-z0-9]{1,30})?-[0-9]{2}$' },
          buyerReference: str(100),
          note: str(500),
        }),
        send: obj([], { formats: ref('formats') }),
      }),
      payment: obj([], {
        accounts: list(ref('account'), 20),
        creditorId: { type: 'string', pattern: '^[A-Z]{2}[0-9]{2}[A-Z0-9]{3}[A-Z0-9]{1,28}$' },
        termsDays: { type: 'integer', minimum: 0, maximum: 365 },
      }),
      contacts: list(ref('contact'), 50),
      channels: obj([], { website: ref('url'), email: ref('email'), phone: ref('phone'), fax: ref('phone') }),
      trust: obj([], {
        domain: ref('domain'),
        evidence: list(obj(['type'], { type: { type: 'string', pattern: '^[a-z0-9]+([.-][a-z0-9]+)*$', maxLength: 40 }, url: ref('url'), id: str(100) }), 20),
      }),
      ext: { type: 'object', propertyNames: { pattern: '^[a-z0-9-]+(\\.[a-z0-9-]+)+$' } },
    }),
    signature: obj(['alg', 'domain', 'kid', 'key', 'at', 'sig'], {
      alg: { type: 'string', const: 'Ed25519' },
      domain: ref('domain'),
      kid: { type: 'string', pattern: '^[0-9a-f]{16}$' },
      key: { type: 'string', pattern: '^[A-Za-z0-9_-]{43}$' },
      at: ref('timestamp'),
      sig: { type: 'string', pattern: '^[A-Za-z0-9_-]{86}$' },
    }),
  },
}

const TOKEN = { type: 'string', maxLength: 40, pattern: '^[a-z0-9]+([.-][a-z0-9]+)*$' }

/** The 1.1 schema: the 1.0 schema with the members 1.1 adds. All of them are optional. */
function schema11(): Schema {
  const s = structuredClone(BIX_SCHEMA_1_0) as any
  s.$id = 'urn:bix:1.1:schema'
  s.title = 'BIX 1.1 -- Business Identity Exchange'
  s.properties.bix = { type: 'string', const: '1.1' }
  const d = s.$defs
  Object.assign(d, {
    token: TOKEN,
    amount: { type: 'string', maxLength: 18, pattern: '^(0|[1-9][0-9]{0,14})(\\.[0-9]{1,2})?$' },
    money: obj(['amount', 'currency'], { amount: ref('amount'), currency: ref('currency') }),
    percent: { type: 'string', pattern: '^(0\\.(0[1-9]|[1-9][0-9]?)|[1-9][0-9]?(\\.[0-9]{1,2})?)$' },
    labelledPhone: obj(['value'], { value: ref('phone'), label: str(40) }),
    labelledEmail: obj(['value'], { value: ref('email'), label: str(40) }),
    documentKey: obj(['alg', 'kid', 'key'], {
      alg: { type: 'string', const: 'Ed25519' },
      kid: { type: 'string', pattern: '^[0-9a-f]{16}$' },
      key: { type: 'string', pattern: '^[A-Za-z0-9_-]{43}$' },
      from: ref('date'),
      until: ref('date'),
    }),
    power: obj(['name'], { name: str(200), capacity: ref('token'), scope: ref('token'), limit: ref('money'), keys: list(ref('documentKey'), 4), note: str(500) }),
    document: obj(['type'], {
      type: ref('token'),
      issuer: str(200),
      number: str(100),
      validFrom: ref('date'),
      validUntil: ref('date'),
      hash: ref('hash'),
      url: ref('url'),
      coverage: ref('money'),
      serverCountries: list(ref('country'), 30),
      note: str(500),
    }),
    place: obj(['role', 'address'], { role: ref('token'), name: str(200), address: ref('address'), gln: { type: 'string', pattern: '^[0-9]{13}$' }, hours: str(255, { pattern: '^[^\\n\\r\\t]+$' }), note: str(500) }),
  })
  d.entity.properties.powers = list(ref('power'), 20)
  d.contact.properties.phones = list(ref('labelledPhone'), 10)
  d.contact.properties.emails = list(ref('labelledEmail'), 10)
  const p = d.payload.properties
  p.channels.properties.phones = list(ref('labelledPhone'), 10)
  p.channels.properties.emails = list(ref('labelledEmail'), 10)
  p.payment.properties.discounts = list(obj(['percent', 'days'], { percent: ref('percent'), days: { type: 'integer', minimum: 1, maximum: 365 } }), 5)
  p.payment.properties.methods = list(ref('token'), 20)
  // Draft 3: 32 random bytes, base64url in canonical form (the last character carries 2 zero bits).
  p.trust.properties.logSalt = { type: 'string', pattern: '^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$' }
  p.einvoice.properties.receive.properties.orders = obj([], {
    numberRequired: { type: 'boolean' },
    references: list({ type: 'string', pattern: '^BT-[0-9]{1,3}$' }, 20),
    via: list(ref('token'), 10),
    url: ref('url'),
  })
  // documents and places go before ext, so the schema reads in the order of the spec.
  const { ext, ...rest } = p
  d.payload.properties = { ...rest, documents: list(ref('document'), 100), places: list(ref('place'), 50), ext }
  return s
}

export const BIX_SCHEMA_1_1: Schema = schema11()
/** The schema of the newest version. */
export const BIX_SCHEMA = BIX_SCHEMA_1_1
export const BIX_SCHEMAS: Record<BixVersion, Schema> = { '1.0': BIX_SCHEMA_1_0, '1.1': BIX_SCHEMA_1_1 }

/** A checker for the part of JSON Schema that the BIX schemas use. The tests hold it against Ajv. */
function checkSchema(v: unknown, s: Schema, path: string, out: Problem[], root: Schema, version: string): void {
  if (typeof s.$ref === 'string') {
    const name = s.$ref.slice('#/$defs/'.length)
    return checkSchema(v, (root.$defs as Record<string, Schema>)[name], path, out, root, version)
  }
  const fail = (message: string, unknown?: boolean): void => void out.push(unknown ? { path, message, unknown } : { path, message })
  const type = s.type as string | undefined
  if (type === 'string') {
    if (typeof v !== 'string') return fail('must be a text')
    const len = [...v].length
    if (typeof s.minLength === 'number' && len < s.minLength) fail('must not be empty')
    if (typeof s.maxLength === 'number' && len > s.maxLength) fail(`must be at most ${s.maxLength} characters`)
    if (typeof s.pattern === 'string' && !new RegExp(s.pattern, 'u').test(v)) fail('has the wrong form')
    if (Array.isArray(s.enum) && !s.enum.includes(v)) fail(`must be one of: ${s.enum.join(', ')}`)
    if (s.const !== undefined && v !== s.const) fail(`must be "${String(s.const)}"`)
    return
  }
  if (type === 'integer') {
    if (typeof v !== 'number' || !Number.isSafeInteger(v)) return fail('must be a whole number')
    if (typeof s.minimum === 'number' && v < s.minimum) fail(`must be at least ${s.minimum}`)
    if (typeof s.maximum === 'number' && v > s.maximum) fail(`must be at most ${s.maximum}`)
    return
  }
  if (type === 'boolean') {
    if (typeof v !== 'boolean') fail('must be true or false')
    return
  }
  if (type === 'array') {
    if (!Array.isArray(v)) return fail('must be a list')
    if (typeof s.minItems === 'number' && v.length < s.minItems) fail('must not be an empty list')
    if (typeof s.maxItems === 'number' && v.length > s.maxItems) fail(`must have at most ${s.maxItems} entries`)
    if (s.items) v.forEach((x, i) => checkSchema(x, s.items as Schema, `${path}[${i}]`, out, root, version))
    return
  }
  if (type === 'object') {
    if (v === null || typeof v !== 'object' || Array.isArray(v)) return fail('must be an object')
    const o = v as Record<string, unknown>
    const props = (s.properties ?? {}) as Record<string, Schema>
    for (const k of (s.required ?? []) as string[]) if (!(k in o)) out.push({ path: `${path}.${k}`, message: 'is missing' })
    const names = s.propertyNames as Schema | undefined
    for (const k of Object.keys(o)) {
      const at = `${path}.${k}`
      if (props[k]) checkSchema(o[k], props[k], at, out, root, version)
      else if (s.additionalProperties === false) out.push({ path: at, message: `is not a BIX ${version} member`, unknown: true })
      if (names && typeof names.pattern === 'string' && !new RegExp(names.pattern, 'u').test(k)) out.push({ path: at, message: 'must be named with a reverse domain prefix, such as de.example.field' })
    }
  }
}

/** True for a real calendar day written YYYY-MM-DD. */
function realDate(d: string): boolean {
  const m = /^(\d{4})-(\d{2})-(\d{2})$/.exec(d)
  if (!m) return false
  const t = new Date(Date.UTC(+m[1], +m[2] - 1, +m[3]))
  return t.getUTCFullYear() === +m[1] && t.getUTCMonth() === +m[2] - 1 && t.getUTCDate() === +m[3]
}

/** The ISO 13616 check: letters become 10 to 35, the first four characters move to the end, mod 97 is 1. */
export function ibanValid(iban: string): boolean {
  if (!/^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$/.test(iban)) return false
  let rest = 0
  for (const ch of iban.slice(4) + iban.slice(0, 4)) {
    const n = ch >= 'A' ? ch.charCodeAt(0) - 55 : +ch
    rest = (n > 9 ? rest * 100 + n : rest * 10 + n) % 97
  }
  return rest === 1
}

function eachString(v: unknown, path: string, visit: (s: string, path: string) => void): void {
  if (typeof v === 'string') visit(v, path)
  else if (Array.isArray(v)) v.forEach((x, i) => eachString(x, `${path}[${i}]`, visit))
  else if (v && typeof v === 'object')
    for (const [k, x] of Object.entries(v)) {
      visit(k, `${path}.${k}`)
      eachString(x, `${path}.${k}`, visit)
    }
}

/** The GS1 check digit of a GLN: weights 1 and 3 from the left over the first twelve digits, mod 10. */
export function glnValid(gln: string): boolean {
  if (!/^[0-9]{13}$/.test(gln)) return false
  const sum = [...gln.slice(0, 12)].reduce((t, ch, i) => t + +ch * (i % 2 ? 3 : 1), 0)
  return (10 - (sum % 10)) % 10 === +gln[12]
}

/** The minor version of a version text `1.n`, or -1 if it is not one. */
function minorOf(v: unknown): number {
  return typeof v === 'string' && /^1\.(0|[1-9][0-9]{0,3})$/.test(v) ? +v.slice(2) : -1
}

/** True if the payload uses a member that 1.1 adds. Such a payload is written as version 1.1. */
export function uses11(p: BixPayload): boolean {
  const c = p.channels
  return !!(
    p.documents ||
    p.places ||
    p.entity?.powers ||
    c?.phones ||
    c?.emails ||
    p.payment?.discounts ||
    p.payment?.methods ||
    p.einvoice?.receive?.orders ||
    p.trust?.logSalt ||
    (Array.isArray(p.contacts) && p.contacts.some((x) => x?.phones || x?.emails))
  )
}

/** The version a writer puts into `bix`: 1.1 if a 1.1 member is used, else 1.0 (spec 1.1, section 1.1). */
export function versionFor(p: BixPayload): BixVersion {
  return uses11(p) ? '1.1' : '1.0'
}

const phoneKey = (s: unknown): string => (typeof s === 'string' ? s.replace(/[^+0-9]/g, '') : '')
const mailKey = (s: unknown): string => (typeof s === 'string' ? s.toLowerCase() : '')
const isList = (v: unknown): v is any[] => Array.isArray(v)

/**
 * The rule for a singular member and its list (spec 1.1, section 3.9): the list needs the singular,
 * which is the primary; no value appears twice, neither in the list nor between singular and list.
 */
function checkLabelled(o: any, path: string, out: Problem[]): void {
  if (!o || typeof o !== 'object') return
  const pairs: [string, string[], (s: unknown) => string][] = [
    ['phones', ['phone', 'fax'], phoneKey],
    ['emails', ['email'], mailKey],
  ]
  for (const [list, singles, key] of pairs) {
    if (!isList(o[list])) continue
    if (o[singles[0]] === undefined) out.push({ path: `${path}.${list}`, message: `needs ${singles[0]}: the singular is the primary, the list holds the others` })
    const seen = new Set(singles.map((k) => key(o[k])).filter(Boolean))
    o[list].forEach((x: any, i: number) => {
      const k = key(x?.value)
      if (!k) return
      if (seen.has(k)) out.push({ path: `${path}.${list}[${i}].value`, message: 'repeats an address given before' })
      seen.add(k)
    })
  }
}

const isDate = (d: unknown): d is string => typeof d === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(d)

/** The rules 1.1 adds that a schema cannot say. */
function validate11(p: any, out: Problem[]): void {
  const day = (d: unknown, path: string): void => {
    if (isDate(d) && !realDate(d)) out.push({ path, message: 'is not a day in the calendar' })
  }
  const span = (o: any, from: string, until: string, path: string): void => {
    day(o?.[from], `${path}.${from}`)
    day(o?.[until], `${path}.${until}`)
    if (isDate(o?.[from]) && isDate(o?.[until]) && o[until] < o[from]) out.push({ path: `${path}.${until}`, message: `is before ${from}` })
  }
  checkLabelled(p.channels, '$.payload.channels', out)
  if (isList(p.contacts)) p.contacts.forEach((c: any, i: number) => checkLabelled(c, `$.payload.contacts[${i}]`, out))

  if (isList(p.documents)) p.documents.forEach((d: any, i: number) => span(d, 'validFrom', 'validUntil', `$.payload.documents[${i}]`))

  if (isList(p.places))
    p.places.forEach((pl: any, i: number) => {
      if (typeof pl?.gln === 'string' && /^[0-9]{13}$/.test(pl.gln) && !glnValid(pl.gln)) out.push({ path: `$.payload.places[${i}].gln`, message: 'fails the GLN check digit' })
    })

  const pay = p.payment
  if (isList(pay?.discounts)) {
    const days = new Set<number>()
    pay.discounts.forEach((x: any, i: number) => {
      if (typeof x?.days !== 'number') return
      if (days.has(x.days)) out.push({ path: `$.payload.payment.discounts[${i}].days`, message: 'names the same number of days twice' })
      days.add(x.days)
      if (typeof pay.termsDays === 'number' && x.days > pay.termsDays) out.push({ path: `$.payload.payment.discounts[${i}].days`, message: 'is longer than the payment term termsDays' })
    })
  }

  const e = p.entity
  if (isList(e?.powers)) {
    const reps = isList(e.representatives) ? e.representatives : []
    const names = new Set<string>()
    const keys = new Set<string>()
    e.powers.forEach((w: any, i: number) => {
      const at = `$.payload.entity.powers[${i}]`
      if (typeof w?.name === 'string') {
        if (!reps.includes(w.name)) out.push({ path: `${at}.name`, message: 'is not among entity.representatives' })
        if (names.has(w.name)) out.push({ path: `${at}.name`, message: 'has a second entry' })
        names.add(w.name)
      }
      if (isList(w?.keys))
        w.keys.forEach((k: any, j: number) => {
          span(k, 'from', 'until', `${at}.keys[${j}]`)
          if (typeof k?.key !== 'string' || !/^[A-Za-z0-9_-]{43}$/.test(k.key)) return
          if (typeof k.kid === 'string' && k.kid !== keyId(unb64u(k.key))) out.push({ path: `${at}.keys[${j}].kid`, message: 'is not the key ID of key' })
          if (keys.has(k.key)) out.push({ path: `${at}.keys[${j}].key`, message: 'is listed twice' })
          keys.add(k.key)
        })
    })
  }
}

/**
 * Everything wrong with a file as data: the schema, then the rules a schema cannot say (real
 * dates, the IBAN check digits, one default account, Unicode NFC, no fractions, and the rules of
 * 1.1). An empty list means the file is well formed. It says nothing about signatures; that is
 * verify().
 *
 * `reader` is the version whose rules are applied, 1.1 unless given. A file is checked by the
 * rules of its own version, or of the reader's if the file is newer; then members the reader
 * does not know are not reported. So validate(f, { reader: '1.0' }) is a 1.0 reader. A file of
 * version 1.0 that uses a 1.1 member is not well formed: it must say 1.1.
 */
export function validate(file: unknown, opts: { reader?: BixVersion } = {}): Problem[] {
  const out: Problem[] = []
  const f = file as Partial<BixFile> | null
  if (f === null || typeof f !== 'object' || Array.isArray(f)) return [{ path: '$', message: 'must be a JSON object' }]
  const readerMinor = minorOf(opts.reader ?? BIX_VERSION)
  const fileMinor = minorOf(f.bix)
  if (typeof f.bix === 'string' && fileMinor < 0) return [{ path: '$.bix', message: `is version ${f.bix}; this reader knows 1.x` }]
  const minor = fileMinor < 0 ? readerMinor : Math.min(fileMinor, readerMinor)
  const version = `1.${minor}` as BixVersion
  const later = fileMinor > minor
  checkSchema(later ? { ...f, bix: version } : f, BIX_SCHEMAS[version], '$', out, BIX_SCHEMAS[version], version)
  const problems = later ? out.filter((p) => !p.unknown) : out
  const p = f.payload
  if (!p || typeof p !== 'object') return problems
  try {
    canonical(p)
  } catch (e) {
    problems.push({ path: '$.payload', message: `has no canonical form: ${(e as Error).message}` })
  }
  eachString(p, '$.payload', (s, path) => {
    if (s !== s.normalize('NFC')) problems.push({ path, message: 'must be in Unicode form NFC' })
    // eslint-disable-next-line no-control-regex
    if (/[\u0000-\u0008\u000b\u000c\u000e-\u001f\u007f]/.test(s) || /[\ud800-\udbff](?![\udc00-\udfff])|(?<![\ud800-\udbff])[\udc00-\udfff]/.test(s)) problems.push({ path, message: 'holds a control character or a broken character' })
  })
  for (const key of ['issued', 'validUntil'] as const) {
    const d = p.meta?.[key]
    if (typeof d === 'string' && /^\d{4}-\d{2}-\d{2}$/.test(d) && !realDate(d)) problems.push({ path: `$.payload.meta.${key}`, message: 'is not a day in the calendar' })
  }
  if (p.meta?.validUntil && p.meta.issued && p.meta.validUntil < p.meta.issued) problems.push({ path: '$.payload.meta.validUntil', message: 'is before the issue date' })
  const accounts = Array.isArray(p.payment?.accounts) ? p.payment.accounts : []
  accounts.forEach((a, i) => {
    if (typeof a?.iban === 'string' && /^[A-Z]{2}[0-9]{2}[A-Z0-9]{11,30}$/.test(a.iban) && !ibanValid(a.iban)) problems.push({ path: `$.payload.payment.accounts[${i}].iban`, message: 'fails the IBAN check digits' })
  })
  if (accounts.filter((a) => a?.default === true).length > 1) problems.push({ path: '$.payload.payment.accounts', message: 'has more than one default account' })
  const ibans = accounts.map((a) => a?.iban)
  if (new Set(ibans).size !== ibans.length) problems.push({ path: '$.payload.payment.accounts', message: 'lists the same IBAN twice' })
  if (minor >= 1) validate11(p, problems)
  return problems
}

/**
 * Read the text of a .bix file. Throws on text that is not JSON; otherwise returns the file and
 * its problems. A byte order mark at the start is accepted and dropped.
 */
export function parse(text: string): { file: BixFile; problems: Problem[] } {
  const file = JSON.parse(text.replace(/^\ufeff/, '')) as BixFile
  return { file, problems: validate(file) }
}

/** The text of a file as written to disk: two-space indent, members in a fixed order, one line feed at the end. */
export function serialize(file: BixFile): string {
  const ordered: BixFile = { bix: file.bix, payload: file.payload }
  if (file.signatures?.length) ordered.signatures = file.signatures
  return JSON.stringify(ordered, null, 2) + '\n'
}

// ---------------------------------------------------------------------------------------------
// Keys and signatures

/** The key ID: the first 16 hex digits of SHA-256 over the raw 32-byte public key. */
export function keyId(publicKey: Uint8Array): string {
  return hex(sha256(publicKey)).slice(0, 16)
}

export interface BixKeyPair {
  /** The 32-byte seed, base64url. Keep it secret. */
  private: string
  public: string
  kid: string
}

/** A new key pair, or the pair that belongs to a given 32-byte seed. */
export function newKey(seed?: Uint8Array): BixKeyPair {
  const priv = seed ?? ed25519.utils.randomPrivateKey()
  if (priv.length !== 32) throw new Error('an Ed25519 seed is 32 bytes')
  const pub = ed25519.getPublicKey(priv)
  return { private: b64u(priv), public: b64u(pub), kid: keyId(pub) }
}

/** The bytes a signature covers: the prefix, then the canonical form of the hash and the signature's own fields. */
export function signedMessage(hash: string, s: Pick<BixSignature, 'alg' | 'domain' | 'kid' | 'key' | 'at'>): Uint8Array {
  return utf8.encode(SIGN_PREFIX + canonical({ alg: s.alg, at: s.at, domain: s.domain, hash, key: s.key, kid: s.kid }))
}

/** `at` as the format wants it, from a Date. */
export function timestamp(d: Date): string {
  return d.toISOString().slice(0, 19) + 'Z'
}

/**
 * The file with one more signature. A signature of the same domain and key that is already there
 * is replaced. The payload is not touched, so the hash and the file name stay the same.
 */
export function sign(file: BixFile, by: { domain: string; privateKey: string; at: string }): BixFile {
  const priv = unb64u(by.privateKey)
  const pub = ed25519.getPublicKey(priv)
  const head = { alg: 'Ed25519' as const, domain: by.domain.toLowerCase(), kid: keyId(pub), key: b64u(pub), at: by.at }
  const sig = b64u(ed25519.sign(signedMessage(payloadHash(file.payload), head), priv))
  const others = (file.signatures ?? []).filter((s) => !(s.domain === head.domain && s.kid === head.kid))
  return { bix: file.bix, payload: file.payload, signatures: [...others, { ...head, sig }] }
}

/** True if the signature was made over this payload by the key it names. Says nothing about who owns the key. */
export function signatureHolds(file: BixFile, s: BixSignature): boolean {
  try {
    if (s.alg !== 'Ed25519') return false
    const pub = unb64u(s.key)
    if (pub.length !== 32 || keyId(pub) !== s.kid) return false
    return ed25519.verify(unb64u(s.sig), signedMessage(payloadHash(file.payload), s), pub)
  } catch {
    return false
  }
}

// ---------------------------------------------------------------------------------------------
// Published keys

/** The object a domain serves at https://<domain>/.well-known/bix-keys.json. */
export function keysFile(domain: string, keys: PublishedKey[]): { 'bix-keys': string; domain: string; keys: PublishedKey[] } {
  return { 'bix-keys': '1.0', domain: domain.toLowerCase(), keys }
}

/** The keys in a fetched bix-keys.json. Throws if it is not one, or if it is for another domain. */
export function readKeysFile(text: string, domain: string): PublishedKey[] {
  const o = JSON.parse(text.replace(/^\ufeff/, '')) as { 'bix-keys'?: unknown; domain?: unknown; keys?: unknown }
  if (!o || typeof o !== 'object' || typeof o['bix-keys'] !== 'string' || !/^1\.\d+$/.test(o['bix-keys'])) throw new Error('not a bix-keys file')
  if (o.domain !== domain.toLowerCase()) throw new Error(`the key file is for ${String(o.domain)}, not for ${domain}`)
  if (!Array.isArray(o.keys)) throw new Error('the key file has no key list')
  const date = /^\d{4}-\d{2}-\d{2}$/
  return o.keys
    .filter((k): k is PublishedKey => !!k && typeof k === 'object' && k.alg === 'Ed25519' && typeof k.kid === 'string' && typeof k.key === 'string')
    .map((k) => ({
      kid: k.kid,
      alg: 'Ed25519' as const,
      key: k.key,
      ...(typeof k.from === 'string' && date.test(k.from) ? { from: k.from } : {}),
      ...(typeof k.until === 'string' && date.test(k.until) ? { until: k.until } : {}),
      ...(k.revoked === true ? { revoked: true } : {}),
    }))
}

/** The DNS TXT value for one key, to publish at _bix.<domain>. */
export function dnsRecord(publicKey: string): string {
  return `v=BIX1; k=ed25519; p=${publicKey}`
}

/** The keys in the TXT records of _bix.<domain>. Records of another kind are skipped. A record with an empty p= revokes nothing and is skipped too. */
export function readDnsRecords(records: string[]): PublishedKey[] {
  const out: PublishedKey[] = []
  for (const r of records) {
    const tags = new Map(r.split(';').map((t) => t.trim().split('=') as [string, string | undefined]).map(([k, ...v]) => [k.trim(), v.join('=').trim()]))
    if (tags.get('v') !== 'BIX1' || tags.get('k') !== 'ed25519') continue
    const p = tags.get('p') ?? ''
    try {
      const pub = unb64u(p)
      if (pub.length === 32) out.push({ kid: keyId(pub), alg: 'Ed25519', key: p })
    } catch {
      // not a key; skip
    }
  }
  return out
}

// ---------------------------------------------------------------------------------------------
// DNS digest record (spec 1.1 draft 2, section 13). A domain publishes at _bix-digest.<domain>
// short scrypt digests of single values of its file, so a receiver can check one value, above all
// an IBAN, against the domain without any key. The file format does not change.

/** The field tags of a digest record, in the order a writer puts them. */
export const DIGEST_TAGS = ['iban', 'vat', 'tax', 'bid', 'reg', 'peppol', 'leitweg', 'cid', 'mail'] as const
export type DigestTag = (typeof DIGEST_TAGS)[number]
/** What each tag stands for, as a reader shows it. */
export const DIGEST_LABELS: Record<DigestTag, string> = {
  iban: 'IBAN',
  vat: 'VAT ID',
  tax: 'tax number',
  bid: 'business ID',
  reg: 'register number',
  peppol: 'Peppol ID',
  leitweg: 'Leitweg-ID',
  cid: 'creditor ID',
  mail: 'invoice e-mail',
}
/** The scrypt cost of BIX1D. Fixed by the version tag; a change needs a new `v`. */
export const DIGEST_SCRYPT = { N: 2 ** 15, r: 8, p: 1, dkLen: 32 } as const
/** The most bytes a digest record may have, all its strings joined. */
export const DIGEST_MAX_BYTES = 1000
/** The most digests one tag may list. */
export const DIGEST_MAX_VALUES = 20

/** scrypt(password, salt) with the parameters of DIGEST_SCRYPT, 32 bytes out. */
export type ScryptFn = (password: Uint8Array, salt: Uint8Array) => Uint8Array
let scryptImpl: ScryptFn = (password, salt) => nobleScrypt(password, salt, { ...DIGEST_SCRYPT, maxmem: 64 * 1024 * 1024 })
/**
 * Use another scrypt, such as the platform's (node:crypto scryptSync is about a third faster than
 * the pure one here). It must give the same bytes; the tests hold the two against each other.
 */
export function useScrypt(fn: ScryptFn): void {
  scryptImpl = fn
}

const upperAscii = (s: string): string => s.replace(/[a-z]/g, (c) => c.toUpperCase())
const lowerAscii = (s: string): string => s.replace(/[A-Z]/g, (c) => c.toLowerCase())
const SPACES = /[ \t\r\n\u00a0]/g

/**
 * The normalised form of a value for a tag (spec section 13.3), or null if the value cannot be
 * checked under that tag (wrong form, failed check digits). Values from a well-formed file always
 * normalise; a value typed by a person or read off a PDF may not.
 */
export function normalizeDigestValue(tag: DigestTag, value: string): string | null {
  const v = value.normalize('NFC')
  const alnum = upperAscii(v).replace(/[^A-Z0-9]/g, '')
  switch (tag) {
    case 'iban':
      return ibanValid(alnum) ? alnum : null
    case 'vat': {
      const x = upperAscii(v).replace(/[^A-Z0-9+*]/g, '')
      return /^[A-Z]{2}[A-Z0-9+*]{2,12}$/.test(x) ? x : null
    }
    case 'tax':
    case 'bid':
    case 'reg':
      return alnum.length ? alnum : null
    case 'cid':
      return /^[A-Z]{2}[0-9]{2}[A-Z0-9]{3}[A-Z0-9]{1,28}$/.test(alnum) ? alnum : null
    case 'peppol': {
      const x = lowerAscii(v.replace(SPACES, '')).replace(/^iso6523-actorid-upis::/, '')
      return /^[0-9]{4}:[^\s]+$/.test(x) ? x : null
    }
    case 'leitweg': {
      const x = upperAscii(v.replace(SPACES, ''))
      return /^[0-9]{2,12}(-[A-Z0-9]{1,30})?-[0-9]{2}$/.test(x) ? x : null
    }
    case 'mail': {
      const x = lowerAscii(v.trim())
      return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(x) ? x : null
    }
  }
}

/** A domain as the digest binds it: ASCII lower case, no final dot, an international name in its xn-- form. Throws on anything else. */
export function normalizeDomain(domain: string): string {
  const d = lowerAscii(domain.trim()).replace(/\.$/, '')
  if (!/^([a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]([a-z0-9-]{0,61}[a-z0-9])?$/.test(d) || d.length > 253) throw new Error(`${domain} is not a domain name in ASCII (xn--) form`)
  return d
}

/**
 * The digest of one value: the first 8 hex digits of scrypt over
 * "BIX1D|<domain>|<tag>|<normalised value>" with the 16 salt bytes. `value` must be normalised.
 */
export function digestValue(domain: string, tag: DigestTag, value: string, salt: Uint8Array): string {
  if (salt.length !== 16) throw new Error('the salt is 16 bytes')
  return hex(scryptImpl(utf8.encode(`BIX1D|${normalizeDomain(domain)}|${tag}|${value}`), salt)).slice(0, 8)
}

/** The values of a payload that a digest record can confirm, normalised, per tag. Tags with no value are left out. */
export function digestValuesOf(p: BixPayload): Partial<Record<DigestTag, string[]>> {
  const e = p.entity
  const r = p.einvoice?.receive
  const raw: Record<DigestTag, (string | undefined)[]> = {
    iban: (p.payment?.accounts ?? []).map((a) => a.iban),
    vat: [e.vatId],
    tax: [e.taxNumber],
    bid: [e.businessId],
    reg: [e.register?.number],
    peppol: [r?.peppolId],
    leitweg: [r?.leitwegId],
    cid: [p.payment?.creditorId],
    mail: [r?.email, ...(p.contacts ?? []).filter((c) => c.role === 'invoicing').flatMap((c) => [c.email, ...(c.emails ?? []).map((x) => x.value)])],
  }
  const out: Partial<Record<DigestTag, string[]>> = {}
  for (const tag of DIGEST_TAGS) {
    const vals = [...new Set(raw[tag].filter((x): x is string => typeof x === 'string').map((x) => normalizeDigestValue(tag, x)).filter((x): x is string => x !== null))]
    if (vals.length) out[tag] = vals
  }
  return out
}

/** A new random salt for a digest record: 16 bytes, base64url (22 characters). */
export function newDigestSalt(): string {
  return b64u(randomBytes(16))
}

/** The 16 bytes of a salt text, or an error if it is not 22 characters of canonical base64url. */
function saltBytes(s: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]{22}$/.test(s)) throw new Error('the salt s must be 22 characters of base64url (16 bytes)')
  const b = unb64u(s)
  if (b64u(b) !== s) throw new Error('the salt s is not in canonical base64url')
  return b
}

/**
 * The TXT value to publish at _bix-digest.<domain> for this payload: `v`, `s`, then `f` (the
 * first 16 hex digits of the content hash) unless `current` is false, then each chosen tag that
 * has a value in the payload.
 */
export function digestRecord(p: BixPayload, opts: { domain: string; salt: string; fields: readonly DigestTag[]; current?: boolean }): string {
  const salt = saltBytes(opts.salt)
  const values = digestValuesOf(p)
  const parts = ['v=BIX1D', `s=${opts.salt}`]
  if (opts.current !== false) parts.push(`f=${payloadHash(p).slice(0, 16)}`)
  for (const tag of DIGEST_TAGS) {
    if (!opts.fields.includes(tag) || !values[tag]) continue
    if (values[tag]!.length > DIGEST_MAX_VALUES) throw new Error(`${tag} has more than ${DIGEST_MAX_VALUES} values`)
    parts.push(`${tag}=${values[tag]!.map((v) => digestValue(opts.domain, tag, v, salt)).join(',')}`)
  }
  const out = parts.join('; ')
  if (utf8.encode(out).length > DIGEST_MAX_BYTES) throw new Error(`the record is longer than ${DIGEST_MAX_BYTES} bytes`)
  return out
}

/** A TXT value as DNS character-strings of at most 255 bytes each, quoted for a zone file. */
export function txtStrings(value: string): string {
  const out: string[] = []
  let cur = ''
  for (const ch of value) {
    if (utf8.encode(cur + ch).length > 255) {
      out.push(cur)
      cur = ''
    }
    cur += ch
  }
  out.push(cur)
  return out.map((s) => `"${s.replace(/["\\]/g, (c) => `\\${c}`)}"`).join(' ')
}

export interface DigestRecord {
  /** The salt, base64url, as published. */
  salt: string
  /** The first 16 hex digits of the content hash of the current file, if published. */
  current?: string
  /** The published digests per tag. A tag that is not here is not published. */
  digests: Partial<Record<DigestTag, string[]>>
}

/** A digest record read from its TXT value, or the reason it is malformed. Call only for a value that starts with v=BIX1D. */
export function parseDigestRecord(txt: string): { record: DigestRecord } | { problem: string } {
  if (utf8.encode(txt).length > DIGEST_MAX_BYTES) return { problem: `longer than ${DIGEST_MAX_BYTES} bytes` }
  const tags = new Map<string, string>()
  for (const part of txt.split(';')) {
    const t = part.trim()
    if (!t) continue
    const m = /^([a-z][a-z0-9]*)[ \t]*=[ \t]*(.*)$/.exec(t)
    if (!m) return { problem: `"${t}" is not a tag=value pair` }
    if (tags.has(m[1])) return { problem: `the tag ${m[1]} appears twice` }
    tags.set(m[1], m[2])
  }
  if ([...tags.keys()][0] !== 'v' || tags.get('v') !== 'BIX1D') return { problem: 'does not start with v=BIX1D' }
  const s = tags.get('s')
  if (s === undefined) return { problem: 'has no salt s' }
  try {
    saltBytes(s)
  } catch (e) {
    return { problem: (e as Error).message }
  }
  const record: DigestRecord = { salt: s, digests: {} }
  const f = tags.get('f')
  if (f !== undefined) {
    if (!/^[0-9a-f]{16}$/.test(f)) return { problem: 'f must be 16 lower-case hex digits' }
    record.current = f
  }
  for (const tag of DIGEST_TAGS) {
    const v = tags.get(tag)
    if (v === undefined) continue
    const list = v.split(',').map((x) => x.trim())
    if (!list.every((x) => /^[0-9a-f]{8}$/.test(x))) return { problem: `${tag} must be a comma list of 8 lower-case hex digits each` }
    if (list.length > DIGEST_MAX_VALUES) return { problem: `${tag} lists more than ${DIGEST_MAX_VALUES} digests` }
    if (new Set(list).size !== list.length) return { problem: `${tag} lists a digest twice` }
    record.digests[tag] = list
  }
  return { record }
}

/** True for a TXT value that claims to be a digest record: its first tag is v=BIX1D. */
const isDigestTxt = (txt: string): boolean => /^v[ \t]*=[ \t]*BIX1D[ \t]*(;|$)/.test(txt.trim())

export type DigestLookup =
  | { status: 'found'; record: DigestRecord }
  | { status: 'invalid'; problem: string }
  | { status: 'none' }
  | { status: 'not-available'; problem: string }

/**
 * The digest record among the TXT values of _bix-digest.<domain> (each value with its strings
 * joined). Values that do not start with v=BIX1D are ignored; two that do make the answer invalid.
 */
export function readDigestRecords(txts: string[]): DigestLookup {
  const ours = txts.filter(isDigestTxt)
  if (!ours.length) return { status: 'none' }
  if (ours.length > 1) return { status: 'invalid', problem: 'there is more than one v=BIX1D record' }
  const r = parseDigestRecord(ours[0].trim())
  return 'record' in r ? { status: 'found', record: r.record } : { status: 'invalid', problem: r.problem }
}

export type DigestResult = 'match' | 'mismatch' | 'not-published'

export interface DigestCheck {
  domain: string
  status: DigestLookup['status']
  problem?: string
  /** One entry per value checked. Empty unless status is found. */
  values: { tag: DigestTag; value: string; result: DigestResult }[]
  /** Set when the record has f and a file was checked: true if f is the start of the file's hash. */
  current?: boolean
}

/**
 * Check values against a looked-up digest record. `values` are normalised (digestValuesOf, or
 * normalizeDigestValue for one typed value). `fileHash` is the content hash of the file in hand,
 * if there is one.
 */
export function checkDigest(domain: string, lookup: DigestLookup, values: Partial<Record<DigestTag, string[]>>, fileHash?: string): DigestCheck {
  const d = normalizeDomain(domain)
  if (lookup.status !== 'found') return { domain: d, status: lookup.status, ...('problem' in lookup ? { problem: lookup.problem } : {}), values: [] }
  const rec = lookup.record
  const salt = saltBytes(rec.salt)
  const out: DigestCheck = { domain: d, status: 'found', values: [] }
  for (const tag of DIGEST_TAGS)
    for (const value of values[tag] ?? []) {
      const published = rec.digests[tag]
      const result: DigestResult = !published ? 'not-published' : published.includes(digestValue(d, tag, value, salt)) ? 'match' : 'mismatch'
      out.values.push({ tag, value, result })
    }
  if (rec.current && fileHash) out.current = fileHash.startsWith(rec.current)
  return out
}

/** The warnings of a digest check (spec sections 7.1 and 13.6). */
export function digestWarnings(c: DigestCheck): Warning[] {
  const out: Warning[] = []
  const at = `_bix-digest.${c.domain}`
  if (c.status === 'invalid') out.push({ code: 'digest-record-invalid', text: `The DNS digest record at ${at} is malformed (${c.problem}). Nothing was checked against it.` })
  const ibans = c.values.filter((v) => v.tag === 'iban' && v.result === 'mismatch')
  if (ibans.length) out.push({ code: 'iban-not-in-dns', text: `The IBAN${ibans.length > 1 ? 's' : ''} ${ibans.map((v) => v.value).join(', ')} ${ibans.length > 1 ? 'are' : 'is'} not among the accounts ${c.domain} publishes in DNS. Confirm by phone, on a number you already know, before you pay.` })
  const others = c.values.filter((v) => v.tag !== 'iban' && v.result === 'mismatch')
  if (others.length) out.push({ code: 'value-not-in-dns', text: `${others.map((v) => `The ${DIGEST_LABELS[v.tag]} ${v.value}`).join('; ')} ${others.length > 1 ? 'are' : 'is'} not what ${c.domain} publishes in DNS.` })
  if (c.current === false) out.push({ code: 'file-not-current', text: `The DNS digest record of ${c.domain} names another file as current. Ask for the current file.` })
  return out
}

/**
 * What a reader may say about a digest check, beside the result of section 7: "IBAN and VAT ID
 * confirmed by DNS of muster-gmbh.example". Null when there is nothing to say: no record, a
 * malformed record, any value that does not match, or no tag whose values all match. Never says
 * "valid" or "verified".
 */
export function digestSummary(c: DigestCheck): string | null {
  if (c.status !== 'found' || c.values.some((v) => v.result === 'mismatch')) return null
  const tags = DIGEST_TAGS.filter((t) => c.values.some((v) => v.tag === t) && c.values.filter((v) => v.tag === t).every((v) => v.result === 'match'))
  if (!tags.length) return null
  const names = tags.map((t) => DIGEST_LABELS[t])
  const list = names.length === 1 ? names[0] : `${names.slice(0, -1).join(', ')} and ${names[names.length - 1]}`
  return `${list} confirmed by DNS of ${c.domain}`
}

// ---------------------------------------------------------------------------------------------
// EUID (spec 1.1 draft 4, section 3.2.1): the European Unique Identifier of BRIS, Implementing
// Regulation (EU) 2021/1042, Annex, section 9, for the unique identifier of Article 16(1) of
// Directive (EU) 2017/1132. It travels in entity.ids with the scheme EUID, like LEI and GLN.

/** The country codes of the registers connected to BRIS: the EU (Greece as EL) and the EEA. */
export const EUID_COUNTRIES = ['AT', 'BE', 'BG', 'CY', 'CZ', 'DE', 'DK', 'EE', 'EL', 'ES', 'FI', 'FR', 'HR', 'HU', 'IE', 'IS', 'IT', 'LI', 'LT', 'LU', 'LV', 'MT', 'NL', 'NO', 'PL', 'PT', 'RO', 'SE', 'SI', 'SK'] as const
/**
 * The form of an EUID: country code, register identifier, a full stop, the registration number as the
 * register writes it (the number may hold full stops, hyphens and slashes, as in Belgium, Hungary and
 * Romania). At most 80 characters.
 */
export const EUID_PATTERN = new RegExp(`^(${EUID_COUNTRIES.join('|')})([A-Z0-9_]{1,20})\\.([A-Za-z0-9][A-Za-z0-9./-]{0,56})$`)
/** The German form, as BRIS shows it: court code (letter and four digits, a register letter), register type and number, no spaces. */
export const EUID_PATTERN_DE = /^DE([A-Z][0-9]{4}[A-Z]?)\.((?:HRA|HRB|GnR|GsR|PR|VR)[0-9]+[A-Z]{0,4})$/

/** The parts of an EUID, or null if it is not of the form of section 3.2.1. */
export function parseEuid(euid: string): { country: string; register: string; number: string } | null {
  const m = EUID_PATTERN.exec(euid)
  return m && euid.length <= 80 ? { country: m[1], register: m[2], number: m[3] } : null
}

export function euidValid(euid: string): boolean {
  return parseEuid(euid) !== null
}

/** The EUIDs of a payload: the ids entries with the scheme EUID. */
export function euidsOf(p: BixPayload): string[] {
  return (p.entity.ids ?? []).filter((x) => x.scheme === 'EUID').map((x) => x.id)
}

const regKey = (s: string): string => s.toUpperCase().replace(/[^A-Z0-9]/g, '')

/**
 * Warnings about EUIDs: one that is not of the form (the reader ignores it), and a German one whose
 * number differs from entity.register.number (compared as the digest tag reg compares, section 13.3).
 */
export function euidWarnings(p: BixPayload): Warning[] {
  const out: Warning[] = []
  for (const id of euidsOf(p)) {
    const e = parseEuid(id)
    if (!e) {
      out.push({ code: 'euid-malformed', text: `The EUID ${id} is not of the form country code, register, full stop, number. It is ignored.` })
      continue
    }
    const reg = p.entity.register?.number
    if (e.country === 'DE' && reg && regKey(e.number) !== regKey(reg)) out.push({ code: 'euid-register-differs', text: `The EUID ${id} names the register number ${e.number}, the file ${reg}.` })
  }
  return out
}

// ---------------------------------------------------------------------------------------------
// Verification

export type BixResult = 'confirmed' | 'unknown' | 'unsigned' | 'invalid'

export interface SignatureVerdict {
  domain: string
  kid: string
  result: 'confirmed' | 'unknown' | 'invalid'
  /** Why, as a short code: see spec section 7. */
  reason: 'key-published' | 'keys-not-available' | 'signature-broken' | 'key-not-published' | 'key-revoked' | 'key-expired' | 'key-not-yet-valid'
}

export interface Warning {
  code:
    | 'expired'
    | 'domain-differs'
    | 'declared-domain-differs'
    | 'document-expired'
    | 'iban-changed-unproven'
    | 'iban-changed'
    | 'document-keys-changed-unproven'
    | 'signer-changed'
    | 'not-linked'
    | 'older-revision'
    | 'same-revision'
    | 'other-company'
    | 'iban-not-in-dns'
    | 'value-not-in-dns'
    | 'file-not-current'
    | 'digest-record-invalid'
    | 'euid-malformed'
    | 'euid-register-differs'
  text: string
}

export interface Verdict {
  result: BixResult
  hash: string
  signatures: SignatureVerdict[]
  warnings: Warning[]
}

/** The host of an e-mail address or a URL, lower case, or '' if there is none. */
function hostOf(s: string | undefined): string {
  if (!s) return ''
  const m = /^https?:\/\/([^/:?#]+)/i.exec(s) ?? /@([^@\s]+)$/.exec(s)
  return m ? m[1].toLowerCase() : ''
}

const within = (host: string, domain: string): boolean => host === domain || host.endsWith(`.${domain}`) || domain.endsWith(`.${host}`)

/**
 * Judge a well-formed file.
 *
 * `published` holds, per signing domain, the keys that domain publishes: a list (possibly
 * empty) when the lookup worked, and null or nothing when it could not be done or the domain
 * publishes no keys. The caller does the lookup; see cli.ts.
 *
 * `today` is YYYY-MM-DD and is the day the judgement is made for.
 *
 * The result of the file: invalid if any signature is invalid; else confirmed if at least one is
 * confirmed; else unknown if there is a signature; else unsigned.
 */
/**
 * One signature judged by the table of section 7: `holds` is the result of section 5.3 for the
 * signed message at hand. Shared by BIX files and invoice signatures (section 15), which follow the
 * same key rules.
 */
export function judgeSignature(holds: boolean, s: Pick<BixSignature, 'domain' | 'kid' | 'key' | 'at'>, published: Record<string, PublishedKey[] | null | undefined>, today: string): SignatureVerdict {
  const base = { domain: s.domain, kid: s.kid }
  if (!holds) return { ...base, result: 'invalid', reason: 'signature-broken' }
  const keys = published[s.domain]
  if (!keys) return { ...base, result: 'unknown', reason: 'keys-not-available' }
  const k = keys.find((x) => x.kid === s.kid && x.key === s.key)
  if (!k) return { ...base, result: 'invalid', reason: 'key-not-published' }
  if (k.revoked) return { ...base, result: 'invalid', reason: 'key-revoked' }
  if (k.until && today > k.until) return { ...base, result: 'invalid', reason: 'key-expired' }
  if (k.from && s.at.slice(0, 10) < k.from) return { ...base, result: 'invalid', reason: 'key-not-yet-valid' }
  return { ...base, result: 'confirmed', reason: 'key-published' }
}

export function verify(file: BixFile, published: Record<string, PublishedKey[] | null | undefined>, today: string): Verdict {
  const hash = payloadHash(file.payload)
  const signatures: SignatureVerdict[] = (file.signatures ?? []).map((s) => judgeSignature(signatureHolds(file, s), s, published, today))
  const result: BixResult = !signatures.length ? 'unsigned' : signatures.some((s) => s.result === 'invalid') ? 'invalid' : signatures.some((s) => s.result === 'confirmed') ? 'confirmed' : 'unknown'

  const warnings: Warning[] = []
  const p = file.payload
  if (p.meta.validUntil && today > p.meta.validUntil) warnings.push({ code: 'expired', text: `The file was valid until ${p.meta.validUntil}. Ask for a current one.` })
  const signers = [...new Set((file.signatures ?? []).map((s) => s.domain))]
  if (signers.length) {
    if (p.trust?.domain && !signers.includes(p.trust.domain)) warnings.push({ code: 'declared-domain-differs', text: `The file names ${p.trust.domain} as its domain but is signed by ${signers.join(', ')}.` })
    const mails = [p.channels?.email, ...(p.channels?.emails ?? []).map((x) => x.value), p.einvoice?.receive?.email, ...(p.contacts ?? []).flatMap((c) => [c.email, ...(c.emails ?? []).map((x) => x.value)])]
    const hosts = new Set([hostOf(p.channels?.website), ...mails.map(hostOf)].filter(Boolean))
    const strangers = [...hosts].filter((h) => !signers.some((d) => within(h, d)))
    if (strangers.length) warnings.push({ code: 'domain-differs', text: `Addresses in the file are at ${strangers.join(', ')}, which is not the signing domain ${signers.join(', ')}.` })
  }
  for (const d of p.documents ?? [])
    if (d.validUntil && today > d.validUntil) warnings.push({ code: 'document-expired', text: `The document ${d.type}${d.number ? ` ${d.number}` : ''} was valid until ${d.validUntil}.` })
  warnings.push(...euidWarnings(p))
  return { result, hash, signatures, warnings }
}

const ibansOf = (p: BixPayload): string[] => (p.payment?.accounts ?? []).map((a) => a.iban).sort()
const documentKeysOf = (p: BixPayload): string[] => [...new Set((p.entity.powers ?? []).flatMap((w) => (w.keys ?? []).map((k) => k.key)))].sort()

/**
 * What a receiver keeps of a file it took data from, to judge the next one (spec section 8).
 * Small enough to store beside the partner's record.
 */
export interface BixHeld {
  hash: string
  revision: number
  name: string
  vatId?: string
  ibans: string[]
  /** "domain|key" of every signature that held. */
  signers: string[]
  /** 1.1: the document-signing keys of entity.powers. Left out when there are none. */
  documentKeys?: string[]
  /**
   * Draft 2: a domain the receiver knows as the partner's, whose DNS digest record may vouch for a
   * later IBAN change (section 8). Set it only from the receiver's own knowledge, never from an
   * unsigned file. The signing domains in `signers` count without it.
   */
  digestDomain?: string
}

/** The record to keep of a file. `digestDomain`: see BixHeld. */
export function heldOf(file: BixFile, opts: { digestDomain?: string } = {}): BixHeld {
  const p = file.payload
  return {
    ...(opts.digestDomain ? { digestDomain: normalizeDomain(opts.digestDomain) } : {}),
    hash: payloadHash(p),
    revision: p.meta.revision,
    name: p.entity.name,
    ...(p.entity.vatId ? { vatId: p.entity.vatId } : {}),
    ibans: ibansOf(p),
    signers: (file.signatures ?? []).filter((s) => signatureHolds(file, s)).map((s) => `${s.domain}|${s.key}`),
    ...(documentKeysOf(p).length ? { documentKeys: documentKeysOf(p) } : {}),
  }
}

/**
 * What a receiver should know before a new file replaces the one it holds for the same partner.
 *
 * The protection against a forged "our bank details have changed" is continuity of the signer:
 * the new file must be signed by a key that also signed the held one, or be confirmed by the
 * same domain. A `supersedes` link alone proves nothing, because anyone can copy a hash.
 */
export function compare(held: BixHeld, incoming: BixFile, incomingVerdict: Verdict, digest?: DigestCheck): Warning[] {
  const out: Warning[] = []
  const b = incoming.payload
  const hash = payloadHash(b)
  const sameCompany = (held.vatId && held.vatId === b.entity.vatId) || held.name === b.entity.name
  if (!sameCompany) out.push({ code: 'other-company', text: `The held file is for ${held.name}, the new one for ${b.entity.name}.` })

  const heldKeys = new Set(held.signers)
  const heldDomains = new Set(held.signers.map((s) => s.split('|')[0]))
  const sameKey = (incoming.signatures ?? []).some((s) => signatureHolds(incoming, s) && heldKeys.has(`${s.domain}|${s.key}`))
  const sameDomainConfirmed = incomingVerdict.signatures.some((s) => s.result === 'confirmed' && heldDomains.has(s.domain))
  const confirmedNow = incomingVerdict.result === 'confirmed'
  const continuity = incomingVerdict.result !== 'invalid' && (sameKey || sameDomainConfirmed)

  const changed = canonical(held.ibans) !== canonical(ibansOf(b))
  // Draft 2: every IBAN of the new file is in the digest record of a domain of the held file.
  // That is continuity for the IBANs only, never for signer or document keys.
  const newIbans = ibansOf(b)
  const ibansInDns =
    !!digest &&
    digest.status === 'found' &&
    incomingVerdict.result !== 'invalid' &&
    (heldDomains.has(digest.domain) || held.digestDomain === digest.domain) &&
    newIbans.length > 0 &&
    newIbans.every((i) => digest.values.some((v) => v.tag === 'iban' && v.value === i && v.result === 'match'))
  if (changed && !continuity && ibansInDns) out.push({ code: 'iban-changed', text: `The bank details differ from the file you hold. The new file is not signed by the same sender, but every new account is in the DNS digest record of ${digest!.domain}, a domain of the file you hold.` })
  else if (changed && !continuity && !(confirmedNow && !heldDomains.size)) out.push({ code: 'iban-changed-unproven', text: 'The bank details differ from the file you hold, and the new file is not signed by the same sender. Confirm the change by phone, on a number you already know, before you pay.' })
  else if (changed) out.push({ code: 'iban-changed', text: 'The bank details differ from the file you hold. The new file comes from the same signer.' })
  const added = documentKeysOf(b).filter((k) => !(held.documentKeys ?? []).includes(k))
  if (added.length && !continuity && !(confirmedNow && !heldDomains.size)) out.push({ code: 'document-keys-changed-unproven', text: 'The new file lists document-signing keys that the file you hold does not, and it is not signed by the same sender. Accept no document signed with these keys until the change is confirmed on a way you already know.' })
  if (!changed && heldDomains.size && !continuity) out.push({ code: 'signer-changed', text: 'The new file is not signed by the sender of the file you hold.' })

  if (b.meta.revision < held.revision) out.push({ code: 'older-revision', text: `The new file is revision ${b.meta.revision}; you hold revision ${held.revision}.` })
  else if (b.meta.revision === held.revision && held.hash !== hash) out.push({ code: 'same-revision', text: `The new file differs from the one you hold but carries the same revision ${held.revision}.` })
  else if (held.hash !== hash && b.meta.supersedes !== held.hash) out.push({ code: 'not-linked', text: 'The new file does not name the file you hold as its predecessor. A revision may be missing in between.' })
  return out
}

// ---------------------------------------------------------------------------------------------
// vCard export (one way: the tax, payment and trust parts only survive as a note)

const vEscape = (s: string): string => s.replace(/\\/g, '\\\\').replace(/\n/g, '\\n').replace(/,/g, '\\,').replace(/;/g, '\\;')

/** Fold a content line at 75 octets, never inside a character (RFC 6350 section 3.2). */
function vFold(line: string): string {
  const out: string[] = []
  let cur = ''
  let size = 0
  for (const ch of line) {
    const n = utf8.encode(ch).length
    if (size + n > (out.length ? 74 : 75)) {
      out.push(cur)
      cur = ''
      size = 0
    }
    cur += ch
    size += n
  }
  out.push(cur)
  return out.join('\r\n ')
}

/** The vCard TYPE of a labelled phone number: the known labels mobile and fax, else a work voice line. */
function telType(label: string | undefined): string {
  return label === 'mobile' ? 'work,cell' : label === 'fax' ? 'work,fax' : 'work,voice'
}

/** The company as a vCard 4.0, for address books. */
export function vcard(payload: BixPayload): string {
  const e = payload.entity
  const a = e.address
  const ch = payload.channels ?? {}
  const rc = payload.einvoice?.receive ?? {}
  const acc = (payload.payment?.accounts ?? []).find((x) => x.default) ?? payload.payment?.accounts?.[0]
  const note = [
    e.vatId && `USt-IdNr / VAT ID: ${e.vatId}`,
    e.taxNumber && `Steuernummer / Tax number: ${e.taxNumber}`,
    e.register && `Register: ${[e.register.court, e.register.number].filter(Boolean).join(' ')}`,
    rc.email && `E-Rechnung / E-invoices to: ${rc.email}`,
    rc.leitwegId && `Leitweg-ID: ${rc.leitwegId}`,
    rc.peppolId && `Peppol: ${rc.peppolId}`,
    acc && `IBAN: ${acc.iban}${acc.bic ? `, BIC: ${acc.bic}` : ''}`,
    `BIX: ${payloadHash(payload)}`,
  ].filter(Boolean) as string[]
  const lines = [
    'BEGIN:VCARD',
    'VERSION:4.0',
    'KIND:org',
    `FN:${vEscape(e.tradingName ?? e.name)}`,
    `ORG:${vEscape(e.name)}`,
    `ADR;TYPE=work:;${vEscape([a.line2, a.line3].filter(Boolean).join(', '))};${vEscape(a.line1)};${vEscape(a.city)};${vEscape(a.subdivision ?? '')};${vEscape(a.postCode ?? '')};${vEscape(a.country)}`,
    ch.email && `EMAIL;TYPE=work${ch.emails ? ';PREF=1' : ''}:${vEscape(ch.email)}`,
    ...(ch.emails ?? []).map((x) => `EMAIL;TYPE=work:${vEscape(x.value)}`),
    ch.phone && `TEL;TYPE=work,voice${ch.phones ? ';PREF=1' : ''};VALUE=uri:tel:${ch.phone.replace(/[^+0-9]/g, '')}`,
    ...(ch.phones ?? []).map((x) => `TEL;TYPE=${telType(x.label)};VALUE=uri:tel:${x.value.replace(/[^+0-9]/g, '')}`),
    ch.fax && `TEL;TYPE=work,fax;VALUE=uri:tel:${ch.fax.replace(/[^+0-9]/g, '')}`,
    ch.website && `URL:${vEscape(ch.website)}`,
    `NOTE:${vEscape(note.join('\n'))}`,
    `REV:${payload.meta.issued.replace(/-/g, '')}T000000Z`,
    'END:VCARD',
  ].filter(Boolean) as string[]
  return lines.map(vFold).join('\r\n') + '\r\n'
}
