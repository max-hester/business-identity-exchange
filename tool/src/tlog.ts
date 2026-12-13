// The transparency log of spec 1.1 draft 3, section 14: a public, append-only log of key and
// payment-data changes of a domain. Pure code like bix.ts: no files, no network.
//
// What is reused, not invented:
//   - the Merkle tree, leaf and node hashes, inclusion and consistency proofs of RFC 6962 and
//     RFC 9162 (section 2.1), so any Certificate Transparency or Go sumdb library can check them;
//   - the checkpoint of C2SP tlog-checkpoint, signed as a C2SP signed-note with an Ed25519 key, so
//     witnesses (C2SP tlog-witness) and tile servers (C2SP tlog-tiles) work unchanged.
// What is ours: the entry (a canonical JSON object signed by the domain's keys) and the salted
// payment commitment.

import { ed25519 } from '@noble/curves/ed25519.js'
import { sha256 } from '@noble/hashes/sha2.js'
import { randomBytes } from '@noble/hashes/utils.js'
import { b64u, canonical, hex, normalizeDomain, unb64u, type BixPayload } from './bix.ts'

const utf8 = new TextEncoder()

/** Starts the signed message of an entry. */
export const LOG_ENTRY_PREFIX = 'BIX1L\n'
/** Starts the hashed message of a payment commitment. */
export const LOG_COMMIT_PREFIX = 'BIX1L-payment\n'
export const LOG_KINDS = ['key-publish', 'key-rotate', 'key-revoke', 'payment-change'] as const
export type LogKind = (typeof LOG_KINDS)[number]
/** Days in which a change of payment data counts as recent (section 14.7). A receiver may set another. */
export const LOG_RECENT_DAYS = 14
const KEY = /^[A-Za-z0-9_-]{43}$/
const HEX64 = /^[0-9a-f]{64}$/
const TIME = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$/
const SALT = /^[A-Za-z0-9_-]{42}[AEIMQUYcgkosw048]$/

export interface LogSignature {
  key: string
  sig: string
}

export interface LogEntry {
  v: 'BIX1L'
  kind: LogKind
  domain: string
  /** The public keys in force for the domain after this entry, sorted. */
  keys: string[]
  /** key-revoke only: the keys this entry revokes. */
  revoked?: string[]
  /** The payment commitment in force after this entry. Absent when the domain lists no account. */
  payment?: string
  issued: string
  /** The leaf hash of the previous entry of this domain in this log. Absent in the first. */
  prev?: string
  sigs: LogSignature[]
}

export type LogEntryBody = Omit<LogEntry, 'sigs'>

// ---------------------------------------------------------------------------------------------
// The payment commitment (section 14.3)

/** 32 random bytes for trust.logSalt. A new one with every change of the accounts. */
export function newLogSalt(): string {
  return b64u(randomBytes(32))
}

/**
 * SHA-256 over "BIX1L-payment\n" and the canonical form of { domain, ibans, salt }: the IBANs upper
 * case without spaces, unique and sorted. Without the salt, which only holders of the file have, the
 * commitment cannot be tested against guessed IBANs.
 */
export function paymentCommitment(domain: string, ibans: string[], salt: string): string {
  if (!SALT.test(salt)) throw new Error('logSalt must be 32 bytes in canonical base64url (43 characters)')
  const list = [...new Set(ibans.map((i) => i.toUpperCase().replace(/[^A-Z0-9]/g, '')))].sort()
  if (!list.length) throw new Error('no IBAN to commit to')
  return hex(sha256(utf8.encode(LOG_COMMIT_PREFIX + canonical({ domain: normalizeDomain(domain), ibans: list, salt }))))
}

/** The commitment of a file under a domain, or null if the file has no logSalt or no account. */
export function commitmentOf(p: BixPayload, domain: string): string | null {
  const ibans = (p.payment?.accounts ?? []).map((a) => a.iban)
  if (!p.trust?.logSalt || !ibans.length) return null
  return paymentCommitment(domain, ibans, p.trust.logSalt)
}

// ---------------------------------------------------------------------------------------------
// Entries (section 14.4)

export function entrySignedMessage(body: LogEntryBody | LogEntry): Uint8Array {
  const { sigs: _ignored, ...rest } = body as LogEntry
  return utf8.encode(LOG_ENTRY_PREFIX + canonical(rest))
}

/** The entry signed by each of the given 32-byte seeds (base64url). */
export function signEntry(body: LogEntryBody, privateKeys: string[]): LogEntry {
  body = { ...body, keys: [...body.keys].sort(), ...(body.revoked ? { revoked: [...body.revoked].sort() } : {}) }
  const msg = entrySignedMessage(body)
  const sigs = privateKeys.map((k) => {
    const priv = unb64u(k)
    return { key: b64u(ed25519.getPublicKey(priv)), sig: b64u(ed25519.sign(msg, priv)) }
  })
  return { ...body, sigs }
}

/** The leaf of the Merkle tree: the UTF-8 bytes of the canonical form of the whole entry. */
export function entryBytes(e: LogEntry): Uint8Array {
  return utf8.encode(canonical(e))
}

// ---------------------------------------------------------------------------------------------
// Merkle tree (RFC 6962 section 2.1, RFC 9162 section 2.1)

const cat = (...parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let o = 0
  for (const p of parts) {
    out.set(p, o)
    o += p.length
  }
  return out
}
const eq = (a: Uint8Array, b: Uint8Array): boolean => a.length === b.length && a.every((x, i) => x === b[i])

export function leafHash(leaf: Uint8Array): Uint8Array {
  return sha256(cat(Uint8Array.of(0), leaf))
}

export function nodeHash(left: Uint8Array, right: Uint8Array): Uint8Array {
  return sha256(cat(Uint8Array.of(1), left, right))
}

/** The largest power of two smaller than n (n > 1). */
const split = (n: number): number => {
  let k = 1
  while (k * 2 < n) k *= 2
  return k
}

/** MTH over leaf hashes. The root of the empty tree is SHA-256 of nothing. */
export function merkleRoot(leaves: Uint8Array[]): Uint8Array {
  if (leaves.length === 0) return sha256(new Uint8Array())
  if (leaves.length === 1) return leaves[0]
  const k = split(leaves.length)
  return nodeHash(merkleRoot(leaves.slice(0, k)), merkleRoot(leaves.slice(k)))
}

/** PATH(m, D[n]) of RFC 6962 section 2.1.1, over leaf hashes. */
export function inclusionProof(leaves: Uint8Array[], m: number): Uint8Array[] {
  if (m < 0 || m >= leaves.length) throw new Error('index outside the tree')
  if (leaves.length === 1) return []
  const k = split(leaves.length)
  return m < k ? [...inclusionProof(leaves.slice(0, k), m), merkleRoot(leaves.slice(k))] : [...inclusionProof(leaves.slice(k), m - k), merkleRoot(leaves.slice(0, k))]
}

function subproof(m: number, leaves: Uint8Array[], whole: boolean): Uint8Array[] {
  const n = leaves.length
  if (m === n) return whole ? [] : [merkleRoot(leaves)]
  const k = split(n)
  return m <= k ? [...subproof(m, leaves.slice(0, k), whole), merkleRoot(leaves.slice(k))] : [...subproof(m - k, leaves.slice(k), false), merkleRoot(leaves.slice(0, k))]
}

/** PROOF(m, D[n]) of RFC 6962 section 2.1.2, for 0 < m < n. */
export function consistencyProof(leaves: Uint8Array[], m: number): Uint8Array[] {
  if (m <= 0 || m >= leaves.length) throw new Error('need 0 < m < n')
  return subproof(m, leaves, true)
}

/** RFC 9162 section 2.1.3.2. */
export function verifyInclusion(leaf: Uint8Array, index: number, size: number, proof: Uint8Array[], root: Uint8Array): boolean {
  if (index < 0 || index >= size) return false
  let fn = index
  let sn = size - 1
  let r = leaf
  for (const p of proof) {
    if (sn === 0) return false
    if (fn % 2 === 1 || fn === sn) {
      r = nodeHash(p, r)
      if (fn % 2 === 0) while (fn % 2 === 0 && fn !== 0) {
        fn = Math.floor(fn / 2)
        sn = Math.floor(sn / 2)
      }
    } else r = nodeHash(r, p)
    fn = Math.floor(fn / 2)
    sn = Math.floor(sn / 2)
  }
  return sn === 0 && eq(r, root)
}

/** RFC 9162 section 2.1.4.2, for 0 < m < n. */
export function verifyConsistency(m: number, n: number, proof: Uint8Array[], rootM: Uint8Array, rootN: Uint8Array): boolean {
  if (m <= 0 || m >= n || proof.length === 0) return false
  const path = (m & (m - 1)) === 0 ? [rootM, ...proof] : proof
  let fn = m - 1
  let sn = n - 1
  while (fn % 2 === 1) {
    fn = Math.floor(fn / 2)
    sn = Math.floor(sn / 2)
  }
  let fr = path[0]
  let sr = path[0]
  for (const c of path.slice(1)) {
    if (sn === 0) return false
    if (fn % 2 === 1 || fn === sn) {
      fr = nodeHash(c, fr)
      sr = nodeHash(c, sr)
      if (fn % 2 === 0) while (fn % 2 === 0 && fn !== 0) {
        fn = Math.floor(fn / 2)
        sn = Math.floor(sn / 2)
      }
    } else sr = nodeHash(sr, c)
    fn = Math.floor(fn / 2)
    sn = Math.floor(sn / 2)
  }
  return sn === 0 && eq(fr, rootM) && eq(sr, rootN)
}

// ---------------------------------------------------------------------------------------------
// Checkpoints: C2SP tlog-checkpoint in a C2SP signed-note, Ed25519 (section 14.5)

/** The signature lines of a signed note start with U+2014 and a space. */
const SIG_MARK = '\u2014 '
const b64std = (b: Uint8Array): string => {
  const s = b64u(b).replace(/-/g, '+').replace(/_/g, '/')
  return s + '='.repeat((4 - (s.length % 4)) % 4)
}
const unb64std = (s: string): Uint8Array => {
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(s) || s.length % 4) throw new Error('not base64')
  const out = unb64u(s.replace(/=+$/, '').replace(/\+/g, '-').replace(/\//g, '_'))
  if (b64std(out) !== s) throw new Error('not canonical base64')
  return out
}

/** The 4-byte key hash of signed-note: SHA-256(name, "\n", 0x01, public key), first 4 bytes. */
export function noteKeyHash(name: string, publicKey: Uint8Array): Uint8Array {
  return sha256(cat(utf8.encode(name + '\n'), Uint8Array.of(1), publicKey)).slice(0, 4)
}

/** The verifier key string of signed-note: name+hash+base64(0x01 || key). */
export function noteVerifierKey(name: string, publicKey: string): string {
  const pub = unb64u(publicKey)
  return `${name}+${hex(noteKeyHash(name, pub))}+${b64std(cat(Uint8Array.of(1), pub))}`
}

/** The checkpoint text: origin, tree size, base64 root, each on its own line. */
export function checkpointText(origin: string, size: number, root: Uint8Array): string {
  if (!origin || /[\s+]/.test(origin)) throw new Error('an origin has no spaces and no +')
  return `${origin}\n${size}\n${b64std(root)}\n`
}

/** A signed note of the checkpoint, signed by the log key under the name `origin`. */
export function signCheckpoint(text: string, origin: string, privateKey: string): string {
  const priv = unb64u(privateKey)
  const pub = ed25519.getPublicKey(priv)
  const sig = ed25519.sign(utf8.encode(text), priv)
  return `${text}\n${SIG_MARK}${origin} ${b64std(cat(noteKeyHash(origin, pub), sig))}\n`
}

export interface Checkpoint {
  origin: string
  size: number
  root: Uint8Array
  text: string
}

/**
 * Open a signed checkpoint with the log's public key. Throws unless a signature line of that key
 * holds over the text and the text is a checkpoint of that origin. Lines of other signers (such as
 * witnesses) are kept out of the result and do not count.
 */
export function openCheckpoint(note: string, origin: string, publicKey: string): Checkpoint {
  const cut = note.lastIndexOf('\n\n')
  if (cut < 0 || !note.endsWith('\n')) throw new Error('not a signed note')
  const text = note.slice(0, cut + 1)
  const pub = unb64u(publicKey)
  const want = hex(noteKeyHash(origin, pub))
  let ok = false
  for (const line of note.slice(cut + 2, -1).split('\n')) {
    if (!line.startsWith(SIG_MARK)) throw new Error('a signature line must start with U+2014')
    const [name, b64] = line.slice(SIG_MARK.length).split(' ')
    if (name !== origin) continue
    const raw = unb64std(b64 ?? '')
    if (raw.length !== 68 || hex(raw.slice(0, 4)) !== want) continue
    if (ed25519.verify(raw.slice(4), utf8.encode(text), pub)) ok = true
  }
  if (!ok) throw new Error('no valid signature of the log key')
  const lines = text.slice(0, -1).split('\n')
  if (lines.length < 3 || lines[0] !== origin || !/^(0|[1-9][0-9]{0,15})$/.test(lines[1])) throw new Error('not a checkpoint of this log')
  const root = unb64std(lines[2])
  if (root.length !== 32) throw new Error('root is not 32 bytes')
  return { origin, size: Number(lines[1]), root, text }
}

// ---------------------------------------------------------------------------------------------
// Checking entries and a domain's history (sections 14.4 and 14.7)

const sameList = (a: string[] = [], b: string[] = []): boolean => canonical([...a].sort()) === canonical([...b].sort())

/**
 * The problems of an entry, given the previous entry of its domain in the same log (undefined for
 * the first). `reset` is true when no signature is by a key the previous entry had in force:
 * the domain started over with new keys.
 */
export function checkEntry(e: LogEntry, prev?: LogEntry): { problems: string[]; reset: boolean } {
  const out: string[] = []
  const bad = (m: string): void => void out.push(m)
  if (e.v !== 'BIX1L') bad('v')
  if (!LOG_KINDS.includes(e.kind)) bad('kind')
  try {
    if (normalizeDomain(e.domain) !== e.domain) bad('domain')
  } catch {
    bad('domain')
  }
  const keyList = (l: unknown, name: string, max: number): string[] => {
    if (!Array.isArray(l) || l.length < 1 || l.length > max || !l.every((k) => typeof k === 'string' && KEY.test(k))) {
      bad(name)
      return []
    }
    if (canonical(l) !== canonical([...new Set(l)].sort())) bad(`${name} not sorted or repeated`)
    return l
  }
  const keys = keyList(e.keys, 'keys', 8)
  const revoked = e.revoked === undefined ? [] : keyList(e.revoked, 'revoked', 8)
  if ((e.kind === 'key-revoke') !== (e.revoked !== undefined)) bad('revoked only and always in key-revoke')
  if (revoked.some((k) => keys.includes(k))) bad('a revoked key is still in keys')
  if (e.payment !== undefined && !HEX64.test(e.payment)) bad('payment')
  if (typeof e.issued !== 'string' || !TIME.test(e.issued)) bad('issued')
  if (prev ? e.prev === undefined : e.prev !== undefined) bad('prev')
  if (e.prev !== undefined && prev && e.prev !== hex(leafHash(entryBytes(prev)))) bad('prev is not the previous entry of the domain')
  if (prev && e.issued < prev.issued) bad('issued before the previous entry')
  const allowed = new Set(Object.keys(e))
  for (const k of allowed) if (!['v', 'kind', 'domain', 'keys', 'revoked', 'payment', 'issued', 'prev', 'sigs'].includes(k)) bad(`unknown member ${k}`)

  // Kind rules: a key entry never changes the payment commitment; a payment entry never changes the keys.
  const before = prev?.keys ?? []
  if (!prev && e.kind !== 'key-publish') bad('the first entry of a domain is key-publish')
  if (prev) {
    if (e.kind === 'payment-change') {
      if (!sameList(keys, before)) bad('payment-change changes the keys')
      if (e.payment === prev.payment) bad('payment-change keeps the payment')
    } else if (e.payment !== prev.payment) bad(`${e.kind} changes the payment`)
    if (e.kind === 'key-publish' && !(before.every((k) => keys.includes(k)) && keys.length > before.length)) bad('key-publish only adds keys')
    if (e.kind === 'key-rotate' && sameList(keys, before)) bad('key-rotate keeps the keys')
    if (e.kind === 'key-revoke' && !revoked.every((k) => before.includes(k))) bad('revokes a key that was not in force')
  }

  // Signatures: 1 to 4, each by a key in force after the entry or, if not revoked here, before it.
  const sigs = Array.isArray(e.sigs) ? e.sigs : []
  if (sigs.length < 1 || sigs.length > 4) bad('sigs')
  if (new Set(sigs.map((s) => s.key)).size !== sigs.length) bad('a key signs twice')
  const msg = entrySignedMessage(e)
  for (const s of sigs) {
    if (!keys.includes(s.key) && !(before.includes(s.key) && !revoked.includes(s.key))) bad('signed by a key not in force')
    try {
      if (!ed25519.verify(unb64u(s.sig), msg, unb64u(s.key))) bad('a signature does not hold')
    } catch {
      bad('a signature does not hold')
    }
  }
  if (!sigs.some((s) => keys.includes(s.key))) bad('no signature by a key in force after the entry')
  const reset = !!prev && !sigs.some((s) => before.includes(s.key) && !revoked.includes(s.key))
  return { problems: out, reset }
}

export type LogHistoryStatus = 'not-logged' | 'invalid' | 'match' | 'outdated' | 'not-in-log' | 'no-commitment'

export interface LogHistory {
  domain: string
  status: LogHistoryStatus
  /** match: the issued time of the entry that brought in the file's commitment. */
  since?: string
  /** match: true if that entry is a payment-change, false if it is the domain's first entry. */
  changed?: boolean
  problem?: string
  warnings: { code: string; text: string }[]
}

const days = (from: string, to: string): number => (Date.parse(to) - Date.parse(from)) / 86_400_000

/**
 * Judge a file against the entries of its domain in one log, oldest first, each already proven
 * included in a checkpoint the receiver trusts. `signerKeys` are the keys of the file's signatures
 * that held. `now` is an ISO time; `recentDays` the window of section 14.7.
 */
export function checkHistory(domain: string, entries: LogEntry[], file: { payload: BixPayload; signerKeys?: string[] }, now: string, recentDays = LOG_RECENT_DAYS): LogHistory {
  const d = normalizeDomain(domain)
  const res = (status: LogHistoryStatus, more: Partial<LogHistory> = {}): LogHistory => ({ domain: d, status, warnings: [], ...more })
  const c = commitmentOf(file.payload, d)
  if (!entries.length) return res('not-logged')
  const resets: string[] = []
  for (let i = 0; i < entries.length; i++) {
    if (entries[i].domain !== d) return res('invalid', { problem: `entry ${i} is for ${entries[i].domain}`, warnings: [{ code: 'log-history-invalid', text: `The log returned an entry of another domain for ${d}. Take nothing from this log.` }] })
    const { problems, reset } = checkEntry(entries[i], entries[i - 1])
    if (problems.length) return res('invalid', { problem: `entry ${i}: ${problems[0]}`, warnings: [{ code: 'log-history-invalid', text: `The log history of ${d} does not hold (entry ${i}: ${problems[0]}). Take nothing from this log, and report it.` }] })
    if (reset) resets.push(entries[i].issued)
  }
  const warnings: LogHistory['warnings'] = []
  const revoked = new Set(entries.flatMap((e) => e.revoked ?? []))
  const hit = (file.signerKeys ?? []).filter((k) => revoked.has(k))
  if (hit.length) warnings.push({ code: 'key-revoked-in-log', text: `The key that signed this file was revoked by ${d} in the log. Treat the file as invalid.` })
  const lastReset = resets[resets.length - 1]
  if (lastReset && days(lastReset, now) < recentDays) warnings.push({ code: 'log-key-reset', text: `${d} started over with new keys on ${lastReset.slice(0, 10)}, without a signature of its earlier keys. Confirm by phone, on a number you already know, before you pay to an account that is new to you.` })
  if (c === null) return res('no-commitment', { warnings })
  const last = entries[entries.length - 1]
  if (last.payment === c) {
    let i = entries.length - 1
    while (i > 0 && entries[i - 1].payment === c) i--
    const since = entries[i].issued
    const changed = entries[i].kind === 'payment-change'
    if (changed && days(since, now) < recentDays) warnings.push({ code: 'payment-changed-recently', text: `${d} changed its bank details on ${since.slice(0, 10)}, less than ${recentDays} days ago. Confirm by phone, on a number you already know, before the first payment to the new account.` })
    return res('match', { since, changed, warnings })
  }
  if (entries.some((e) => e.payment === c)) {
    warnings.push({ code: 'payment-outdated-in-log', text: `${d} has changed its bank details since this file. Ask for its current file on a way you already know before you pay.` })
    return res('outdated', { warnings })
  }
  warnings.push({ code: 'payment-not-in-log', text: `The bank details of this file are not among those ${d} has logged. Stop. Confirm by phone, on a number you already know, before you pay.` })
  return res('not-in-log', { warnings })
}
