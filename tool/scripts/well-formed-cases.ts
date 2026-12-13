// The well-formedness vectors of test/vectors.json: small files that a reader must accept, and
// small files it must refuse at a given path. Each case is checked here against the reference
// tool before it is written, and test/check_vectors.py checks it again on its own.

import { newKey, payloadHash, validate, type BixFile, type BixPayload, type BixVersion } from '../src/bix.ts'

const seed = (start: number): Uint8Array => Uint8Array.from({ length: 32 }, (_, i) => start + i)
const DOC_KEY = newKey(seed(64))

const base = (): BixPayload => ({
  meta: { issued: '2026-12-12', revision: 1 },
  entity: { name: 'Beispiel GmbH', address: { line1: 'Beispielweg 1', postCode: '12345', city: 'Musterstadt', country: 'DE' } },
})

/** One payload that uses every member 1.1 adds. */
function every11(): BixPayload {
  const p = base()
  p.entity.representatives = ['Erika Beispiel']
  p.entity.powers = [{ name: 'Erika Beispiel', capacity: 'director', scope: 'sole', keys: [{ alg: 'Ed25519', kid: DOC_KEY.kid, key: DOC_KEY.public, from: '2026-12-01' }] }]
  p.einvoice = { receive: { email: 'rechnung@beispiel.example', orders: { numberRequired: true, references: ['BT-13', 'BT-11'], via: ['email', 'portal'], url: 'https://lieferanten.beispiel.example' } } }
  p.payment = { accounts: [{ iban: 'DE02100100100006820101' }], termsDays: 30, discounts: [{ percent: '3', days: 7 }, { percent: '2.25', days: 14 }], methods: ['sepa-credit-transfer', 'epc-qr'] }
  p.contacts = [{ role: 'invoicing', email: 'buchhaltung@beispiel.example', emails: [{ value: 'mahnwesen@beispiel.example', label: 'Mahnwesen' }], phone: '+49 30 1234567-20', phones: [{ value: '+49 170 1234567', label: 'mobile' }] }]
  p.channels = { email: 'info@beispiel.example', emails: [{ value: 'angebote@beispiel.example', label: 'Angebote' }], phone: '+49 30 1234567-0', phones: [{ value: '+49 30 1234567-99', label: 'office' }], fax: '+49 30 1234567-9' }
  p.documents = [
    { type: 'de-freistellung-48b', issuer: 'Finanzamt Musterstadt', number: 'FB-0001', validFrom: '2026-01-01', validUntil: '2028-12-31', hash: 'a'.repeat(64) },
    { type: 'liability-insurance', issuer: 'Muster Versicherung AG', number: 'BHV-1', validUntil: '2027-12-31', coverage: { amount: '5000000.00', currency: 'EUR' } },
    { type: 'gdpr-dpa', url: 'https://www.beispiel.example/avv.pdf', hash: 'b'.repeat(64), serverCountries: ['DE', 'AT'] },
  ]
  p.places = [{ role: 'delivery', name: 'Lager', address: { line1: 'Hafenstraße 9', city: 'Musterstadt', country: 'DE' }, gln: '4012345000030', hours: 'Mo-Fr 07:00-15:30; PH off', note: 'Tor 3' }]
  return p
}

type Change = (p: any, f: any) => void
interface Spec {
  name: string
  reader?: BixVersion
  bix?: string
  payload: () => BixPayload
  change?: Change
  /** The path a reader must report; absent for a file that must be accepted. */
  problem?: string
}

const SPECS: Spec[] = [
  { name: '1.0 file, 1.1 reader', payload: base },
  { name: 'every 1.1 member', payload: every11 },
  { name: '1.1 file, 1.0 reader: new members ignored', reader: '1.0', payload: every11 },
  { name: '1.1 file, 1.0 reader: the 1.0 part still checked', reader: '1.0', payload: every11, change: (p) => (p.entity.name = ''), problem: '$.payload.entity.name' },
  { name: '1.2 file, 1.1 reader: unknown member ignored', bix: '1.2', payload: every11, change: (p) => (p.channels.chat = 'x') },
  { name: '1.2 file, 1.1 reader: 1.1 rules still apply', bix: '1.2', payload: every11, change: (p) => (p.places[0].gln = '4012345000031'), problem: '$.payload.places[0].gln' },
  { name: '1.1 member in a file that says 1.0', bix: '1.0', payload: every11, problem: '$.payload.documents' },
  { name: 'version 2.0', bix: '2.0', payload: base, problem: '$.bix' },
  { name: 'phones without phone', payload: every11, change: (p) => delete p.channels.phone, problem: '$.payload.channels.phones' },
  { name: 'emails without email in a contact', payload: every11, change: (p) => delete p.contacts[0].email, problem: '$.payload.contacts[0].emails' },
  { name: 'singular phone repeated in the list, other spacing', payload: every11, change: (p) => (p.channels.phones[0].value = '+49 (30) 1234567 0'), problem: '$.payload.channels.phones[0].value' },
  { name: 'fax repeated in phones', payload: every11, change: (p) => (p.channels.phones[0].value = '+49 30 1234567-9'), problem: '$.payload.channels.phones[0].value' },
  { name: 'singular e-mail repeated in the list, other case', payload: every11, change: (p) => (p.contacts[0].emails[0].value = 'Buchhaltung@Beispiel.example'), problem: '$.payload.contacts[0].emails[0].value' },
  { name: 'the same number twice in the list', payload: every11, change: (p) => p.contacts[0].phones.push({ value: '+49 170 1234567' }), problem: '$.payload.contacts[0].phones[1].value' },
  { name: 'empty label', payload: every11, change: (p) => (p.channels.phones[0].label = ''), problem: '$.payload.channels.phones[0].label' },
  { name: 'document hash in upper case', payload: every11, change: (p) => (p.documents[0].hash = 'A'.repeat(64)), problem: '$.payload.documents[0].hash' },
  { name: 'document hash too short', payload: every11, change: (p) => (p.documents[0].hash = 'a'.repeat(40)), problem: '$.payload.documents[0].hash' },
  { name: 'document valid until before valid from', payload: every11, change: (p) => (p.documents[0].validUntil = '2025-12-31'), problem: '$.payload.documents[0].validUntil' },
  { name: 'document date not in the calendar', payload: every11, change: (p) => (p.documents[0].validFrom = '2026-02-30'), problem: '$.payload.documents[0].validFrom' },
  { name: 'document without type', payload: every11, change: (p) => delete p.documents[1].type, problem: '$.payload.documents[1].type' },
  { name: 'server country in lower case', payload: every11, change: (p) => (p.documents[2].serverCountries = ['de']), problem: '$.payload.documents[2].serverCountries[0]' },
  { name: 'fraction: discount percent as a number', payload: every11, change: (p) => (p.payment.discounts[0].percent = 2.5), problem: '$.payload.payment.discounts[0].percent' },
  { name: 'fraction: coverage amount as a number', payload: every11, change: (p) => (p.documents[1].coverage.amount = 5000000.5), problem: '$.payload' },
  { name: 'amount with a decimal comma', payload: every11, change: (p) => (p.documents[1].coverage.amount = '5.000.000,00'), problem: '$.payload.documents[1].coverage.amount' },
  { name: 'amount with three decimals', payload: every11, change: (p) => (p.documents[1].coverage.amount = '1.005'), problem: '$.payload.documents[1].coverage.amount' },
  { name: 'discount of zero percent', payload: every11, change: (p) => (p.payment.discounts[0].percent = '0'), problem: '$.payload.payment.discounts[0].percent' },
  { name: 'discount days beyond the payment term', payload: every11, change: (p) => (p.payment.discounts[1].days = 31), problem: '$.payload.payment.discounts[1].days' },
  { name: 'the same discount days twice', payload: every11, change: (p) => (p.payment.discounts[1].days = 7), problem: '$.payload.payment.discounts[1].days' },
  { name: 'payment method in upper case', payload: every11, change: (p) => (p.payment.methods = ['SEPA']), problem: '$.payload.payment.methods[0]' },
  { name: 'order reference that is not a BT number', payload: every11, change: (p) => (p.einvoice.receive.orders.references = ['Bestellnummer']), problem: '$.payload.einvoice.receive.orders.references[0]' },
  { name: 'GLN check digit', payload: every11, change: (p) => (p.places[0].gln = '4012345000031'), problem: '$.payload.places[0].gln' },
  { name: 'place without address', payload: every11, change: (p) => delete p.places[0].address, problem: '$.payload.places[0].address' },
  { name: 'receiving hours over two lines', payload: every11, change: (p) => (p.places[0].hours = 'Mo-Fr 07:00-12:00\nSa 08:00-10:00'), problem: '$.payload.places[0].hours' },
  { name: 'power for someone not among the representatives', payload: every11, change: (p) => (p.entity.powers[0].name = 'Max Beispiel'), problem: '$.payload.entity.powers[0].name' },
  { name: 'power without representatives', payload: every11, change: (p) => delete p.entity.representatives, problem: '$.payload.entity.powers[0].name' },
  { name: 'document key with a wrong key ID', payload: every11, change: (p) => (p.entity.powers[0].keys[0].kid = '0000000000000000'), problem: '$.payload.entity.powers[0].keys[0].kid' },
  { name: 'document key of another algorithm', payload: every11, change: (p) => (p.entity.powers[0].keys[0].alg = 'RS256'), problem: '$.payload.entity.powers[0].keys[0].alg' },
  { name: 'draft 3: logSalt for the transparency log', payload: base, change: (p) => (p.trust = { domain: 'beispiel.example', logSalt: 'gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp8' }) },
  { name: 'draft 3: logSalt in a file that says 1.0', bix: '1.0', payload: base, change: (p) => (p.trust = { logSalt: 'gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp8' }), problem: '$.payload.trust.logSalt' },
  { name: 'draft 3: logSalt of 16 bytes', payload: base, change: (p) => (p.trust = { logSalt: 'AAECAwQFBgcICQoLDA0ODw' }), problem: '$.payload.trust.logSalt' },
  { name: 'draft 3: logSalt not canonical base64url', payload: base, change: (p) => (p.trust = { logSalt: 'gIGCg4SFhoeIiYqLjI2Oj5CRkpOUlZaXmJmam5ydnp9' }), problem: '$.payload.trust.logSalt' },
  { name: 'limit without currency', payload: every11, change: (p) => (p.entity.powers[0].limit = { amount: '10000.00' }), problem: '$.payload.entity.powers[0].limit.currency' },
]

export interface WellFormedCase {
  name: string
  reader: BixVersion
  file: BixFile
  /** For a file that must be accepted: its content hash. */
  hash?: string
  /** For a file that must be refused: a path the reader must report. */
  problem?: string
}

export function wellFormedCases(): WellFormedCase[] {
  return SPECS.map((c) => {
    const payload = c.payload()
    const file = { bix: c.bix ?? (c.name.startsWith('1.0 file') ? '1.0' : '1.1'), payload } as BixFile
    c.change?.(payload, file)
    const reader = c.reader ?? '1.1'
    const problems = validate(file, { reader })
    if (c.problem ? !problems.some((p) => p.path === c.problem) : problems.length) throw new Error(`well-formed case "${c.name}": ${JSON.stringify(problems)}`)
    return c.problem ? { name: c.name, reader, file, problem: c.problem } : { name: c.name, reader, file, hash: payloadHash(payload) }
  })
}
