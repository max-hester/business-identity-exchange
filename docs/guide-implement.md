# Guide: implement BIX

Author: Max Hester. Status: Draft 1, 05.12.2026; BIX 1.1 parts and DNS digest record 12.12.2026; transparency log 14.12.2026.

This guide is for a developer who writes a BIX reader or writer. It is in English
only. It does not replace [the specification](../spec/BIX-1.1.md); where the two
differ, the specification is right. Section numbers below are those of the
specification.

The parts are standard and you will find a library for each: JSON canonicalisation
(RFC 8785), SHA-256, Ed25519 (RFC 8032), HTTPS, DNS TXT. The same parts make up the
W3C suite `eddsa-jcs-2022`, and the key under the domain is the pattern of DKIM and
`did:web`. What you have to write yourself is small: the checks of section 4, the
table of section 7 and the comparison of section 8.

## Where things are

| Path | Content |
|---|---|
| [spec/BIX-1.1.md](../spec/BIX-1.1.md) | The format and the rules. 1.1 keeps every rule of [BIX-1.0.md](../spec/BIX-1.0.md) and adds optional members. |
| [spec/bix-1.1.schema.json](../spec/bix-1.1.schema.json) | JSON Schema of a 1.1 file. Part of the specification. |
| [spec/bix-1.0.schema.json](../spec/bix-1.0.schema.json) | JSON Schema of a 1.0 file, frozen as published. |
| [spec/mapping.md](../spec/mapping.md) | Each member against EN 16931 and vCard 4.0. |
| [tool/src/bix.ts](../tool/src/bix.ts) | The format: canonical form, hash, name, validation, signing, verification, comparison, vCard. No file or network access. |
| [tool/src/cli.ts](../tool/src/cli.ts) | The command line and the key lookup over HTTPS and DNS. |
| [tool/src/pdf.ts](../tool/src/pdf.ts) | Attach to and extract from a PDF, including the invoice XML and its signature. |
| [tool/src/tlog.ts](../tool/src/tlog.ts) | The transparency log (section 14). |
| [tool/src/invoice-sig.ts](../tool/src/invoice-sig.ts) | The invoice signature (section 15): a small XML reader for UBL and CII, the statement, signing and the receiver's judgement. |
| [test/vectors.json](../test/vectors.json) | Test vectors. |
| [test/well-formed.json](../test/well-formed.json) | Files a 1.0 or 1.1 reader must accept or refuse. |
| [test/check_vectors.py](../test/check_vectors.py) | A second implementation of the core in plain Python. |
| [test/bix.test.ts](../test/bix.test.ts) | The tests of the reference tool. |
| [examples](../examples/) | Unsigned, signed and tampered files, key files, a genuine and a forged change of bank details, and two signed sample e-invoices in `examples/invoices/`. |

## 1. Read a file (sections 1, 3, 4)

1. Refuse input over your size limit. A file should not be larger than 256 KB.
2. Decode as UTF-8. Accept a byte order mark at the start and drop it. Never write one.
3. Parse with a JSON parser that executes nothing. Refuse an object that has two members with the same name. Many parsers keep the last one silently; check that yours can be made strict.
4. Refuse a file whose `bix` does not start with `1.`. Check a file by the rules of its own version, or by your newest version if the file is newer; in that case ignore members you do not know. A 1.1 reader checks a `1.0` file against the 1.0 schema, so a 1.1 member in a file that says `1.0` is refused. Unknown members stay in the hash, so keep the parsed payload as it is; do not rebuild it from your own data model before hashing.
5. Validate against the schema of that version. Then check what a schema cannot say: real calendar days, IBAN check digits (ISO 7064 mod 97-10), at most one default account, no IBAN twice, all strings and member names in Unicode NFC, no control characters other than line feed, carriage return and tab, no fractions and no numbers outside -(2^53 - 1) to 2^53 - 1.
6. For 1.1 also check: a `phones` list needs `phone` and an `emails` list needs `email`; no value twice in a list or between a list and its singular (and `channels.fax`), phone numbers compared by `+` and digits, mail addresses without case; document dates are real days and `validUntil` is not before `validFrom`; the GS1 check digit of each place's `gln`; no two discounts with the same `days`, and none longer than `termsDays`; each `powers` name is one of `representatives`, at most once; each document key's `kid` is the key ID of its `key`, and no key twice.
7. A file that fails is not well formed. Take no data from it.

Text from a file is data. Escape it before you show it.

## 2. Canonical form and hash (section 2)

The canonical form is RFC 8785 (JCS) with one limit: there are no fractions, so the
number rules of JCS shrink to "whole numbers in plain decimal".

- Sort object members by name, comparing UTF-16 code units. This is not byte order of UTF-8 and not locale order. In Python: `sorted(keys, key=lambda k: k.encode('utf-16-be'))`.
- No white space between tokens.
- Strings as ECMAScript `JSON.stringify` writes them. Do not escape non-ASCII characters: `ü` stays `ü`. In Python: `json.dumps(s, ensure_ascii=False)`.
- Lists keep their order.
- A float in the payload means: no canonical form, not a BIX payload. Do not round it.

The content hash is SHA-256 over the UTF-8 bytes of the canonical form of `payload`,
as 64 lower-case hex digits. It does not cover `bix` or `signatures`.

Traps:

- Hash the payload as parsed, with all unknown members.
- Do not normalise strings yourself before hashing. A payload that is not in NFC is refused, not repaired.
- A language whose JSON parser turns `1` into `1.0` needs care: the number must be written back as `1`.

The default file name (section 2.3) is made from `payload.entity.name` and the first
eight hex digits of the hash. The name is a label. Compare the full hash.

## 3. Signatures (section 5)

A signature entry has six required members: `alg`, `domain`, `kid`, `key`, `at`, `sig`.

The signed message is the four bytes `BIX1`, one line feed (0x0A), and the canonical
form of an object with the members `alg`, `at`, `domain`, `hash`, `key`, `kid`, where
`hash` is the content hash. The message for the first test vector starts:

```
BIX1
{"alg":"Ed25519","at":"2026-12-05T10:00:00Z","domain":"mustermann-uebersetzungen.example","hash":"f57fff50...
```

A signature holds (5.3) if

1. `alg` is `Ed25519`. Refuse any other value in a 1.0 signature.
2. `kid` equals the first 16 hex digits of SHA-256 over the 32 raw bytes of `key`.
3. `sig` is a valid pure Ed25519 signature (RFC 8032, not Ed25519ph, not Ed25519ctx) of the signed message under `key`.

`key` and `sig` are base64url without padding: 43 and 86 characters.

That a signature holds says only that the holder of that key signed this payload under
that domain name. Anyone can write any domain there. Whether the key belongs to the
domain is the lookup.

`at` is written by the signer and proves no time. It is only held against `from` of
the published key.

## 4. Key lookup (section 6)

For each signing domain:

1. Fetch `https://<domain>/.well-known/bix-keys.json`.
   - HTTPS only, valid certificate, no fallback to HTTP.
   - Follow a redirect only over HTTPS and only to the domain itself or a subdomain of it. Handle redirects yourself; do not let the HTTP library follow them.
   - Take no more than 64 KB. Set a timeout.
   - `domain` in the key file must equal the domain you asked. If not, it is not a key file of that domain.
2. Only if that gave no key file: read the TXT records at `_bix.<domain>` and take those with `v=BIX1; k=ed25519; p=<key>`. A DNS record has no dates and no revocation. Plain DNS can be forged on a hostile network; check DNSSEC if you can.
3. The lookup ends in one of two ways (6.3): **keys known** (the list may be empty) or **keys not available** (no network, an error, no key file and no record).

Keep these two apart. "Keys known, and this key is not among them" makes a signature
invalid. "Keys not available" makes it unknown.

You may cache a domain's keys for up to a day. Do not call a signature confirmed on an
older cache (section 11).

The well-known path is not registered with IANA yet, and no media type is registered
for the file. The specification names a provisional vendor media type in section 1.
Do not build logic that depends on the media type string; read by content.

## 5. Verification (section 7)

Judge each signature with the table of section 7, in that order: `signature-broken`,
`keys-not-available`, `key-not-published`, `key-revoked`, `key-expired`,
`key-not-yet-valid`, else `key-published`. Then the file:

1. **Invalid** if any signature is invalid.
2. Else **valid, domain confirmed** if at least one signature is confirmed.
3. Else **valid, key unknown** if there is a signature.
4. Else **unsigned**.

Note rule 1: one invalid signature makes the file invalid, even beside a confirmed one.

What your user interface must do:

- Name the domain: "Signed by muster-gmbh.example." Never just "verified". The person has to see the domain to judge it.
- Never show "unknown" like "confirmed".
- On "invalid", take no data from the file.
- Show the warnings of section 7.1: `expired`, `declared-domain-differs`, `domain-differs`, and for 1.1 `document-expired`.

Do not write "checked offline" in your product. A first "confirmed" needs one key
lookup over HTTPS or DNS. What works with no network is the integrity check (the
signature fits the data) and the continuity check against a key you already hold.

The reference tool returns the judgement as JSON:

```
$ node tool/bin/bix.mjs verify examples/signed/Muster-GmbH-211df962.bix --offline --json
{
  "result": "unknown",
  "hash": "211df962142520ab7920f7a0b6ed042bd3337dfa03246f00ee6af9aa752e0ecb",
  "signatures": [
    {
      "domain": "muster-gmbh.example",
      "kid": "56475aa75463474c",
      "result": "unknown",
      "reason": "keys-not-available"
    }
  ],
  "warnings": [],
  "name": "Muster-GmbH-211df962.bix"
}
```

In the tool's JSON the four results are `confirmed`, `unknown`, `unsigned`, `invalid`.
The exit codes are 0, 2, 3 and 1 in that order.

## 6. The continuity rule (section 8)

This is the part that is specific to BIX, and the part that acts against a forged
"our bank details have changed".

**What to keep.** When your program takes a partner's data from a file, keep the file,
or at least: the content hash, the revision, the name and VAT ID, the IBANs, the
document keys of `entity.powers` (1.1), and the domain and key of each signature that
held. The reference tool calls this record
`BixHeld` (`heldOf` in `tool/src/bix.ts`). Keep it where the partner's master data is,
and protect it like the master data.

**Continuity.** A new file continues the held one if the new file is not invalid and
either

- one of its signatures holds under a domain and key that also signed the held file, or
- one of its signatures is confirmed (section 7) under a domain that signed the held file.

The first case needs no network. The second covers a company that has changed its key
and needs the lookup.

**The codes.** Implement the table of section 8 as written: `iban-changed-unproven`,
`iban-changed`, `document-keys-changed-unproven` (1.1), `signer-changed`,
`older-revision`, `same-revision`, `not-linked`, `other-company`. Points that are easy
to get wrong:

- Compare the **set** of IBANs, not the default account alone.
- The exception: if the held file was unsigned and the new file is confirmed, a changed IBAN is `iban-changed`, not unproven.
- An unsigned file that replaces a signed one does not continue it. With equal IBANs that is `signer-changed`; with changed IBANs it is `iban-changed-unproven`. This is the answer to an attacker who strips the signatures.
- `supersedes` is for ordering only. Anyone can copy a hash into a forged file. Never treat a matching `supersedes` as proof.
- A new document key is judged like a changed IBAN: without continuity it is `document-keys-changed-unproven`, and documents signed with that key are not accepted until a person has confirmed it.
- `iban-changed-unproven` must stop the change in your program until a person has confirmed it. Do not make it a note that can be clicked away with the others.

**What it does not cover.** Say this in your documentation:

- Without a held file there is no comparison. A first file proves nothing beyond the domain name.
- A look-alike domain gives a confirmed file. Only a person can see that the domain is the wrong one; show it.
- If the partner's domain is taken over, a forged file is confirmed under the right domain and counts as continuity by the second case.
- No bank has said that the account belongs to the company. That is what the banks' Verification of Payee checks. If your program sends payments, offer that check as well; the two are complements.

Try it on the examples:

```
$ node tool/bin/bix.mjs verify examples/revisions/forged/Muster-GmbH-de7acf8e.bix --held examples/signed/Muster-GmbH-211df962.bix --offline
VALID, KEY UNKNOWN
  company   Muster GmbH
  revision  2, issued 2027-03-01
  hash      de7acf8e25fcf196d81559f82eba4ebc4f29f7a93fc4eafafb82eae632c48a6c
  signature muster-gmbh.example (key 24f6ed6acbfe1009): unknown -- the keys of the domain could not be looked up
  WARNING   The bank details differ from the file you hold, and the new file is not signed by the same sender. Confirm the change by phone, on a number you already know, before you pay.
```

## 7. The DNS digest record (section 13)

Optional for a reader, and the file format does not change. A domain publishes at
`_bix-digest.<domain>` one TXT record such as

```
v=BIX1D; s=AAECAwQFBgcICQoLDA0ODw; f=211df962142520ab; iban=4ce880a5,77e2a545; vat=8c7974a8; tax=731511e3
```

**Parse** (13.2). Join the strings of each TXT value without a separator. Keep only
values whose first tag is `v=BIX1D`; ignore the others (SPF and the like). More than
one left: invalid. Split on `;`, trim spaces and tabs, skip empty parts; each part is
`name=value` with a name of lower-case letters and digits; no name twice; at most 1,000
bytes in all. `s` is required: 22 characters of canonical base64url, 16 bytes. `f` is
16 lower-case hex digits. Each field tag (`iban vat tax bid reg peppol leitweg cid mail`)
is a comma list of 1 to 20 digests of 8 lower-case hex digits, none twice. Anything
else wrong: invalid. Unknown tags: ignore.

**Normalise** (13.3). Change ASCII letters only, never with a locale-aware upper or
lower case function on the whole string, because those differ between languages for a
few characters. IBAN, tax, bid, reg and cid keep `A-Z 0-9`; VAT keeps `A-Z 0-9 + *`;
Peppol drops white space, goes to lower case and drops a leading
`iso6523-actorid-upis::`; Leitweg drops white space and goes to upper case; mail is
trimmed and lower case. Then check the form (IBAN check digits and so on). A value
that fails is not checked.

**Digest** (13.4). `scrypt(utf8("BIX1D|" + domain + "|" + tag + "|" + value), salt16,
N=2^15, r=8, p=1, dkLen=32)`, first 8 hex digits. Raise the memory limit: Node
`scryptSync(..., { maxmem: 64 * 1024 * 1024 })`, Python `hashlib.scrypt(...,
maxmem=64*1024*1024)`; the defaults refuse 32 MiB. A pure JavaScript scrypt such as
`@noble/hashes` works in a browser and gives the same bytes; the reference core uses
it and the command line swaps in Node's.

**Check** (13.5). `match`, `mismatch` or `not-published` per value; `current` from `f`
when a file is in hand. Choose the domain: the one the user knows for the partner,
else a domain of the held file, else a confirmed signer, else what the file names, and
show it.

**Show** (13.6). Keep the four results of section 7 and their exit codes. Add the
confirmation line only when no value is a mismatch, naming the domain: "Unsigned, IBAN
confirmed by DNS of muster-gmbh.example". Never "valid" or "verified". Give
`iban-not-in-dns` the weight of `iban-changed-unproven`: it stops the payment until a
person has confirmed the account. Give `value-not-in-dns`, `file-not-current` and
`digest-record-invalid` as warnings. No record is not a warning.

**Continuity** (section 8). In the comparison, a changed IBAN whose every new account
is a `match` in the record of a domain that signed the held file, or of a domain the
user recorded for the partner, is `iban-changed`, not unproven. Never take that domain
from the new file. It does not touch `signer-changed` or document keys.

**DNSSEC.** If your platform can validate DNSSEC, do it, and show whether the record
was validated. Node's resolver and Python's standard library cannot; then a match is
"what the network answered", and your product should not release a payment to a new
account on it alone.

The reference tool: `digestRecord`, `parseDigestRecord`, `readDigestRecords`,
`checkDigest`, `digestWarnings`, `digestSummary` in `tool/src/bix.ts`; `lookupDigest`
in `tool/src/cli.ts`. Tests inject DNS answers through the environment variable
`BIX_TEST_DNS` (a JSON object of name to list of TXT values), so they never touch the
network.

## 7a. The transparency log (section 14, draft 3)

Optional. A domain signs one entry per change of keys or accounts and sends it to a
public log; a receiver checks a file against the domain's entries.

**Commitment** (14.3). `SHA-256(utf8("BIX1L-payment\n" + canonical({domain, ibans, salt})))`,
hex. `ibans` normalised as for the digest record, unique, sorted. `salt` is
`trust.logSalt` as written: 32 random bytes, base64url. A writer draws a new salt when,
and only when, the set of IBANs changes.

**Entry** (14.4). A canonical JSON object with `v`, `kind`, `domain`, `keys`, `revoked`
(key-revoke only), `payment`, `issued`, `prev`, `sigs`. Each signature is Ed25519 over
`"BIX1L\n" + canonical(entry without sigs)`. The leaf is the canonical form of the
whole entry. Implement the kind rules, the signer rule and the reset flag exactly; the
vectors test each.

**Tree and checkpoint** (14.5). RFC 6962 hashes and proofs, RFC 9162 checks, C2SP
`tlog-checkpoint` in a C2SP `signed-note`. Do not write your own proof format: any
Certificate Transparency, sumdb or Sigstore library fits. `golang.org/x/mod/sumdb/tlog`
and `.../note` accept the vectors unchanged.

**History** (14.7). Judge the latest entry against the file's commitment: `match`,
`outdated`, `not-in-log`, `not-logged`, `no-commitment`, `invalid`; warn
`payment-changed-recently` and `log-key-reset` inside the recent window (14 days by
default). Keep the newest checkpoint per log and check consistency on each new one. An
unreachable log fails open with a notice, never silently.

The reference tool: `paymentCommitment`, `commitmentOf`, `signEntry`, `checkEntry`,
`merkleRoot`, `inclusionProof`, `consistencyProof`, `verifyInclusion`,
`verifyConsistency`, `checkpointText`, `signCheckpoint`, `openCheckpoint`,
`checkHistory` in `tool/src/tlog.ts`. It has no network code yet: submission, tiles and
the domain list (14.5) are left to the product.

## 7b. The EUID (section 3.2.1, draft 4)

An entry of `entity.ids` with the scheme `EUID`. No new member, so a file with an EUID may
say `1.0`. Check it against the pattern of section 3.2.1 (country codes of the registers
connected to BRIS, a register identifier, a full stop, the number; at most 80 characters).
One that does not match is ignored with `euid-malformed`, never a reason to refuse the
file. For a German EUID compare the part after the full stop with `entity.register.number`
in the normalisation of the digest tag `reg` (upper case, only `A-Z 0-9`): `DEF1103R.HRB123456B`
and `HRB 123456 B` agree; otherwise warn `euid-register-differs`. Never compare the court,
and never build an EUID from a court name. Reference: `parseEuid`, `euidValid`,
`euidWarnings` in `tool/src/bix.ts`; vectors under `euid`.

## 7c. The invoice signature (section 15, draft 4)

Optional. A signature file (`.bixsig`) beside one e-invoice.

**Reading the invoice.** Parse the XML with a parser that refuses a DOCTYPE and expands no
external entity. Read BT-1, BT-2, BT-5, BT-27, BT-30, BT-31, BT-32, BT-84 and BT-115 from
UBL `Invoice`/`CreditNote` or CII `CrossIndustryInvoice` (paths in `spec/mapping.md`). In
a PDF, the XML is the embedded `factur-x.xml` (or `zugferd-invoice.xml`, `xrechnung.xml`),
decoded, and the signature is the embedded file named after it with `.bixsig`. Hash the
decoded bytes exactly; never re-serialise the XML.

**The statement** (15.2). `xml` (SHA-256), optional `pdf` (only outside the PDF),
`format`, `number`, `issued`, `seller` {`name`, `vatId`, `taxNumber`, `legalId`},
`accounts` (normalised, unique, sorted), `due` {`amount` with two decimals, `currency`},
optional `bix` (the content hash of the seller's file). Signed message:
`"BIX1-invoice\n" + canonical({alg, at, domain, invoice: statement, key, kid})`, Ed25519.

**Judging** (15.5). Each signature by the key rules of sections 6 and 7 unchanged. Then
the hash of the XML (and of the PDF, for a sidecar with `pdf`), then each business term
against the XML (`due.amount` by value). Results in this order: `invalid` (malformed,
broken, key not published, expired, too young), `revoked`, `mismatch` (with the reason and
the members that differ), `confirmed`, `unknown-key`; `unsigned` without a file. Treat
`invalid`, `revoked` and `mismatch` as a sign of tampering.

**Accounts** (15.6). Compare BT-84 with the IBANs of the held file: an account not in it
gives `invoice-iban-not-in-file` with the weight of `iban-changed-unproven`, whatever the
result, `confirmed` included. An invoice signature never brings in an account. Also
`invoice-no-file-held`, `invoice-seller-differs`, `invoice-domain-differs`,
`invoice-card-differs`. Pay from the XML values, never from the PDF page or the mail.

The reference tool: `invoiceValues`, `invoiceStatement`, `signInvoice`,
`invoiceSignedMessage`, `validateInvoiceSig`, `verifyInvoice` in
`tool/src/invoice-sig.ts`; `attachInvoiceSignature` and `invoiceParts` in
`tool/src/pdf.ts`; `bix invoice-sign` and `bix invoice-verify` on the command line.

## 8. Writing files

- Write the payload with a higher `revision` each time. The issue day as a number (`20261205`) is allowed.
- Leave out members that have no value. Empty strings and empty lists are not allowed.
- Never put a pointer to keys into the payload. Keys are found from the signing domain alone.
- Write `bix` as `"1.1"` only if the payload uses a member 1.1 adds; else `"1.0"`. The version is outside the hash, so this never changes a hash or a signature.
- Amounts and percentages are decimal texts with a point and at most two decimals (`"5000000.00"`, `"2.25"`), never JSON numbers with a fraction.
- Vendor extensions go into `ext`, each name starting with your reversed domain name. They are hashed and signed like the rest.
- In a PDF, embed the file under its default name with `AFRelationship` `Supplement`, before the PDF is signed or sealed (section 10).
- Keep the private key out of the mail system and out of the payload's reach: a program that signs should hold the key in the operating system's key store or a file only the user can read.

## 9. Test vectors

[test/vectors.json](../test/vectors.json) holds five cases: a sole trader, a GmbH, a
town, a construction firm with every 1.1 member, and a case with hard strings. Each
case has

| Member | Content |
|---|---|
| `payload` | The data. |
| `canonical` | Its canonical form. |
| `hash` | The content hash. |
| `fileName` | The default file name. |
| `signature` | A signature entry made with a public test key. |
| `signedMessageHex` | The signed message as hex. |

`keys` at the top holds three test keys with their seeds (the third is the document
key of the construction firm), so you can also test
signing: Ed25519 is deterministic, and the same seed and message give the same `sig`.

[test/well-formed.json](../test/well-formed.json) holds 38 small files, one per line.
Each names the reader version (`1.0` or `1.1`). A case with `hash` must be accepted,
with that content hash; a case with `problem` must be refused, and that path must be
among the problems you report (paths are written `$.payload.channels.phones[0].value`).
They cover each 1.1 member, a 1.0 reader reading a 1.1 file, a 1.1 member in a file
that says `1.0`, the singular-and-list rule, a bad document hash, and fractions.

`digest` in the same file holds the DNS digest vectors (section 13): the salt;
`values`, each with `tag`, `input` as a person writes it, `normalised` (null if it
cannot be checked) and `digest`; `make`, records made from the drafts in
`examples/src` with given fields; and `records`, each a list of TXT records (each a
list of strings to join) with the expected `status` (`found`, `invalid`, `none`) and,
when found, the result of each value and `current`. The cases cover two IBANs, a forged
IBAN, unpublished tags, unknown tags, a split record, two records, a missing or bad
salt, upper-case or short digests, a repeated tag or digest, a bad `f`, a record over
1,000 bytes and a tag with 21 digests.

`log` holds the transparency log vectors (section 14.14). `invoice` holds the invoice
signature vectors (section 15.8): `samples`, the two invoices of `examples/invoices/` with
their SHA-256 and the business terms read from them; `statements`, each with its
signature and signed message; and `cases`, each naming the XML (with an optional `edit`),
the signature file, the published keys, the held file, and the expected `result`,
`reason`, `differs` and warning codes. `euid` holds EUIDs that match (with their parts and
whether they have the German form), EUIDs that must be refused, and German EUIDs beside a
register number with the warnings.

Reproduce every member of every case. That covers sections 2 and 5. It does not cover
the lookup, the verification table or the comparison; test those against the files in
[examples](../examples/) and the cases in [test/bix.test.ts](../test/bix.test.ts)
(the four results; a revoked, expired, too young or unpublished key; the warnings; a
genuine and a forged change of bank details; a later minor version; malformed files).

The test keys are public. A signature made with them proves nothing.

## 10. The Python cross-check

[test/check_vectors.py](../test/check_vectors.py) is a second implementation of the
core in plain Python with no packages: canonical form, hash, file name, signed
message, Ed25519 verification after RFC 8032, the well-formed check for 1.0 and
1.1 readers, the DNS digest record (normalisation, digest, parser, check), the
transparency log (commitment, entries, Merkle tree and proofs, checkpoints, history), the
EUID check, and the invoice signature (XML terms with the standard library's parser,
statement, signature, judgement). The schema check reads the published schema files, so as a 1.0 reader it
uses the frozen 1.0 schema. It shares no code with the TypeScript tool.

```
$ python3 test/check_vectors.py
python: 5 vectors, 42 well-formedness cases, 11 example files, 42 digest cases, 75 log cases, 18 invoice cases, 27 EUID cases, all reproduced
```

`npm test` runs the TypeScript tests and then this check. Read the Python file first
if you port BIX to another language: it is about 1,200 lines and shows the whole core.

## Try the lookup locally

The domains in the examples end in `.example` and do not exist. To see a confirmed
result, serve an example key file on your own machine. The reference tool reads the
environment variable `BIX_TEST_ORIGIN` in place of `https://<domain>`. It is for tests
only.

```
mkdir -p /tmp/bix-keys/.well-known
cp examples/keys/muster-gmbh.example/bix-keys.json /tmp/bix-keys/.well-known/
python3 -m http.server 48763 --bind 127.0.0.1 --directory /tmp/bix-keys
```

In a second terminal:

```
$ BIX_TEST_ORIGIN=http://127.0.0.1:48763 node tool/bin/bix.mjs verify examples/signed/Muster-GmbH-211df962.bix
VALID, DOMAIN CONFIRMED
  company   Muster GmbH
  revision  1, issued 2026-12-05
  hash      211df962142520ab7920f7a0b6ed042bd3337dfa03246f00ee6af9aa752e0ecb
  signature muster-gmbh.example (key 56475aa75463474c): confirmed -- the domain publishes this key
  note      keys of muster-gmbh.example from https: http://127.0.0.1:48763/.well-known/bix-keys.json
```

With the same server, the forged revision in `examples/revisions/forged` is `INVALID`
with the reason `key-not-published`.

## Conformance checklist

A reader:

- [ ] Refuses files that are not well formed (section 4) and takes no data from them.
- [ ] Refuses duplicate member names, fractions, strings that are not NFC, versions that do not start with `1.`.
- [ ] Ignores unknown members of a newer 1.x file and keeps them in the hash; refuses a 1.1 member in a file that says `1.0`.
- [ ] Reproduces every case of `test/well-formed.json` for the versions it reads.
- [ ] Treats a listed document and its hash as the company's statement, never as proof from the issuer.
- [ ] Never judges a BIX signature with a key from `entity.powers`; trusts a document key no more than the file that lists it.
- [ ] Reproduces `canonical`, `hash` and `fileName` of every test vector.
- [ ] Reproduces `signedMessageHex` and accepts `signature` of every test vector; rejects it when one byte of the message changes.
- [ ] Refuses any `alg` other than `Ed25519`; checks `kid` against `key`.
- [ ] Looks keys up over HTTPS only, with certificate check, limited redirects, the 64 KB limit and the `domain` check; asks DNS only when the key file gave no keys.
- [ ] Tells "keys known" from "keys not available".
- [ ] Gives the seven reason codes and the four results of section 7 as written.
- [ ] Shows the signing domain with every confirmed result, and never shows "unknown" like "confirmed".
- [ ] Does not call a signature confirmed on a key cache older than a day.
- [ ] Gives the warnings of section 7.1.
- [ ] Keeps the held file or the record of it, and gives the codes of section 8, with the exception for an unsigned held file.
- [ ] Stops on `iban-changed-unproven` until a person has confirmed the change.
- [ ] Never trusts the file name, `supersedes`, `at` or a URL inside the payload.
- [ ] Compares full hashes, never the eight digits of the name.
- [ ] Escapes text from a file before showing it.
- [ ] If it reads DNS digest records: reproduces the `digest` vectors; keeps the result of section 7 unchanged; names the domain with every DNS confirmation and never says "valid" for it; stops on `iban-not-in-dns`; never takes the domain for IBAN continuity from the new file.
- [ ] Ignores an EUID that does not match the pattern of section 3.2.1 with `euid-malformed`, and warns `euid-register-differs` for a German EUID whose number differs from `entity.register.number`; reproduces the `euid` vectors.
- [ ] If it checks invoice signatures: reproduces the `invoice` vectors; hashes the exact XML bytes; refuses a DOCTYPE; compares the business terms with the XML; gives the results and reasons of section 15.5; gives `invoice-iban-not-in-file` for an account not in the held file even when the signature is confirmed; pays from the XML values only.
- [ ] If it reads a transparency log: reproduces the `log` vectors; checks inclusion, the entry rules and the `prev` chain; keeps the newest checkpoint per log and checks consistency; stops on `payment-not-in-log`; warns inside the recent window; fails open with a visible notice when the log cannot be reached; never lets a log match change the result of section 7.

A writer:

- [ ] Writes UTF-8 without a byte order mark, strings in NFC, no fractions, no empty strings or lists.
- [ ] Writes `bix` as `1.1` only when a 1.1 member is used.
- [ ] Validates before writing and before signing.
- [ ] Raises `revision` with each new file.
- [ ] Signs the message of section 5.2 and nothing else.
- [ ] Publishes keys with `from`, sets `until` when a key is retired, sets `revoked` when a key is lost.
- [ ] Keeps the private key out of the file, the mail system and backups that others can read.
- [ ] Embeds in a PDF before the PDF is signed or sealed.
- [ ] If it publishes a DNS digest record: publishes it before the file, lists every account it asks to be paid to, updates it with each account change (and each file, if `f` is set), and leaves `iban` out for a private account.
- [ ] If it signs invoices: never changes the XML; signs the message of section 15.2 with values copied from the XML; embeds the signature as `<xml name>.bixsig` with `AFRelationship` `Supplement` and without `pdf`, before the PDF is signed, sealed or sent; puts `pdf` only into a signature that travels outside the PDF.
- [ ] Copies an EUID from the register, never builds one.
- [ ] If it uses a transparency log: draws a new `trust.logSalt` with every change of accounts and only then; submits the entry before it sends the file; never puts the salt in a log or reuses the DNS digest salt; watches the log for entries under its domain.

Comments and mistakes: open an issue at https://github.com/max-hester/business-identity-exchange.
