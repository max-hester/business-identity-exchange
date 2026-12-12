# Guide: implement BIX

Author: Max Hester. Status: Draft 1, 05.12.2026; BIX 1.1 parts 12.12.2026.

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
| [tool/src/pdf.ts](../tool/src/pdf.ts) | Attach to and extract from a PDF. |
| [test/vectors.json](../test/vectors.json) | Test vectors. |
| [test/well-formed.json](../test/well-formed.json) | Files a 1.0 or 1.1 reader must accept or refuse. |
| [test/check_vectors.py](../test/check_vectors.py) | A second implementation of the core in plain Python. |
| [test/bix.test.ts](../test/bix.test.ts) | The tests of the reference tool. |
| [examples](../examples/) | Unsigned, signed and tampered files, key files, a genuine and a forged change of bank details. |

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

## 7. Writing files

- Write the payload with a higher `revision` each time. The issue day as a number (`20261205`) is allowed.
- Leave out members that have no value. Empty strings and empty lists are not allowed.
- Never put a pointer to keys into the payload. Keys are found from the signing domain alone.
- Write `bix` as `"1.1"` only if the payload uses a member 1.1 adds; else `"1.0"`. The version is outside the hash, so this never changes a hash or a signature.
- Amounts and percentages are decimal texts with a point and at most two decimals (`"5000000.00"`, `"2.25"`), never JSON numbers with a fraction.
- Vendor extensions go into `ext`, each name starting with your reversed domain name. They are hashed and signed like the rest.
- In a PDF, embed the file under its default name with `AFRelationship` `Supplement`, before the PDF is signed or sealed (section 10).
- Keep the private key out of the mail system and out of the payload's reach: a program that signs should hold the key in the operating system's key store or a file only the user can read.

## 8. Test vectors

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

Reproduce every member of every case. That covers sections 2 and 5. It does not cover
the lookup, the verification table or the comparison; test those against the files in
[examples](../examples/) and the cases in [test/bix.test.ts](../test/bix.test.ts)
(the four results; a revoked, expired, too young or unpublished key; the warnings; a
genuine and a forged change of bank details; a later minor version; malformed files).

The test keys are public. A signature made with them proves nothing.

## 9. The Python cross-check

[test/check_vectors.py](../test/check_vectors.py) is a second implementation of the
core in plain Python with no packages: canonical form, hash, file name, signed
message, Ed25519 verification after RFC 8032, and the well-formed check for 1.0 and
1.1 readers. The schema check reads the published schema files, so as a 1.0 reader it
uses the frozen 1.0 schema. It shares no code with the TypeScript tool.

```
$ python3 test/check_vectors.py
python: 5 vectors, 38 well-formedness cases, 11 example files, all reproduced
```

`npm test` runs the TypeScript tests and then this check. Read the Python file first
if you port BIX to another language: it is about 450 lines and shows the whole core.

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

A writer:

- [ ] Writes UTF-8 without a byte order mark, strings in NFC, no fractions, no empty strings or lists.
- [ ] Writes `bix` as `1.1` only when a 1.1 member is used.
- [ ] Validates before writing and before signing.
- [ ] Raises `revision` with each new file.
- [ ] Signs the message of section 5.2 and nothing else.
- [ ] Publishes keys with `from`, sets `until` when a key is retired, sets `revoked` when a key is lost.
- [ ] Keeps the private key out of the file, the mail system and backups that others can read.
- [ ] Embeds in a PDF before the PDF is signed or sealed.

Comments and mistakes: open an issue at https://github.com/max-hester/business-identity-exchange.
