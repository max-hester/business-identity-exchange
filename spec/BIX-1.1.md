# BIX 1.1 -- Business Identity Exchange

Status: draft 1, 12.12.2026. Licence: CC BY 4.0. Replaces nothing: BIX 1.0 (draft 1,
05.12.2026) stays in force, and every 1.0 file is a 1.1 file.

Version 1.1 adds optional members only: several phone numbers and e-mail addresses
(section 3.9), certificates and papers (3.10), places (3.11), signing powers (3.12),
early-payment discounts and payment methods (3.4), and purchase order rules (3.3).
Each new member is marked "1.1" below. Every member of 1.0 keeps its form and meaning.

A BIX file holds what one company must know about another to invoice it, to pay it
and to reach the right desk: legal name, address, tax numbers, register entry, bank
accounts, the e-invoice address, contacts. The file can be signed, so the receiver
can check where it comes from and that nobody changed it.

The words MUST, MUST NOT, SHOULD and MAY are used as in RFC 2119.

## 1. The file

1. A BIX file is one JSON object (RFC 8259), encoded as UTF-8.
2. The file name ends in `.bix`.
3. The media type is `application/vnd.taktwert.bix+json`. This is provisional until a type is registered.
4. A file SHOULD NOT be larger than 256 KB. A reader MAY refuse a larger one.
5. A writer MUST NOT write a byte order mark. A reader MUST accept one.
6. An object MUST NOT have two members with the same name.

The object has three members:

| Member | Required | Content |
|---|---|---|
| `bix` | yes | The version, `"1.0"` or `"1.1"` (section 1.1). |
| `payload` | yes | The data. Section 3. |
| `signatures` | no | A list of signatures over the payload. Section 5. |

```json
{
  "bix": "1.0",
  "payload": {
    "meta": { "issued": "2026-12-05", "revision": 1 },
    "entity": {
      "name": "Muster GmbH",
      "address": { "line1": "Musterstraße 12", "postCode": "10115", "city": "Berlin", "country": "DE" },
      "vatId": "DE123456789"
    },
    "payment": { "accounts": [{ "iban": "DE89370400440532013000" }] }
  }
}
```

### 1.1 Versions

A later version 1.x only adds members. A reader of 1.0 MUST read a 1.x file by the
rules of 1.0 and MUST ignore members it does not know. Unknown members stay part of
the hash. A reader MUST refuse a file whose version does not start with `1.`.

For 1.1 this means:

- A writer MUST write `"1.1"` if the payload uses a member that 1.1 adds, and SHOULD write `"1.0"` if it does not.
- A 1.1 reader reads a `1.0` file by the rules of 1.0. A 1.1 member in a file that says `1.0` is an unknown member of a 1.0 file, and the file is not well formed.
- A 1.1 reader reads a `1.2` or later file by the rules of 1.1 and ignores members it does not know.
- A 1.0 reader reads a 1.1 file: it checks the 1.0 members, ignores the new ones, and gets the same hash. The new members are designed so that the 1.0 part alone stays correct (for example, the primary phone number stays in `phone`, section 3.9).

Why the lowest version and not always 1.1: `bix` is outside the hash (section 2.2),
so the choice never changes a hash, a file name or a signature. Writing the lowest
version that holds the payload keeps every 1.0 file in circulation as it is, keeps
it valid against the published 1.0 schema, and tells a reader at a glance whether
1.1 data may be inside.

## 2. Canonical form, hash and file name

### 2.1 Canonical form

The canonical form of the payload is its JSON Canonicalization Scheme form
(RFC 8785), with one limit: BIX knows no fractions.

- Object members are sorted by name, comparing UTF-16 code units.
- No white space between tokens.
- Strings are written as ECMAScript `JSON.stringify` writes them: `"` and `\` are
  escaped with a backslash; U+0008, U+0009, U+000A, U+000C and U+000D are written
  `\b`, `\t`, `\n`, `\f`, `\r`; the other characters below U+0020 are written
  `\u00xx` with lower-case hex digits; every other character is written as itself.
- Numbers are whole numbers from -(2^53 - 1) to 2^53 - 1, written in decimal with
  no leading zero, no plus sign and no exponent.
- `true`, `false` and `null` are written as such.

A payload that holds a fraction, or a number outside that range, has no canonical
form and is not a BIX payload. Amounts and other values that need a fraction are
written as strings.

All strings in the payload, member names included, MUST be in Unicode Normalization
Form C and MUST NOT hold control characters other than line feed, carriage return
and tab. So two files that look the same hash the same.

### 2.2 Content hash

The content hash is SHA-256 over the UTF-8 bytes of the canonical form of the
payload, written as 64 lower-case hex digits.

The hash covers the payload only. It does not cover `bix` and it does not cover
`signatures`. Adding, removing or replacing a signature never changes the hash.

### 2.3 Default file name

The default file name is

```
<name>-<first eight digits of the content hash>.bix
```

`<name>` is made from `payload.entity.name` in this order:

1. Normalise to NFC.
2. Replace `ä ö ü Ä Ö Ü ß æ Æ ø Ø œ Œ ł Ł đ Đ` with `ae oe ue Ae Oe Ue ss ae Ae o O oe Oe l L d D`.
3. Normalise to NFKD and drop the combining marks U+0300 to U+036F.
4. Replace every run of characters other than `A-Z a-z 0-9` with one hyphen.
5. Drop hyphens at both ends, cut to 60 characters, drop a hyphen at the end.
6. If nothing is left, use `bix`.

Example: `Müller & Söhne GmbH` with hash `3fa91c07...` gives
`Mueller-Soehne-GmbH-3fa91c07.bix`.

The eight digits are a label for people: they tell two versions apart at a glance.
They are not a security check. Software MUST compare the full hash. A file MAY carry
any name; the name is never trusted.

## 3. The payload

Only `meta` and `entity` are required. A member that has no value is left out; empty
strings and empty lists are not allowed. The exact lengths and patterns are in
`bix-1.1.schema.json` (for files that say `1.1`) and `bix-1.0.schema.json` (for files
that say `1.0`), which are part of this specification. `mapping.md` gives the
EN 16931 business term and the vCard property for each member.

**Amounts and percentages (1.1).** BIX knows no fractions as numbers (section 2.1).
An amount is a decimal text: digits, then optionally a point and one or two digits;
no sign, no thousands separator, no leading zero: `"10000.00"`, `"0.5"`. This is the
form of amounts in EN 16931. A money value is an object with `amount` and `currency`
(ISO 4217, upper case). A percentage is a decimal text of the same form, greater
than 0 and less than 100: `"2"`, `"2.25"`. Whole numbers of days stay JSON numbers.

### 3.1 `meta`

| Member | Required | Content |
|---|---|---|
| `issued` | yes | The day the company issued this revision, `YYYY-MM-DD`. |
| `revision` | yes | A whole number from 1 to 99999999. Each new file of the same company has a higher one. A writer MAY use the issue day as the number (`20261205`). |
| `validUntil` | no | The last day the company stands by this data, `YYYY-MM-DD`. |
| `supersedes` | no | The content hash of the revision this one replaces. |
| `language` | no | The language of free text in the file, such as `de` or `de-AT`. |

### 3.2 `entity`

| Member | Required | Content |
|---|---|---|
| `name` | yes | The full legal name, as registered. |
| `tradingName` | no | The name the company trades under, if different. |
| `legalForm` | no | Such as `GmbH`, `e.K.`, `Einzelunternehmen`. |
| `address` | yes | `line1` (street and number or post box), `line2`, `line3`, `postCode`, `city`, `subdivision`, `country` (ISO 3166-1 alpha-2, upper case). `line1`, `city` and `country` are required. |
| `vatId` | no | The VAT identification number with its country prefix, no spaces: `DE123456789`. |
| `taxNumber` | no | The national tax number, as the tax office writes it. |
| `businessId` | no | The German Wirtschafts-Identifikationsnummer, or the like in other countries. |
| `register` | no | `court` and `number` of the commercial register entry. `number` is required. |
| `smallBusiness` | no | `true` if the company charges no VAT as a small business (in Germany § 19 UStG). |
| `legalNotice` | no | The legal line of the company: seat, managing directors, chamber. |
| `representatives` | no | The people who may act for the company. |
| `ids` | no | Further identifiers, each `scheme` and `id`. Known schemes: `GLN`, `LEI`, `EORI`, `DUNS`. |
| `powers` | no | 1.1. What each representative may do, and keys for document signatures. Section 3.12. |

### 3.3 `einvoice`

`receive` says how the company wants to get invoices. `send` says what it sends.

| Member | Content |
|---|---|
| `receive.formats` | What the company can take in. Known values: `xrechnung-ubl`, `xrechnung-cii`, `zugferd-en16931`, `zugferd-extended`, `zugferd-basic`, `factur-x-en16931`, `peppol-bis-3`, `ebinterface`, `fatturapa`, `pdf`. Other values are allowed; a reader ignores those it does not know. |
| `receive.email` | The mailbox for incoming e-invoices. |
| `receive.peppolId` | The Peppol participant ID: four digits of the scheme, a colon, the ID. `0204:04011000-1234512345-06`. |
| `receive.leitwegId` | The German Leitweg-ID of a public buyer. |
| `receive.buyerReference` | The reference the company wants to see on every invoice to it. |
| `receive.note` | One sentence for the person who writes the invoice. |
| `receive.orders` | 1.1. Rules for purchase orders, below. |
| `send.formats` | The formats of the invoices the company sends. Same values. |

**Purchase orders (1.1).** `receive.orders` tells a supplier, before its first
invoice, what the company will check on it.

| Member | Content |
|---|---|
| `numberRequired` | `true` if every invoice to the company must carry the number of its purchase order (EN 16931 BT-13 Purchase order reference). |
| `references` | The references every invoice to the company must carry, each as an EN 16931 business term: `BT-` and the number. Such as `BT-10` buyer reference, `BT-11` project reference, `BT-12` contract reference, `BT-13` purchase order reference, `BT-14` sales order reference, `BT-19` buyer accounting reference. A reference that has no business term goes into `receive.note`. |
| `via` | How the company sends its orders to suppliers. Known values: `email`, `portal`, `edi`, `peppol`, `paper`. Other values are allowed; a reader ignores those it does not know. |
| `url` | The supplier portal, if the company has one. |

An order that reaches a supplier by a way not listed in `via` is a reason to ask the
company, by a way already known, before delivering. Forged purchase orders in the
name of a real buyer are a known fraud.

### 3.4 `payment`

| Member | Content |
|---|---|
| `accounts` | Bank accounts. Each: `iban` (required; upper case, no spaces, check digits valid), `bic`, `holder`, `bank`, `currency` (ISO 4217), `purpose` (what the account is for), `default`. |
| `creditorId` | The SEPA creditor identifier. |
| `termsDays` | The payment term the company asks for on its invoices, in days. |
| `discounts` | 1.1. Early-payment discounts (Skonto) on the company's invoices. Each: `percent` (a percentage, section 3) and `days` (1 to 365). At most five. |
| `methods` | 1.1. How the company accepts to be paid. Known values below; other values are allowed and a reader ignores those it does not know. |

At most one account has `default: true`. An IBAN appears once. If no account is the
default, the first one is.

**Discounts (1.1).** `{ "percent": "2", "days": 14 }` means: 2 % off if paid within
14 days of the invoice date. No two entries have the same `days`. If `termsDays` is
set, no `days` is larger. The percentage is a text, never a number: `2.5` as a JSON
number is a fraction and makes the file malformed (section 2.1).

**Methods (1.1).**

| Value | Meaning |
|---|---|
| `sepa-credit-transfer` | SEPA credit transfer to one of `accounts`. |
| `sepa-direct-debit` | The company collects by SEPA direct debit under a mandate; it then gives `creditorId`. |
| `epc-qr` | Credit transfer started from the EPC QR code (GiroCode) on the invoice. |
| `card` | Payment card. |
| `paypal` | PayPal. |

### 3.5 `contacts`

A list of desks or people. Each has a `role`, and should have at least one way to reach it.

| Member | Content |
|---|---|
| `role` | One of `invoicing` (questions about invoices the company sent), `payables` (invoices to the company), `receivables` (payments to the company), `purchasing`, `sales`, `management`, `privacy`, `support`, `general`, `other`. |
| `name` | A person or a desk. |
| `email` | |
| `phone` | International form with `+`: `+49 30 1234567-20`. |
| `languages` | Languages the contact works in. |
| `phones` | 1.1. Further numbers of this contact. Section 3.9. |
| `emails` | 1.1. Further addresses of this contact. Section 3.9. |

A named person is personal data. A writer SHOULD prefer role mailboxes
(`buchhaltung@...`) to names, and MUST only name a person who knows about it.
Section 9.

### 3.6 `channels`

`website`, `email`, `phone`, `fax` of the company as a whole. 1.1 adds `phones` and
`emails`, section 3.9.

### 3.7 `trust`

| Member | Content |
|---|---|
| `domain` | The domain the company signs with. Lower case; an international name in its `xn--` form. |
| `evidence` | Pointers to public records a person can check: each `type` (known: `register`, `vies`, `lei`, `imprint`), and `url`, `id` or both. |

The payload never says where keys are. Keys are found from the signing domain
alone (section 6). A URL in the file that pointed to keys would let a forger point
to his own.

### 3.8 `ext`

Vendor extensions. Each member name starts with a reversed domain name of the
vendor, such as `de.taktwert.kundennummer`. The value is any JSON without fractions.
A reader ignores extensions it does not know. They are hashed and signed like the
rest.

### 3.9 Further phone numbers and e-mail addresses (1.1)

`channels` and each entry of `contacts` MAY carry `phones` and `emails`: lists of at
most ten entries.

| Member of an entry | Content |
|---|---|
| `value` | Required. A phone number in the form of `phone`, or an e-mail address. |
| `label` | What the number or address is for, free text up to 40 characters. Known labels: `mobile`, `office`, `fax`, `invoices`. A reader shows another label as it is. |

The rule for a singular member and its list:

1. **The singular is the primary.** A list MUST NOT be present without its singular: `phones` needs `phone`, `emails` needs `email`. A 1.0 reader sees only the singular, so it always gets the primary.
2. **No address twice.** A value MUST NOT appear twice in a list, and MUST NOT repeat its singular. In `channels`, a value in `phones` MUST NOT repeat `fax` either. Phone numbers are compared by the `+` and the digits only (`+49 30 1234567-0` and `+493012345670` are the same); e-mail addresses are compared without regard to case.
3. The list is in the order the company prefers, after the primary.

A writer that has only one number writes `phone` and no list.

```json
"channels": {
  "phone": "+49 711 000000-0",
  "phones": [{ "value": "+49 170 0000000", "label": "mobile" }],
  "email": "info@mustermann-bau.example",
  "emails": [{ "value": "angebote@mustermann-bau.example", "label": "Angebote" }]
}
```

### 3.10 `documents` (1.1)

Certificates and papers a business partner needs before it pays or awards a
contract. A list of at most 100 entries. Several entries of one type are allowed, for
example one certificate per health insurer and establishment.

| Member | Required | Content |
|---|---|---|
| `type` | yes | What the paper is. Known types below. Other values are allowed (lower case letters, digits, `-` and `.`); a reader shows an unknown type as it is. |
| `issuer` | no | Who issued the paper: the tax office, the health insurer, the insurer; for the company's own papers, the company. |
| `number` | no | The number of the certificate or policy, as printed. |
| `validFrom` | no | The first day the paper is valid, `YYYY-MM-DD`. |
| `validUntil` | no | The last day the paper is valid, `YYYY-MM-DD`. Not before `validFrom`. |
| `hash` | no | SHA-256 over the bytes of the document file, 64 lower-case hex digits: the PDF, or the file the type names (for `vsme-report` also the Inline XBRL file). |
| `url` | no | Where the company publishes the paper. |
| `coverage` | no | A money value (section 3). For an insurance: the sum insured per claim. |
| `serverCountries` | no | The countries where the company processes personal data for its customers, ISO 3166-1 alpha-2, upper case. |
| `note` | no | One sentence. |

An entry SHOULD have `hash` or `url`, unless the paper exists only as a data record
with no file, as `de-unbedenklichkeit-kk` does from 1 April 2027. A receiver that gets
a copy computes its SHA-256 and looks for it among the entries.

Known types:

| Type | Paper | Why a partner needs it |
|---|---|---|
| `de-freistellung-48b` | Freistellungsbescheinigung under § 48b EStG, issued by the tax office (Finanzamt). | A business that receives construction work (Bauleistungen) in Germany must withhold 15 % of each payment as Bauabzugsteuer (§ 48 Abs. 1 EStG), unless the contractor gives it a valid certificate, or the payments to that contractor stay within the limits of § 48 Abs. 2 EStG (5,000 euro in the calendar year; 15,000 euro for a receiver whose turnover is only tax-free letting under § 4 Nr. 12 Satz 1 UStG). The certificate states its own period of validity (§ 48b Abs. 3 EStG). |
| `de-ust-1-tg` | Bescheinigung USt 1 TG of the tax office: the company itself provides construction work on a lasting basis. | For construction work (§ 13b Abs. 2 Nr. 4 UStG) the receiver owes the VAT (reverse charge) if it provides such work on a lasting basis itself (§ 13b Abs. 5 Satz 2 UStG). The tax office's certificate is the evidence of that; the law limits it to at most three years (§ 13b Abs. 5 Satz 2 UStG). It tells a subcontractor to invoice this company without VAT. |
| `de-unbedenklichkeit-kk` | Unbedenklichkeitsbescheinigung of a health insurer (Krankenkasse) as collecting body (Einzugsstelle): the company has paid its social security contributions. | A business that has construction work done by a subcontractor is liable, like a guarantor, for the social security contributions the subcontractor owes (§ 28e Abs. 3a SGB IV), once the work on one building is worth an estimated 275,000 euro or more (§ 28e Abs. 3d SGB IV). Unbroken certificates of the collecting bodies are one way to show it was not at fault (§ 28e Abs. 3f SGB IV). Since 1 July 2026 a health insurer issues one certificate per establishment (Beschäftigungsbetrieb), so there is one entry per health insurer and establishment; `note` names the establishment by its Betriebsnummer. The employer requests the certificate electronically (§ 108b SGB IV); from 1 April 2027 it comes only as a data record in that reporting procedure, and paper certificates end on 31 March 2027. Such an entry has no `hash`; give `issuer`, `number` if the record has one, `validFrom` and `validUntil`. |
| `de-unbedenklichkeit-bg` | Qualifizierte Unbedenklichkeitsbescheinigung of the Berufsgenossenschaft (the statutory accident insurer). | The same liability covers accident insurance contributions: § 150 Abs. 3 SGB VII applies § 28e Abs. 3a to 3f SGB IV, and the subcontractor shows a qualified certificate of its accident insurer (§ 150 Abs. 3 Satz 2 SGB VII). |
| `liability-insurance` | Business liability insurance (Betriebshaftpflicht). | `issuer` is the insurer, `number` the policy, `coverage` the sum insured per claim, `validUntil` the end of the period the insurer confirms. |
| `vsme-report` | Sustainability report by the Voluntary Standard (VS) for undertakings not subject to mandatory sustainability reporting under Directive 2013/34/EU. The VS is based on EFRAG's VSME of December 2024, which the European Commission first recommended in Recommendation (EU) 2025/1710 of 30 July 2025; the Commission published the VS in the Official Journal on 21 September 2026 (CELEX 32026R1560). A report by the earlier VSME keeps this type. | Large customers that report under the Corporate Sustainability Reporting Directive (CSRD, Directive (EU) 2022/2464) send their suppliers questionnaires on sustainability. The VS is the standard answer. EFRAG publishes a digital template and an XBRL taxonomy for it (version 2.0.1 of 1 December 2026); `hash` may be over the PDF or over the Inline XBRL file. Give `url` and `hash`. |
| `gdpr-dpa` | The company's template of a data processing agreement (Auftragsverarbeitungsvertrag, AVV). | Processing of personal data on behalf of a customer must be governed by a contract or other legal act (Art. 28(3) GDPR), in writing, which includes electronic form (Art. 28(9) GDPR). Give `url`, `hash` and `serverCountries`. |

**What a listed document proves.** An entry, its number and its hash are the
company's own statement, signed like the rest of the file. They are not proof that
the authority issued the paper, or that it is still in force. The hash only lets a
receiver match a PDF copy to the entry: same bytes, same paper the company listed. A
scan or a re-saved PDF has another hash, which proves nothing either way. The
receiver still checks the paper where the law expects it: a Freistellungsbescheinigung
by the electronic query at the Bundeszentralamt für Steuern (§ 48b Abs. 6 EStG), a
certificate of a health insurer or a Berufsgenossenschaft with its issuer, an
insurance with the insurer. What the signature adds: a forger who sends a fake
certificate cannot make the company's signed file list it.

### 3.11 `places` (1.1)

Sites of the company other than its legal address. A list of at most 50 entries.

| Member | Required | Content |
|---|---|---|
| `role` | yes | Known values: `delivery` (goods are delivered here), `billing` (paper mail about invoices goes here), `site` (a construction or work site), `office`. Other values are allowed; a reader shows them as they are. |
| `name` | no | Such as `Lager Nord`. |
| `address` | yes | In the form of `entity.address`. |
| `gln` | no | The GS1 Global Location Number of the place: 13 digits with a valid check digit. |
| `hours` | no | Receiving hours, one line, in the syntax of the OpenStreetMap key `opening_hours` (https://wiki.openstreetmap.org/wiki/Key:opening_hours), in the local time of the place: `Mo-Fr 07:00-15:30; PH off`. A reader that cannot parse it shows it as text. |
| `note` | no | One sentence, such as how to reach the gate. |

The `opening_hours` syntax was chosen because it is one line, covers weekdays,
public holidays and exceptions, and has parsers in several languages.

### 3.12 `entity.powers` (1.1)

`entity.representatives` stays a list of names, as in 1.0; turning its entries into
objects would make a 1.0 reader refuse the file. `entity.powers` says what each of
them may do. Each entry's `name` MUST be one of `representatives`, and a
name has at most one entry. At most 20 entries.

| Member | Required | Content |
|---|---|---|
| `name` | yes | As written in `representatives`. |
| `capacity` | no | Known values: `director` (a statutory representative: Geschäftsführer, Vorstand, owner, managing partner), `prokura` (Prokura, §§ 48 to 53 HGB), `agent` (Handlungsvollmacht under § 54 HGB, or another power of attorney). Other values are allowed. |
| `scope` | no | `sole` (may act alone) or `joint` (only together with another representative). Other values are allowed. |
| `limit` | no | A money value (section 3): the most this person may commit the company to in one transaction. |
| `keys` | no | At most four public keys this person signs documents with. Each: `alg` (`Ed25519`), `kid`, `key` (both as in section 5.1; `kid` MUST be the key ID of `key`), and optional `from` and `until` (as in section 6.1). |
| `note` | no | One sentence, such as `Gesamtprokura mit dem Geschäftsführer.` |

**What a limit means.** Under German law a limit on the power of a managing
director (§ 37 Abs. 2 GmbHG) or of a Prokurist (§ 50 Abs. 1 HGB) has no effect against
third parties. For them, `limit` is the company's internal rule, which it asks its
partners to respect; it does not narrow the power. A limit of a Handlungsvollmacht
binds a third party who knew it or should have known it (§ 54 Abs. 3 HGB); a
partner that holds a file stating the limit should expect to be treated as knowing
it. The commercial register stays the source for sole or joint representation and
for Prokura; a receiver that relies on a power for a large contract checks it there.

**Document keys and section 3.7.** Section 3.7 says the payload never says where
keys are. That rule is about the keys that sign BIX files: they are found from the
signing domain alone, because a file cannot vouch for the key that vouches for it.
The keys in `powers` are of another kind, and the rule does not forbid them:

- They never sign a BIX file. A reader MUST NOT use them to judge a BIX signature; sections 5 to 7 use only the keys a domain publishes.
- They are endorsed by the file. The domain's signature covers them like an IBAN. So a document key is exactly as trustworthy as the file that lists it: confirmed by the domain if the file is, of unknown origin if the file is unsigned or its key unknown.
- A reader MUST NOT treat a document signed with such a key as more trustworthy than the file that lists the key.
- A key that a later revision no longer lists is withdrawn for documents signed after that revision was issued.
- A company SHOULD NOT use a domain key as a document key.

How a document is signed with such a key is outside BIX 1.1.

## 4. Well-formed files

A file is well formed if it follows sections 1 to 3 and, for each signature, the
form in section 5.1. A reader MUST refuse a file that is not well formed and MUST
NOT take data from it.

## 5. Signatures

### 5.1 Form

`signatures` is a list of at most 16 entries. Each entry:

| Member | Content |
|---|---|
| `alg` | `Ed25519` (RFC 8032, pure Ed25519). |
| `domain` | The domain that vouches for the file. Lower case. |
| `kid` | The key ID: the first 16 hex digits of SHA-256 over the 32 bytes of the public key. |
| `key` | The public key, 32 bytes, base64url without padding (43 characters). |
| `at` | When the signature was made, UTC: `2026-12-05T10:00:00Z`. |
| `sig` | The signature, 64 bytes, base64url without padding (86 characters). |

All six are required.

### 5.2 What is signed

The signed message is the bytes of `BIX1`, one line feed (U+000A), and then the
canonical form (section 2.1) of this object:

```json
{ "alg": "...", "at": "...", "domain": "...", "hash": "<content hash>", "key": "...", "kid": "..." }
```

So a signature binds the payload, the domain, the key and the time. A signature
copied under another domain name does not hold.

### 5.3 A signature holds

A signature holds if `alg` is `Ed25519`, `kid` is the key ID of `key`, and `sig`
is a valid Ed25519 signature of the signed message under `key`.

That a signature holds says only that the holder of that key signed this payload.
Whether the key belongs to the domain is section 6.

### 5.4 Several signatures

A file MAY carry several signatures: of the company under two keys while it changes
keys, or of others who vouch for the data, such as a tax adviser. Versions 1.0 and 1.1 give
a second signer no special meaning. Each signature is judged alone by sections 6
and 7.

## 6. Keys of a domain

A company shows that a key is its own by publishing the public key under its
domain. There are two places.

### 6.1 The key file

`https://<domain>/.well-known/bix-keys.json`:

```json
{
  "bix-keys": "1.0",
  "domain": "muster-gmbh.example",
  "keys": [
    { "kid": "56475aa75463474c", "alg": "Ed25519", "key": "A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg", "from": "2026-12-01" }
  ]
}
```

| Member of a key | Content |
|---|---|
| `kid`, `alg`, `key` | As in a signature. |
| `from` | The first day the key is used. A signature dated before it is invalid. |
| `until` | The last day the key is good. After it, signatures of this key are invalid. |
| `revoked` | `true` if the key was lost or stolen. All its signatures are invalid, whatever their date. |

Rules for the reader:

- HTTPS only, with a valid certificate. No fallback to HTTP.
- A redirect is followed only to the domain itself or to a subdomain of it, and only over HTTPS.
- `domain` in the file MUST equal the domain asked. Otherwise the file is not a key file of that domain.
- A reader SHOULD NOT take more than 64 KB.

A company that retires a key keeps it in the file with an `until` date, and
re-issues its BIX file under the new key before that date.

### 6.2 The DNS record

For a company that cannot put a file on its web server: one TXT record per key at
`_bix.<domain>`:

```
_bix.muster-gmbh.example. IN TXT "v=BIX1; k=ed25519; p=A6EHv_POEL4dcN0Y50vAmWfk1jCbpQ1fHdyGZBJVMbg"
```

A DNS record has no dates and no revocation. To revoke, the company removes the
record. A reader asks DNS only when the key file gave no keys. Plain DNS can be
forged on a hostile network; a reader that can check DNSSEC SHOULD do so.

### 6.3 Lookup result

For each signing domain the lookup ends in one of two ways:

- **Keys known**: a key file was read, or TXT records with `v=BIX1` were found. The list may be empty.
- **Keys not available**: no network, an error, no key file and no record.

## 7. Verification

A reader judges each signature, then the file. `today` is the day of the check.

Each signature:

| Result | When | Reason code |
|---|---|---|
| invalid | The signature does not hold (5.3). | `signature-broken` |
| unknown | It holds; the keys of its domain are not available. | `keys-not-available` |
| invalid | It holds; keys are known; this `kid` and `key` are not among them. | `key-not-published` |
| invalid | The published key has `revoked: true`. | `key-revoked` |
| invalid | The published key has `until` before `today`. | `key-expired` |
| invalid | The published key has `from` after the day of `at`. | `key-not-yet-valid` |
| confirmed | Otherwise. | `key-published` |

The file:

1. **Invalid** if any signature is invalid.
2. Else **valid, domain confirmed** if at least one signature is confirmed.
3. Else **valid, key unknown** if there is a signature.
4. Else **unsigned**.

What a reader shows and does:

- **Valid, domain confirmed**: "Signed by muster-gmbh.example." The reader names the domain, never just "verified". The person still has to know that this domain is the partner's.
- **Valid, key unknown**: the data is whole, but nothing ties the key to the domain. The reader remembers the key (section 8) and says so.
- **Unsigned**: the data is as trustworthy as the mail it came in.
- **Invalid**: the reader MUST NOT take data from the file.

`at` is written by the signer and proves no time. It is only held against `from`.

### 7.1 Warnings

Besides the result, a reader SHOULD warn:

| Code | When |
|---|---|
| `expired` | `meta.validUntil` is before `today`. |
| `declared-domain-differs` | `trust.domain` is set and no signature is from that domain. |
| `domain-differs` | The website or a mail address in the file is at a host that is neither the signing domain, nor below it, nor above it. In 1.1 the addresses in `emails` count too. |
| `document-expired` | 1.1. An entry in `documents` has `validUntil` before `today`. |

## 8. Replacing a file the receiver holds

The fraud BIX is built against: a forged message says "our bank details have
changed" and names the forger's account.

A receiver that keeps a partner's data SHOULD keep the BIX file it took the data
from, or at least its content hash, its IBANs, its document keys (section 3.12) and
the domain and key of each signature that held. When a new file for the same partner arrives, it compares.

**Continuity.** The new file continues the held one if the new file is not invalid
and either

- one of its signatures holds under a domain and key that also signed the held file, or
- one of its signatures is confirmed (section 7) under a domain that signed the held file.

The second case covers a company that has changed its key.

| Code | When | Weight |
|---|---|---|
| `iban-changed-unproven` | The set of IBANs differs, and the new file does not continue the held one. One exception: the held file was unsigned and the new file is confirmed. | Stop. Confirm by phone, on a number already known, before paying. |
| `iban-changed` | The set of IBANs differs, and the new file continues the held one (or the exception applies). | Tell the person. |
| `document-keys-changed-unproven` | 1.1. The new file lists a key in `entity.powers` that the held file does not, and the new file does not continue the held one. The same exception applies. | Accept no document signed with the new key until the change is confirmed by a way already known. |
| `signer-changed` | The IBANs are the same, the held file was signed, and the new file does not continue it. | Tell the person. |
| `older-revision` | The new `revision` is lower. | Do not replace. |
| `same-revision` | The `revision` is equal and the hash differs. | Note only: two files of one day; take the one that came last from the sender. |
| `not-linked` | The hash differs and `supersedes` is not the hash of the held file. | Note only: a revision may be missing in between. |
| `other-company` | Neither the VAT ID nor the name matches. | Do not replace. |

`supersedes` is a convenience for ordering. It is not a protection: anyone can copy
a hash into a forged file. The protection is continuity of the signer.

## 9. Personal data

A BIX file about a company is business data. A file about a sole trader, and any
named contact, is personal data under the GDPR.

- A writer includes only what the receiver needs to invoice, pay or reach the company.
- Contacts are optional. Role mailboxes are preferred to names.
- A file put on a public website is public. A company SHOULD publish there only what its imprint shows anyway, and send the full file to partners directly.
- A receiver uses the data for the business relationship it was sent for.
- `entity.powers` (1.1) names people and may carry their keys and limits. Representatives in the commercial register are public; limits and keys are not. A writer MUST list a person in `powers` only with that person's knowledge, and SHOULD leave `limit` and `keys` out of a file it publishes on its website.
- A named person in a `place` note or a document note is personal data too. Role names are preferred.

## 10. Carrying a file

**Mail.** As an attachment with the default name and the media type of section 1.

**PDF.** As an embedded file (ISO 32000-1, 7.11.4) under its default name, listed
in the `EmbeddedFiles` name tree and in the `AF` list of the catalogue, with
`AFRelationship` `Supplement` and the media type as `Subtype`. This is allowed in
PDF/A-3. In a ZUGFeRD or Factur-X invoice the BIX file sits beside `factur-x.xml`
and does not replace or change it. The BIX file is embedded before a PDF is signed
or sealed.

A BIX file inside an invoice describes the sender of the invoice. If its data and
the invoice disagree, the reader shows both and decides nothing by itself.

**Own website.** A company MAY serve its current file at
`https://<domain>/.well-known/bix.bix`.

**vCard.** A BIX file can be turned into a vCard 4.0 for address books (see
`mapping.md`). This loses the tax, payment and trust parts, which survive only as a
note. A vCard is never turned back into a BIX file.

## 11. Security notes

- **What a signature proves.** "Confirmed" proves control over the domain's web server or DNS on the day of the check. It does not prove that the domain belongs to the company named in the file. `muster-gmbh.example` and `muster-gmbh-rechnung.example` are different domains, and a reader shows the domain so that a person can see it.
- **Unknown is not confirmed.** A reader MUST NOT show the two alike.
- **Stripping.** An attacker can remove the signatures from a file. So an unsigned file that replaces a signed one is treated as a change of signer (section 8).
- **A stolen key.** The company sets `revoked` in its key file. From then on every file under that key is invalid, and it issues a new one under a new key.
- **Offline.** Without a lookup the best result is "unknown". A reader MAY cache a domain's keys for up to a day, and MUST NOT call a signature confirmed on a cache older than that.
- **Parsing.** A reader refuses files over its size limit and parses with a JSON parser that does not execute anything. Text from a file is data: it is escaped before it is shown.
- **Listed documents (1.1).** An entry in `documents` is the company's statement, not the authority's. A matching hash shows only that the company listed this PDF (section 3.10).
- **Document keys (1.1).** They are endorsed by the file and never judge a BIX signature (section 3.12). A forger who replaces a file to add his own document key meets the same continuity check as one who changes an IBAN (section 8).
- **The algorithm.** Ed25519 only. A reader MUST refuse any other `alg` in a 1.0 or 1.1 signature. A later version can add algorithms; an eIDAS seal (X.509) would be a new signature kind beside the domain key.

## 12. Test vectors

`test/vectors.json` holds payloads with their canonical form, content hash, default
file name, signed message and signature under public test keys. `test/well-formed.json`
holds files a reader must accept, with their hash, and files it must refuse, with a
path it must report; each names the reader version, 1.0 or 1.1. An implementation is
right when it reproduces all of them. `tool/` (TypeScript) and `test/check_vectors.py`
(Python, no packages) are two independent implementations that do.
`examples/documents/` holds the invented sample papers whose hashes the construction
example lists.
