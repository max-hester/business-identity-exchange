# BIX 1.1 -- Business Identity Exchange

Status: draft 4, 14.12.2026. Licence: CC BY 4.0. Replaces nothing: BIX 1.0 (draft 1,
05.12.2026) stays in force, and every 1.0 file is a 1.1 file.

Draft 4 adds two things. The EUID, the European Unique Identifier of the business
registers, becomes a known scheme of `entity.ids` (section 3.2.1); this adds no member, so
a file that carries an EUID can still say `1.0`. And the invoice signature (section 15): a
detached signature by the domain's key over one e-invoice, which binds the exact XML bytes
to the domain and repeats in clear the accounts and the amount a receiver is about to pay.
It is a file of its own beside the invoice and changes neither the invoice nor the BIX file.

Draft 3 adds the transparency log (section 14): an optional public, append-only log of a
domain's key and payment-data changes, built on RFC 9162 and the C2SP checkpoint and tile
formats. It adds one optional member, `trust.logSalt` (section 14.3), which holds the
secret salt of the payment commitment. Because 1.1 is still a draft, the member is part of
1.1 (section 14.2).

Draft 2 adds the DNS digest record (section 13): a domain publishes short digests of
single values of its file, such as an IBAN, so a receiver can check one value against
the domain without a key. The file format does not change, so this stays version 1.1:
the version rules of section 1.1 are about the file, its members and its hash, and none
of them changes. The record carries its own version tag, `v=BIX1D`.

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
| `ids` | no | Further identifiers, each `scheme` and `id`. Known schemes: `GLN`, `LEI`, `EORI`, `DUNS`, `EUID` (draft 4, section 3.2.1). |
| `powers` | no | 1.1. What each representative may do, and keys for document signatures. Section 3.12. |

### 3.2.1 The EUID (draft 4)

The European Unique Identifier (EUID) is the identifier every company in a business
register of the EU or the EEA has for the exchange between registers (BRIS). Article 16(1)
of Directive (EU) 2017/1132 gives each company a unique identifier; section 9 of the Annex
to Commission Implementing Regulation (EU) 2021/1042 names it EUID and gives its elements,
in this order:

| Element | Required | Content |
|---|---|---|
| Country code | yes | The state of the register: ISO 3166-1 alpha-2, except `EL` for Greece. |
| Register identifier | yes | The domestic register that holds the company. |
| Registration number | yes | The number of the company in that register. |
| Verification digit | no | To avoid identification errors. |

The regulation names the elements and says the structure complies with ISO 6523; it
fixes no separator and no length. The registers write the EUID as country code and
register identifier, a full stop, and the registration number as the register writes it.
German entries look like `DEK1101R.HRB116737` (Handelsregister Hamburg) and
`DEF1103R.HRB253966B` (Amtsgericht Charlottenburg, Berlin): `DE`, the code of the register
court (a letter, four digits and a register letter), a full stop, the register type
(`HRA`, `HRB`, `GnR`, `GsR`, `PR`, `VR`) and the number with any suffix, all without
spaces.

**In the file.** An EUID is an entry of `entity.ids` with the scheme `EUID`, like a LEI:

```json
"ids": [{ "scheme": "EUID", "id": "DEF1103R.HRB123456B" }]
```

1. It is optional. A company SHOULD give it when it has one, and SHOULD give at most one: the EUID of the company itself, not of a branch.
2. A writer copies it as the register shows it, in the BRIS search of the European e-Justice Portal or in the national register. It never builds one from the court name.
3. It MUST match this pattern (the country codes of the registers connected to BRIS; at most 80 characters):

   ```
   ^(AT|BE|BG|CY|CZ|DE|DK|EE|EL|ES|FI|FR|HR|HU|IE|IS|IT|LI|LT|LU|LV|MT|NL|NO|PL|PT|RO|SE|SI|SK)[A-Z0-9_]{1,20}\.[A-Za-z0-9][A-Za-z0-9./-]{0,56}$
   ```

   The registration number may hold full stops, hyphens and slashes, as in Belgium
   (`BEKBOBCE.1014.559.919`) and Romania. The pattern checks the structure, not that the
   register issued the number. An informative pattern for the German form is
   `^DE[A-Z][0-9]{4}[A-Z]?\.(HRA|HRB|GnR|GsR|PR|VR)[0-9]+[A-Z]{0,4}$`; a reader MUST NOT
   refuse a German EUID for not matching it.
4. An EUID that does not match the pattern does not make the file malformed (a 1.0 file may already carry one under the scheme `EUID`, and draft 4 changes no file's status). A reader ignores it and warns `euid-malformed`.
5. **The German register number.** If the EUID starts with `DE` and the file has `entity.register.number`, the part after the full stop and the register number MUST be the same when both are compared as the digest tag `reg` compares (section 13.3: upper case, only `A-Z 0-9`): `DEF1103R.HRB123456B` and `HRB 123456 B` agree. Otherwise a reader warns `euid-register-differs`. The court is not compared: the EUID names it by code, the file by name. For other countries the number in the EUID and the national register number need not have the same form, and nothing is compared.

**How receivers use it.** The EUID names one company in all registers of the EU and the
EEA, so a receiver can look the company up in BRIS by it and need not guess the court. It
is the identifier the business wallets of the EU are built on: the Commission's proposal
for European Business Wallets (COM(2025) 838) uses the EUID to identify wallet owners that
are in a business register, and the WE BUILD large-scale pilot uses it in the owner
identification data of a legal person (EBWOID). A receiver that holds a wallet attestation
of a legal person can match it to a BIX file by the EUID. The match says that the file and
the attestation name the same company. It does not say that the file comes from that
company: only a signature (sections 5 to 8) says who vouches for the file.

In an EN 16931 invoice the EUID may be written as the seller legal registration identifier
(BT-30). At the time of draft 4 no ISO 6523 code for the EUID as a scheme was found, so
`mapping.md` names none.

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
| `logSalt` | Draft 3. The secret salt of the payment commitment of a transparency log: 32 random bytes, base64url (43 characters). Section 14.3. |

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

Draft 3: the key file MAY carry `logs`, a list of the origins of the transparency logs
the company submits to (section 14.11). A reader that does not use it ignores it.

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

The four results stay as they are in 1.0. A reader that implements the DNS digest
record (section 13) checks it beside them; the digest check never changes the result
of a file. An unsigned file stays unsigned, even if every value in it is confirmed by
DNS (section 13.6).

### 7.1 Warnings

Besides the result, a reader SHOULD warn:

| Code | When |
|---|---|
| `expired` | `meta.validUntil` is before `today`. |
| `declared-domain-differs` | `trust.domain` is set and no signature is from that domain. |
| `domain-differs` | The website or a mail address in the file is at a host that is neither the signing domain, nor below it, nor above it. In 1.1 the addresses in `emails` count too. |
| `document-expired` | 1.1. An entry in `documents` has `validUntil` before `today`. |
| `iban-not-in-dns` | Draft 2. The domain's digest record publishes `iban`, and an IBAN of the file, or one the person typed, is not among its digests. Weight as `iban-changed-unproven`: stop, and confirm by phone on a number already known before paying. Section 13.6. |
| `value-not-in-dns` | Draft 2. Another value is not among the digests its tag publishes. Section 13.6. |
| `file-not-current` | Draft 2. The digest record has `f`, and it is not the start of the content hash of the file. Section 13.6. |
| `digest-record-invalid` | Draft 2. The domain has a digest record that is malformed. Nothing is checked against it. Section 13.2. |
| `payment-not-in-log` | Draft 3. The domain logs, and the file's payment commitment is in none of its entries. Weight as `iban-changed-unproven`. Section 14.7. |
| `payment-outdated-in-log` | Draft 3. The domain has logged other accounts since this file. Section 14.7. |
| `payment-changed-recently` | Draft 3. The log shows the file's accounts brought in by a change within the recent window. Section 14.7. |
| `key-revoked-in-log` | Draft 3. A key that signed the file is revoked in the log. Section 14.7. |
| `log-key-reset` | Draft 3. The domain started over with new keys within the recent window. Section 14.7. |
| `log-history-invalid` | Draft 3. The domain's entries in a log do not hold. Nothing is taken from that log. Section 14.7. |
| `euid-malformed` | Draft 4. An `entity.ids` entry with the scheme `EUID` does not match the pattern of section 3.2.1. It is ignored. |
| `euid-register-differs` | Draft 4. A German EUID names another number than `entity.register.number`. Section 3.2.1. |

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

**Continuity for the IBAN through DNS (draft 2).** If the new file does not continue
the held one, but every IBAN of the new file is a `match` in the digest record
(section 13) of a domain that signed the held file, or of a domain the receiver
recorded for this partner from its own knowledge, the set of IBANs counts as continued:
a changed IBAN is `iban-changed`, not `iban-changed-unproven`. The new file must not be
invalid and must have at least one IBAN. This is continuity for the IBANs only. It
does not count for `signer-changed` or `document-keys-changed-unproven`, and a domain
named in an unsigned new file, or in its `trust.domain`, never counts.

Why: a digest record proves what the second case of continuity proves about an
account: that whoever controls the domain today stands behind it. It proves nothing
about who wrote the rest of the file, so it cannot stand in for the signer. DNS is
weaker than the key file over HTTPS when DNSSEC is missing (section 11); it is the
same as a key published by DNS record (section 6.2), which section 7 already accepts.
The domain must come from the held file or from the receiver, because a forger can
publish a digest record for a domain of his own and name it in his file.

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
- **The DNS digest record (draft 2) is public, and so is its salt.** Anyone can test a guess against it: is `DE89370400440532013000` the account of `muster-gmbh.example`? The scrypt cost (section 13.8) makes each guess cost about 0.12 seconds of one processor core and 32 MiB of memory, and the salt of each domain stops a table computed once for all domains. It does not make a targeted search impossible. A German IBAN of a known bank has 10^10 candidates (ten digits of account number; the IBAN check digits follow from them). Trying all costs about 1.2 x 10^9 core-seconds, about 325,000 core-hours: at cloud prices of a few cents per core-hour, some thousands of euros per bank code, or 3.8 years on the 18-thread laptop the figures were measured on. The 32-bit digest leaves about 2.3 candidates of the 10^10 per digest, but most German banks also put a check digit into the account number, which cuts the candidates and the cost by about ten; then the true account is usually the only one left. So the truncation is no privacy protection for a single account; only the cost is, and only against an attacker who would not pay a few hundred to a few thousand euros. A VAT ID (DE: 10^8 candidates) takes about 3,250 core-hours; a role mailbox is guessed in a few tries.
- **The transparency log (draft 3)** holds the domain, its public keys, times and a commitment to the accounts under a secret 256-bit salt that only holders of the file have. It discloses no account, but it does disclose when a domain changed its accounts; for a sole trader whose domain is his name that is personal data. Section 14.12.
- Business IBANs, VAT IDs and tax numbers are printed on every invoice, so for them the record says nothing new to anyone who has had an invoice. A sole trader's private account is personal data: a company SHOULD publish `iban` only for business accounts, and a sole trader who invoices from a private account SHOULD leave `iban` out. Every field of the record is opt-in. `mail` SHOULD list role mailboxes only (`rechnung@...`), never a person's address.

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

An invoice signature (section 15) travels beside the XML in the same way, as its own
embedded file named after the XML (section 15.4).

**No fetching from a website.** A file reaches the receiver from the sender: by mail,
inside a PDF, by upload or by hand. This specification defines no address on a
company's website from which a reader fetches the company's file, and a reader SHOULD
NOT take a file, or a value it checks against the DNS digest record (section 13), from
the company's website. BIX 1.0 and draft 1 of 1.1 named `/.well-known/bix.bix` for
this; draft 2 withdraws it. Only the keys (section 6) are looked up under the domain.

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
- **DNS digest record: spoofing (draft 2).** A digest record comes over plain DNS. On a hostile network, or through a poisoned resolver, an attacker can answer with his own record, salt and digests, and his IBAN then matches. A company SHOULD sign its zone with DNSSEC, and a reader that can check DNSSEC SHOULD do so and SHOULD say whether it did. A reader without DNSSEC treats a `match` as what it is: a statement of whoever answered for the domain on the network in use. It SHOULD use a resolver it trusts (the company's own, not one of a public Wi-Fi), and it SHOULD NOT let a DNS `match` alone release a payment to an account that is new for this partner; that still takes the call of section 8. A `mismatch` needs no DNSSEC to be acted on: stopping is always safe.
- **DNS digest record: a taken-over domain.** Whoever controls the domain's DNS can publish any digests, just as he can publish any key. Record and file changed by the same attacker are not detected. The call on a number already known is the control that still works.
- **DNS digest record: caching.** Resolvers keep a record for its TTL. A company that changes an account publishes the new record first, waits out the TTL of the old one, then sends the new file; a receiver may otherwise see `iban-not-in-dns` for a genuine new account, and should then ask, not pay. A TTL of one hour (3600) is a fair choice. A reader MAY cache a digest record for its TTL, at most a day.
- **DNS digest record: changing the salt.** A new `s` changes every digest. A company MAY change it at any time, and replaces the whole record at once; there is no overlap and no announcement. Changing it does not undo what was already learned from the old record.
- **DNS digest record: forgery.** A forger cannot choose an IBAN freely: it must be an account he controls. His chance that one such account matches one published digest is 1 in 2^32, about 1 in 4.3 billion (section 13.7).
- **DNS digest record: no secret.** The salt of the digest record is public by design, so a targeted search finds an account behind a digest for some hundreds to some thousands of euros of computing (section 9). The commitment of the transparency log is built differently, with a secret salt, and the two never share a salt (section 14.13).
- **Transparency log (draft 3).** Equivocation, hidden entries, flooding, stolen keys and timing: section 14.13.
- **Invoice signature (draft 4).** Replay, a stolen key, the visible PDF text, and what it is in law: section 15.7.
- **The algorithm.** Ed25519 only. A reader MUST refuse any other `alg` in a 1.0 or 1.1 signature. A later version can add algorithms; an eIDAS seal (X.509) would be a new signature kind beside the domain key.

## 12. Test vectors

`test/vectors.json` holds payloads with their canonical form, content hash, default
file name, signed message and signature under public test keys. `test/well-formed.json`
holds files a reader must accept, with their hash, and files it must refuse, with a
path it must report; each names the reader version, 1.0 or 1.1. An implementation is
right when it reproduces all of them. `tool/` (TypeScript) and `test/check_vectors.py`
(Python, no packages) are two independent implementations that do.
`examples/documents/` holds the invented sample papers whose hashes the construction
example lists. `digest` in `test/vectors.json` holds the DNS digest vectors of section
13: single values in the forms people write them with their normalised form and digest
under a fixed salt, records made from the examples, and records a reader must read,
refuse or ignore, with the result of each value checked. Both implementations
reproduce them. `log` holds the transparency log vectors of section 14 (section 14.14).
`invoice` holds the invoice signature vectors of section 15 (section 15.8), and `euid` the
EUID vectors of section 3.2.1: EUIDs that match with their parts, EUIDs that must be
refused, and German EUIDs beside a register number with the warnings a reader gives.

## 13. DNS digest record (draft 2)

### 13.1 Purpose

A company publishes in DNS short digests of single values of its file: above all its
IBANs, also its VAT ID, tax number and others. A receiver who holds one value checks
it against the company's domain. Two uses:

- An unsigned file is confirmed field by field by the domain, with no key to manage.
- A value read off a document that carries no BIX file at all, such as the IBAN on a plain PDF invoice, is checked against the domain of its sender.

The record is opt-in, field by field. It changes no file, no hash and no signature.

### 13.2 The record

One TXT record at `_bix-digest.<domain>`:

```
_bix-digest.muster-gmbh.example. IN TXT "v=BIX1D; s=AAECAwQFBgcICQoLDA0ODw; f=211df962142520ab; iban=4ce880a5,77e2a545; vat=8c7974a8; tax=731511e3"
```

The record is a list of tags `name=value`, separated by `;`, in the style of the key
record of section 6.2.

1. The first tag is `v=BIX1D`. A TXT value whose first tag is not `v=BIX1D` is not a digest record and is ignored, like an SPF record at the same name.
2. A tag name is lower-case letters and digits, starting with a letter. White space (space and tab) around names, `=`, values and `;` is ignored. Empty parts between semicolons, and a final `;`, are allowed.
3. No tag appears twice.
4. A record may be split into several strings of up to 255 bytes; a reader joins them without a separator. All joined, a record MUST NOT be longer than 1,000 bytes.
5. If a name holds two or more digest records, none counts.

| Tag | Required | Value |
|---|---|---|
| `v` | yes | `BIX1D`. First. |
| `s` | yes | The salt: 16 random bytes, base64url without padding (22 characters, in canonical form). Chosen by the company for its domain. |
| `f` | no | The first 16 hex digits of the content hash (section 2.2) of the company's current file, lower case. |
| `iban` | no | Digests of the IBANs of `payment.accounts`. |
| `vat` | no | Digest of `entity.vatId`. |
| `tax` | no | Digest of `entity.taxNumber`. |
| `bid` | no | Digest of `entity.businessId`. |
| `reg` | no | Digest of `entity.register.number`. |
| `peppol` | no | Digest of `einvoice.receive.peppolId`. |
| `leitweg` | no | Digest of `einvoice.receive.leitwegId`. |
| `cid` | no | Digest of `payment.creditorId`. |
| `mail` | no | Digests of the invoicing addresses: `einvoice.receive.email`, and `email` and `emails` of contacts with the role `invoicing`. |

Each field tag holds a comma list of 1 to 20 digests, each 8 lower-case hex digits,
no digest twice. So two accounts, two forms of a tax number or two invoicing mailboxes
each get their own digest. The order means nothing.

A record that breaks rules 2 to 4 or this table (no `s`, a salt of the wrong form, an
`f` that is not 16 hex digits, a digest that is not 8 lower-case hex digits, more than
20 digests in a tag, a digest twice) is malformed: the reader checks nothing against it
and warns `digest-record-invalid`. Tags the reader does not know are ignored, with any
value. A later change of the digest function (another cost, another truncation) needs
a new `v` value, never a new tag, because a reader that ignored such a tag would
compute wrong digests and report false mismatches.

A company SHOULD list every value of a tag it publishes: every account it asks to be
paid to, every invoicing mailbox. An account left out is reported as not in DNS.

### 13.3 Normalisation

A digest is made of the normalised value, so that the forms people write give the same
digest. The value is first put in Unicode NFC. "Upper case" and "lower case" below
change the ASCII letters only (`a` to `z`, `A` to `Z`); other characters stay as they
are, so every language computes the same.

| Tag | Normalised value | A value that cannot be checked |
|---|---|---|
| `iban` | Upper case; every character other than `A-Z 0-9` dropped. `DE89 3704 0044 0532 0130 00` gives `DE89370400440532013000`. | Fails the IBAN check digits (section 3.4). |
| `vat` | Upper case; every character other than `A-Z 0-9 + *` dropped. `DE 123 456 789` gives `DE123456789`. | Does not match the pattern of `vatId` (prefix of two letters, then 2 to 12 characters). |
| `tax` | Upper case; every character other than `A-Z 0-9` dropped. `30/123/45678` gives `3012345678`. | Empty. |
| `bid` | As `tax`. `DE123456789-00001` gives `DE12345678900001`. | Empty. |
| `reg` | As `tax`, over the register number alone. `HRB 123456 B` gives `HRB123456B`. | Empty. |
| `peppol` | Spaces, tabs, line breaks and no-break spaces dropped; lower case; a leading `iso6523-actorid-upis::` dropped. `9930:DE123456789` gives `9930:de123456789`. | Not four digits, a colon and an ID. |
| `leitweg` | Spaces, tabs, line breaks and no-break spaces dropped; upper case. | Does not match the pattern of `leitwegId`. |
| `cid` | As `iban`. | Does not match the pattern of `creditorId`. |
| `mail` | Spaces, tabs and line breaks at both ends dropped; lower case. | Not `local@host.tld`. |

**Why `reg` covers the number only.** The same court is written in many ways
(`Amtsgericht Charlottenburg`, `AG Charlottenburg`, `Registergericht Berlin`). With
the court in the digest, honest values would come out as mismatches, and a mismatch
must mean something. The number with its type (`HRB`, `HRA`, `GnR`, `PR`, `VR`) is
what a receiver checks.

**A German tax number** has a form of the Land (`30/123/45678`) and a federal form of
13 digits. They give different digests. A company publishes the form it prints on its
invoices, or both in one `tax` list.

### 13.4 The digest

```
digest = first 8 hex digits (lower case) of
         scrypt(P = UTF-8 of "BIX1D|" + domain + "|" + tag + "|" + normalised value,
                S = the 16 bytes of s, N = 2^15, r = 8, p = 1, dkLen = 32)
```

scrypt is RFC 7914. `domain` is the domain of the record: lower case, no final dot, an
international name in its `xn--` form. `tag` is the field tag, such as `iban`. The
first 8 hex digits are the first 4 bytes, 32 bits, of the output.

The domain and tag are inside the password, so a record copied to another domain, or a
digest moved to another tag, matches nothing. Implementations must allow scrypt more
memory than many default to: 128 x N x r is 32 MiB, and the default limit of Node's
`crypto.scryptSync` and of Python's `hashlib.scrypt` (32 MiB) refuses it; set the
limit to 64 MiB.

### 13.5 Checking

**Which domain.** The domain to check, in this order:

1. The domain the receiver already knows as the partner's: from its own records, a contract, the held file.
2. A domain that signed the held file (section 8).
3. A domain whose signature on the file is confirmed (section 7).
4. A signing domain of the file, or its `trust.domain`, or the host of the sender's mail address. These come with the file. A forger can name a domain of his own and publish a record for it. The reader MUST show the domain with every result, as it does for a signature.

**Lookup.** The lookup of `_bix-digest.<domain>` ends in one of four ways: **found**
(one valid digest record), **invalid** (a malformed record, or more than one), **none**
(no TXT record with `v=BIX1D`), **not available** (no network, a DNS error).

**Each value.** For a value and its tag, with a record found:

| Result | When |
|---|---|
| `match` | The record has the tag, and the digest of the normalised value is among its digests. |
| `mismatch` | The record has the tag, and the digest is not among them. |
| `not-published` | The record does not have the tag. |

A value that cannot be normalised (section 13.3) is not checked; a reader tells the
person the value is malformed. A reader of a file checks every value of the file that
has a tag: every IBAN, the VAT ID, and so on.

**The current file.** If the record has `f` and a file is in hand, the file is the
current one if its content hash starts with `f`.

### 13.6 What a reader shows and does

The result of section 7 stays the first thing a reader shows, and the digest check
never changes it. Beside it:

- **All checked values of a tag match, and no value of any tag is a mismatch:** the reader names what DNS confirms, and the domain: "Unsigned, IBAN confirmed by DNS of muster-gmbh.example." It names each tag whose values all match ("IBAN and VAT ID confirmed by DNS of ..."). It MUST NOT call the file or the value "valid", "verified" or "checked" without the domain, and MUST NOT show a DNS confirmation like a signature that is confirmed: the file stays unsigned, and nothing says who wrote the rest of it.
- **An IBAN is a mismatch, and the record publishes `iban`:** warning `iban-not-in-dns`. Stop. Confirm the account by phone, on a number already known, before paying. This holds for an IBAN of a file and for one the person typed or read off a PDF. The reader shows no confirmation line while any value is a mismatch.
- **Another value is a mismatch:** warning `value-not-in-dns`. Tell the person.
- **`f` is present and differs:** warning `file-not-current`. Ask the partner for the current file. It does not, alone, make an IBAN unproven.
- **The record is malformed:** warning `digest-record-invalid`. Nothing was checked.
- **No record, not available, or the tag not published:** nothing is confirmed and nothing is warned. A reader MAY note it. The absence of a record is never a reason to distrust a file; most domains will have none.

A value that is not published is neither confirmed nor refused.

### 13.7 Why 32 bits are enough against forgery

The forger of "our bank details have changed" needs his own account to match a digest
the real company published. He cannot choose an IBAN freely: it must be an account he
controls, opened at a bank under its checks. For one account the chance is 1 in 2^32,
about 1 in 4.3 billion, per published IBAN. With five published accounts and a
thousand accounts of his own, it is still about 1 in 860,000. He can compute offline
whether an account would match (the salt is public), but he cannot make a matching
account exist. A longer digest would add nothing he could exploit and would make the
record longer; a shorter one would let him try.

The 32 bits do not protect against an attacker who changes the record itself: he
controls the domain's DNS, or spoofs it (section 11).

### 13.8 Cost

scrypt with N = 2^15, r = 8, p = 1 takes 32 MiB of memory per digest. Measured on an
Intel Core Ultra 5 125H (2026 laptop, 18 threads):

| Implementation | Time per digest |
|---|---|
| Node 22, `crypto.scryptSync` (OpenSSL) | 116 to 119 ms |
| Node 22, pure JavaScript (`@noble/hashes`) | about 164 ms |
| Python 3.7, `hashlib.scrypt` (OpenSSL) | about 139 ms |
| All 18 threads at once (Node, OpenSSL) | about 83 digests per second; memory bandwidth limits it |

A receiver who checks one IBAN spends about a tenth of a second. A file with ten
checkable values takes about a second, a record of a company with every field about
the same. A phone may take two to four times as long. For the cost to a guesser, see
section 9.

### 13.9 Publishing and changing

- Make the record from the current file, with the fields chosen. Publish it before the file is sent, so that the file never arrives before its record.
- Change the record with every new file if it has `f`, and always when an account or another published value changes. Leave `f` out if the record cannot follow every revision.
- To change an account: publish the new record (old account out, new account in, or both while both are in use), wait out the TTL of the old record, then send the new file signed as section 8 asks.
- A new salt is allowed at any time. It needs every digest computed again. Keep the salt if the record is to be updated without changing it.
- A company that cannot keep the record current SHOULD remove it rather than leave it wrong: a stale `iban` stops genuine payments.

## 14. Transparency log (draft 3)

### 14.1 Purpose

A transparency log is a public list of the key and payment-data changes of domains, to
which entries are only ever added. It is built like Certificate Transparency (RFC 9162):
a Merkle tree, signed tree heads, inclusion and consistency proofs. It answers three
questions a single file cannot:

- **Is this the payment data the domain has declared, and since when?** A receiver sees when the accounts of a domain last changed. A change of a few days ago is the moment of most frauds.
- **Did the domain change anything behind its owner's back?** A company watches the log for entries under its domain. An entry it did not make means its key is stolen, and it learns this in a day, not after the first diverted payment.
- **Does everyone see the same history?** A log cannot show one buyer one account and another buyer another without leaving signed evidence.

The log is optional, for companies and for receivers. It changes no file other than by
the one member of section 14.3, no hash, no signature and no result of section 7. A
receiver that does not implement it loses nothing it had.

The log holds no account, no name and no clear-text data other than the domain and its
public keys. It orders entries and gives them a time; it cannot make or change an entry,
because every entry is signed by the domain's own keys.

What is reused and what is new:

| Part | Source |
|---|---|
| Leaf hash, node hash, tree head, inclusion proof, consistency proof and their checks | RFC 6962, section 2.1, as restated in RFC 9162, section 2.1. |
| Signed tree head | C2SP `tlog-checkpoint`, as a C2SP `signed-note` with an Ed25519 key, as in the Go checksum database (sumdb) and Sigstore. |
| Serving the tree and the entries | C2SP `tlog-tiles`. |
| Witness cosignatures (optional) | C2SP `tlog-witness` and `tlog-cosignature`. |
| Daily time anchor (optional) | OpenTimestamps. |
| The entry and the payment commitment | This section. |

No new proof format is defined. A Go program using `golang.org/x/mod/sumdb/tlog` and
`golang.org/x/mod/sumdb/note` checks the leaf hashes, proofs and checkpoints of the test
vectors (section 14.14) unchanged.

### 14.2 Version

Draft 3 adds this section and one optional payload member, `trust.logSalt` (section
14.3). Because 1.1 is still a draft, the member is added to 1.1 itself and does not start
a version 1.2. A file that carries it says `1.1` (section 1.1). A 1.0 reader ignores it,
as every 1.1 member. A reader built on draft 1 or 2 of 1.1 refuses a file that carries it
as not well formed, and must take the schema of draft 3; a draft makes no promise of
stability. Entries carry their own version tag, `"v": "BIX1L"`.

### 14.3 The payment commitment

**The salt.** `trust.logSalt` (draft 3) holds 32 random bytes, base64url without padding
in canonical form (43 characters, the last of `A E I M Q U Y c g k o s w 0 4 8`). It is
inside the payload, so it is hashed and signed like the rest. It travels with the file to
everyone the company gives the file to, and never into a log.

A writer MUST draw a new salt from a cryptographically secure random source whenever the
set of IBANs in `payment.accounts` changes, and MUST NOT draw a new one otherwise (a new
salt changes the commitment, and the log would show a payment change that did not
happen). A salt MUST NOT be reused across domains, and MUST NOT be the salt of the DNS
digest record (section 13), which is public.

**The commitment.**

```
commitment = SHA-256( UTF-8( "BIX1L-payment" LF canonical({ "domain": domain, "ibans": ibans, "salt": logSalt }) ) )
```

written as 64 lower-case hex digits. `LF` is U+000A; `canonical` is section 2.1. `domain`
is the domain of the entry, lower case, in its `xn--` form. `ibans` is the list of the IBANs
of `payment.accounts`, normalised as in section 13.3 (upper case, only `A-Z 0-9`), each
once, sorted. `logSalt` is the text of the member as written. A file without
`trust.logSalt` or without an account has no commitment.

The prefix separates the commitment from every other hash of this specification. The
domain inside binds it to one domain: a commitment copied into another domain's entry
matches no file. The salt makes it a hiding commitment: without the salt, nobody can test
a guessed IBAN against it.

**What it covers.** The set of IBANs only. A change of BIC, holder name or bank name does
not change the commitment. The fraud this section is built against is a changed account.

### 14.4 Entries

An entry is one JSON object, written in canonical form (section 2.1). The bytes of that
canonical form, UTF-8, are the leaf of the Merkle tree. An entry is at most 4,096 bytes.

| Member | Required | Content |
|---|---|---|
| `v` | yes | `BIX1L`. |
| `kind` | yes | `key-publish`, `key-rotate`, `key-revoke` or `payment-change`. |
| `domain` | yes | The domain, lower case, `xn--` form, no final dot. |
| `keys` | yes | The public keys (section 5.1, base64url, 43 characters) of the domain in force after this entry: 1 to 8, sorted, none twice. The key ID of each is its `kid` (section 5.1). |
| `revoked` | in `key-revoke` only | The keys this entry revokes: 1 to 8, sorted, each in force before the entry, none in `keys`. |
| `payment` | no | The commitment (section 14.3) in force after this entry. Absent when the domain lists no account or does not log its payment data. |
| `issued` | yes | When the domain made the entry, UTC: `2027-03-01T08:30:00Z`. |
| `prev` | yes, except in the first | The leaf hash (section 14.5, 64 lower-case hex digits) of the previous entry of this domain in this log. |
| `sigs` | yes | 1 to 4 signatures, each `{ "key": ..., "sig": ... }`: an Ed25519 signature (86 characters, base64url) over the bytes of `BIX1L`, one line feed, and the canonical form of the entry without `sigs`. No key signs twice. |

No other member is allowed. Each entry states the whole state after it (all keys and the
current commitment), so a receiver needs only the latest entry to judge a file, and the
earlier ones to see when the state changed.

**Kinds.**

| Kind | Meaning | Rule against the previous entry of the domain |
|---|---|---|
| `key-publish` | The first entry of a domain, or keys added. | The first entry of a domain MUST be `key-publish`. Later: `keys` holds every earlier key and at least one more. `payment` unchanged. |
| `key-rotate` | Keys replaced. | `keys` differs. `payment` unchanged. |
| `key-revoke` | Keys lost or stolen. | `revoked` lists keys in force before; `keys` holds none of them. `payment` unchanged. |
| `payment-change` | The set of IBANs changed (or the first commitment). | `keys` unchanged; `payment` differs (it may be absent: no account any more). |

"Unchanged" means both absent or both the same value. A key entry never changes the
payment commitment and a payment entry never changes the keys, so a receiver can tell a
change of accounts from a change of keys without the salt.

**Who signs.** Every signature MUST be by a key in `keys`, or by a key in force before the
entry that this entry does not revoke. At least one signature MUST be by a key in `keys`.
So a rotation is signed by the old and the new key, and a revocation by a key that stays.
A revoked key never signs again.

**Continuity and reset.** An entry continues the domain's history if at least one
signature is by a key in force before it and not revoked by it. An entry that does not is
a reset: the domain lost every key and starts over. A log accepts a reset (section 14.6
still requires the domain to publish the new keys), and a receiver warns about it (section
14.7).

**`issued`** is never earlier than the `issued` of the previous entry of the domain.

### 14.5 Tree, checkpoints and proofs

**Hashes.** For an entry with leaf bytes `e`, as RFC 6962:

```
leaf hash = SHA-256(0x00 || e)
node hash = SHA-256(0x01 || left || right)
```

The tree head of `n` leaves is MTH of RFC 6962 section 2.1: one leaf is its leaf hash; for
more, split at the largest power of two `k` smaller than `n` and hash the heads of the
first `k` and the remaining `n - k` leaves with the node hash. An inclusion proof is the
audit path PATH(m, D[n]) of RFC 6962 section 2.1.1; a consistency proof is PROOF(m, D[n])
of section 2.1.2. A receiver checks them by the algorithms of RFC 9162 sections 2.1.3.2
and 2.1.4.2. The leaves are in the order the log added them; an entry's index is its
position, from 0.

**Checkpoints.** The log signs its tree head as a C2SP `tlog-checkpoint`:

```
log.example/test
7
O02ym8OG2NMVGE17qlmgn3kAQgbHc57hhfnY6L/ut9Y=
```

three lines, each ending in a line feed: the origin (the log's name, no spaces, no `+`),
the tree size in decimal, the tree head in standard base64 with padding. Further lines
are extensions, which this section does not use. The text is signed as a C2SP
`signed-note`: a blank line follows the text, then one signature line per signer. A line
is U+2014 (EM DASH), a space, the key name, a space, and the standard base64 of the 4-byte
key hash and the 64-byte Ed25519 signature over the text. The key hash is the first 4
bytes of SHA-256 over the key name, a line feed, the byte 0x01 and the 32-byte public
key. The log signs under its origin as key name. The log's key is given in the
`signed-note` verifier form: `log.example/test+64f997c6+ARdFU7RW3d/GkI7KscEB/mqyHiuqBhd5W31DpjSCmT/V`.

A receiver accepts a checkpoint only if a signature line of the log key holds. Lines of
other keys (witnesses, section 14.8) are ignored for that purpose.

**Serving.** A log serves its checkpoint, its tiles and its entries as C2SP `tlog-tiles`
under a URL prefix: `<prefix>/checkpoint`, `<prefix>/tile/<L>/<N>`,
`<prefix>/tile/entries/<N>`. An entry bundle holds each entry as its leaf bytes with the
two-byte length of `tlog-tiles`. From tiles a client computes any inclusion or consistency
proof itself. Beside them a log offers:

| Request | Answer |
|---|---|
| `POST <prefix>/add` with the leaf bytes of one entry | `200` and `{ "index": <n> }` once the entry is sequenced; an error with a one-line reason if it is refused (section 14.6). |
| `GET <prefix>/domain/<domain>` | `{ "domain": "...", "entries": [ { "index": <n>, "entry": { ... } }, ... ] }`: every entry of the domain, oldest first. |

The domain list is a convenience and proves nothing by itself: a receiver checks each
entry's inclusion against a checkpoint, and the chain of `prev`. Whether the list is
complete is what monitors check (section 14.9). A log SHOULD include every accepted entry
in a checkpoint within one hour.

### 14.6 Submitting, and what a log checks

The company makes the entry, signs it, and sends it to each log it uses. It submits the
entry before it sends the file with the new data, and waits until the entry is in a
checkpoint, so that the file never arrives before its entry.

A log MUST refuse an entry unless:

1. It is well formed and follows the rules of section 14.4 against the latest entry of its domain in this log. `prev` MUST be the leaf hash of that latest entry, so there is one chain per domain per log and no fork.
2. Every key in `keys`, and every key that signs it, is published by the domain at the time of submission, by the lookup of section 6 (key file, or `_bix` TXT records if there is no key file): not `revoked`, `from` not after today, `until` not before today. A key that a `key-revoke` entry revokes need not be published any more.
3. `issued` is within one hour of the log's clock.

A log MAY refuse more than ten entries per domain per day and MAY ask a client to slow
down. A log never changes an entry. It does not check the payment commitment: it cannot,
and it need not; the commitment is the domain's statement, signed by the domain's keys.

### 14.7 What a receiver checks and shows

A receiver that implements the log does this beside sections 7, 8 and 13, for a file with
a commitment and a domain chosen as in section 13.5 (the domain it knows as the partner's,
then a domain that signed the held file, then a confirmed signing domain):

1. Find the logs (section 14.11). Fetch the domain's entries from each.
2. Check each entry: its inclusion in a checkpoint the receiver accepts (section 14.8), the rules of section 14.4, and the chain of `prev`. If any check fails, the history is **invalid**.
3. Judge the latest entry against the file:

| Status | When |
|---|---|
| `not-logged` | The log has no entry for the domain. |
| `no-commitment` | The file has no `trust.logSalt` or no account. |
| `match` | The latest entry's `payment` is the file's commitment. |
| `outdated` | An earlier entry has the file's commitment; the latest has another. |
| `not-in-log` | No entry of the domain has the file's commitment. |
| `invalid` | Step 2 failed. |

For `match`, the payment data holds since the `issued` of the earliest entry in the
unbroken run of latest entries that carry the commitment. If that entry is a
`payment-change`, the accounts changed then; if it is the domain's first entry, they were
first logged then, which is no change.

**Warnings.**

| Code | When | Weight |
|---|---|---|
| `payment-not-in-log` | `not-in-log`. | Stop. Confirm by phone, on a number already known, before paying. As `iban-changed-unproven`. |
| `payment-outdated-in-log` | `outdated`. | Ask the partner for its current file, by a way already known, before paying. |
| `payment-changed-recently` | `match`, and the run starts with a `payment-change` less than the recent window ago. | Confirm by phone, on a number already known, before the first payment to an account that is new for this partner. |
| `key-revoked-in-log` | A key that signed the file is in `revoked` of an entry. | Treat the signature as `key-revoked` (section 7): the file is invalid. |
| `log-key-reset` | A reset (section 14.4) less than the recent window ago. | As `payment-changed-recently`. |
| `log-history-invalid` | `invalid`. | Take nothing from this log. Keep the evidence (section 14.8). |

**The recent window** is 14 days unless the receiver sets another; a receiver MAY let the
person set it. It is the time a company needs to notice a foreign entry by its monitor and
revoke the key (section 14.9). A shorter window trusts the company's monitoring more.

**Section 8.** The log adds to the continuity rule; it does not replace it. A changed IBAN
that continues the held file (`iban-changed`) and was logged a few days ago also gets
`payment-changed-recently`: a thief of the signing key passes the continuity rule, and the
recent window is what catches him. In this draft a log match never turns
`iban-changed-unproven` into `iban-changed`, and never makes a file confirmed. The result
of section 7 stays the first thing a reader shows.

**What the reader says.** "Payment data logged by muster-gmbh.example since 2027-03-01" for
a match, with the domain and the date, never "verified". For `not-logged`, `no-commitment`
or a log that cannot be reached, nothing is confirmed and nothing is warned; most domains
will not log.

**A log that cannot be reached.** The check fails open, never silently: the reader shows
"Log not reachable: payment history not checked", and goes on with sections 7, 8 and 13.
A log outage must not stop the payments of every company that uses it, and a log is not
a party to the payment. One exception narrows this: a receiver that has seen the domain in
a log before (section 14.11) SHOULD NOT release a first payment to an account that is new
for this partner while that log cannot be reached, unless the change is confirmed by phone
on a number already known. An attacker who blocks the log then gains nothing over the
case without a log.

### 14.8 One history for everyone: consistency, witnesses, gossip

A log could show buyer A a tree in which `muster-gmbh.example` has the true account, and
buyer B another tree in which it has a forger's (a split view). Each tree alone is
consistent; only a comparison shows the fork. The rules:

- **Keep the newest checkpoint.** A receiver keeps, per log, the largest checkpoint it has accepted. For each newer one it fetches or computes a consistency proof from the kept size and checks it (RFC 9162 section 2.1.4.2). A checkpoint that is not consistent with the kept one is refused, and both signed checkpoints are kept as evidence.
- **Equivocation is provable.** Two checkpoints of one origin, both signed by the log key, of the same size with different heads, or of sizes for which no consistency proof exists, prove that the log forked. Anyone who holds such a pair SHOULD publish it; receivers then stop trusting that log.
- **Witnesses (optional).** A witness (C2SP `tlog-witness`) cosigns a checkpoint (C2SP `tlog-cosignature`) only after it has checked consistency with the last checkpoint it cosigned for that log. A receiver MAY require cosignatures of at least `k` witnesses it has configured. A split view then needs the log and `k` witnesses to collude.
- **Gossip.** Software that runs at many receivers SHOULD let its installations compare checkpoints, for example through its vendor's server or by sending the newest checkpoint along with its own traffic. Checkpoints hold no personal data and may be shared freely.

### 14.9 Monitors

A monitor reads every entry of a log, from the entry tiles, and checks that the tiles
match the checkpoints. A company SHOULD run a monitor for its own domains, or use a
service that does, and check at least daily:

- Every entry under its domain MUST be one it made. A foreign entry means a stolen key or a taken-over domain: revoke the key in the key file (section 6.1), log a `key-revoke` entry, log a `payment-change` back to the true accounts if needed, and tell its partners by a way they already know.
- The domain list (section 14.5) MUST show every entry the monitor found under the domain. A log that hides entries from that list is misbehaving.

A monitor also sees resets, and entries under look-alike domains, which a company MAY
watch too.

### 14.10 Operators

- **Several logs.** A company MAY submit each entry to several logs. A receiver MAY require entries in more than one of the logs it trusts. Each log has its own chain per domain; a receiver judges each log alone, and a `not-in-log` or `invalid` in any log it trusts is reported.
- **No log is a party.** A log learns domains, public keys, commitments and times. It cannot read an account, cannot make an entry, and cannot change one without breaking signatures and proofs.
- **Time anchor (optional).** An operator MAY stamp, at least once a day, the SHA-256 of its newest checkpoint text with OpenTimestamps, and serve the proof at `<prefix>/ots/<size>.ots`. The proof shows that a tree of that size and head existed before a Bitcoin block; it bounds how far a log could back-date a fork. Only an aggregated hash reaches the block chain. No entry is stored on a block chain, and no token is involved.
- **Operation.** A log SHOULD keep running for years, publish its policy (who may submit, rate limits, retention, how it handles erasure requests, section 14.12) and announce a shutdown at least a year ahead. When a log shuts down, it freezes: it serves its last checkpoint and tiles read-only.

### 14.11 Finding logs

There is no registry. At the time of draft 3 no log is operated for this specification, so
this section lists none. A later draft lists the known logs here, each with its origin,
URL prefix and verifier key.

- **The receiver's list.** A receiver configures the logs it trusts: origin, URL prefix, verifier key. Only those count.
- **The domain names its logs.** In its key file (section 6.1) a company MAY add `"logs": ["log.example/test"]`: the origins of the logs it submits to. A company with DNS only MAY publish one TXT record per log at `_bix-log.<domain>`: `v=BIX1L; o=log.example/test`. A receiver looks in each named log that is on its own list, and MAY look in all logs on its list.
- **Remember.** A receiver that has once found the domain in a log SHOULD keep looking there for that domain, whatever the key file names later. Otherwise an attacker who takes over the domain removes the `logs` member and the log is never asked.

A key file reader that does not know `logs` ignores it, as section 6.1 allows any reader
to ignore members it does not use.

### 14.12 Personal data and deletion

An entry holds a domain, public keys, a salted commitment, times, a hash of the previous
entry and signatures. It holds no IBAN, no name, no address and no contact.

**The commitment discloses no account.** An IBAN has little entropy: a German IBAN of a
known bank has at most 10^10 candidates, so a plain SHA-256 of it is found by trying all,
in minutes, and stays personal data for a sole trader's account. With a 256-bit secret
salt a guess cannot be tested without the salt; the work to find the salt is 2^256. The
log operator and the public do not hold the salt. Whether such a value is personal data
under the GDPR depends on whether its holder has means reasonably likely to be used to
link it to a person (Recital 26 GDPR; Court of Justice, C-582/14 Breyer, 19.10.2016). Those
who hold the salt hold the file, and with it the IBAN in clear; the log tells them nothing
about the account they did not have. A holder of an old file learns nothing about a new
account either, because the salt changes with every change of accounts (section 14.3).

**What the log does disclose.** That a domain logs, when it changed keys, and when it
changed accounts, and how often. For a company this is business data. For a sole trader
whose domain is his name (`erika-mustermann.example`), the domain and these times are
personal data about him. Such a trader SHOULD weigh this before logging, or log under a
business domain. Entries exist only when the domain's own key submits them; nobody can
log a domain without its keys.

**Lawful basis and erasure.** A log processes entries to prevent payment fraud, a
legitimate interest (Article 6(1)(f) GDPR; Recital 47 names fraud prevention as one). A log
cannot remove a leaf without breaking every later tree head. On a justified erasure
request an operator MAY stop serving the entry's bytes (in entry bundles and the domain
list) while the leaf hash stays in the tree, so every proof of other entries still holds.
The leaf hash reveals nothing without the entry: the entry holds 64-byte signatures. A
receiver that meets a withheld entry of a domain treats the domain's history in that log
as not available, not as invalid. A log publishes how it handles such requests (section
14.10).

### 14.13 Security considerations

- **Equivocation.** A log can sign two different histories. Consistency checks, kept checkpoints, witnesses and gossip (section 14.8) make this detectable and provable; they do not prevent it. A receiver that requires no witness and never compares checkpoints is exposed to a log that targets it alone.
- **A log that hides entries.** A log can leave an entry out of the domain list, or refuse to sequence an entry. Monitors (section 14.9) catch the first; the company catches the second when its entry does not appear within the hour, and submits to another log.
- **Spam and flooding.** Only a key the domain publishes at the time can submit, and a log may limit entries per domain per day (section 14.6). An attacker can flood the log only under domains whose keys he controls, which costs a domain each, and makes no entry under anyone else's.
- **A stolen key.** The thief can sign a `payment-change` to his account while the key is still published, and also a matching file; the log does not stop this. It makes it visible: the company's monitor sees the foreign entry within a day, revokes the key in its key file (section 6.1) and in the log, and logs the true accounts again. Receivers see `payment-changed-recently` during the window, and `key-revoked-in-log` after. The thief cannot add keys of his own (section 14.6, rule 2), and cannot revoke the company's keys without publishing that under the domain.
- **A taken-over domain.** Whoever controls the domain's web server or DNS can publish keys and log entries under them. The log records this in public, with a reset if he lacks the old keys; the company's monitor sees it. The call on a number already known stays the control that works.
- **Timing.** `issued` is written by the signer and checked by the log only within an hour (section 14.6). It is as good as the log's clock and honesty; witnesses and the daily time anchor (section 14.10) bound how far a log can move it. The recent window measures from `issued`. A company that submits its entry and sends the new file at once gives its own monitor no head start; this is intended, since the window protects receivers, not the company.
- **The DNS digest record is not this commitment.** The digest of section 13.4 uses a salt that is public by design, because it must be checkable by anyone holding only an IBAN off a plain PDF invoice. So it is open to a targeted search, as section 9 says: some hundreds to some thousands of euros of computing per bank code reveal an account behind a digest. The log commitment uses a secret salt, 256 bits, and the full SHA-256 output, because only holders of the file need to check it. The two cannot be aligned without losing one of the two purposes, and they MUST NOT share a salt. A company that publishes a DNS digest record has published, in effect, its account to anyone who pays for the search; the log adds no leak on top of that.
- **The recent window is a trade-off.** A forger who waits until the window has passed must keep a stolen key unnoticed that long; a monitoring company makes that unlikely. A company without a monitor gets little from the window.
- **Old files.** A receiver that holds an older file gets `payment-outdated-in-log`. A forger who replays a genuine old file gains nothing: its accounts are the company's own earlier accounts, and the warning asks for the current file.
- **What a match does not prove.** That the account belongs to the company. A log match shows only that the domain's key logged these accounts. Verification of Payee and the call on a number already known keep their place.

### 14.14 Test vectors

`log` in `test/vectors.json` holds: the log key and a witness key (public test keys, with
their seeds); salted commitments with the message they hash; seven signed entries of
three domains (publish, rotate, payment change, adding a key, revoke, a domain without
accounts) with their signed message, canonical form and leaf hash; the tree heads of
sizes 1 to 7; every inclusion proof and every consistency proof in that tree; signed
checkpoints of sizes 4 and 7, one with a witness line; and histories a receiver must judge
as written, with status and warning codes (a current file, a recent change, an older file,
a forged file, a revoked signing key, a broken chain, a changed commitment, a reset).
Both implementations reproduce them. The signature lines in the file are written with the
JSON escape `\u2014`.

## 15. Invoice signature (draft 4)

### 15.1 Purpose

A BIX file says which accounts a company is paid to. An invoice says where this one
payment goes. The fraud of section 8 also comes as a single invoice: a genuine invoice
intercepted in the mail, its account changed, sent on. An invoice signature is a detached
signature by the domain's key (section 6) over one e-invoice. It binds the exact bytes of
the invoice XML to the domain, and repeats in clear the business terms a receiver checks
before it pays: invoice number, date, seller, payment accounts and amount due.

It is optional. It never changes the invoice: the XML stays byte for byte as the seller
made it, so validation against EN 16931 and the original that § 14 UStG and the GoBD
require stay untouched. It travels as a file of its own beside the invoice.

### 15.2 What is signed

The **statement** is one JSON object:

| Member | Required | Content |
|---|---|---|
| `xml` | yes | SHA-256 over the exact bytes of the e-invoice XML, 64 lower-case hex digits: the XRechnung file (UBL or CII), or the XML embedded in a ZUGFeRD or Factur-X PDF as the embedded file holds it after its filters are decoded. |
| `pdf` | no | SHA-256 over the bytes of the PDF as sent. Only in a signature that travels outside the PDF (section 15.4); never in a signature embedded in the PDF, since embedding changes the PDF. |
| `format` | no | The format, as a value of section 3.3: `xrechnung-ubl`, `xrechnung-cii`, `zugferd-en16931`, `factur-x-en16931` and so on. |
| `number` | yes | BT-1 Invoice number. |
| `issued` | yes | BT-2 Invoice issue date, `YYYY-MM-DD`. |
| `seller` | yes | `name` (BT-27 Seller name, required), `vatId` (BT-31 Seller VAT identifier, without spaces), `taxNumber` (BT-32 Seller tax registration identifier), `legalId` (BT-30 Seller legal registration identifier). `name` and `vatId` are as in the XML (`vatId` present exactly when the XML has BT-31); the other two MAY be left out. |
| `accounts` | if the XML has BT-84 | BT-84 Payment account identifier of every payment instruction, upper case, only `A-Z 0-9` (the normalisation of the digest tag `iban`, section 13.3), each once, sorted. At most 10. Absent when the XML has none, as with a direct debit. |
| `due` | yes | `amount`: BT-115 Amount due for payment, as a decimal text with exactly two decimals and a minus sign if negative (`"1190.00"`, `"-50.00"`); `currency`: BT-5 Invoice currency code. |
| `bix` | no | The content hash (section 2.2) of the seller's BIX file this invoice goes with. |

Values are copied from the XML with white space at both ends dropped and inner runs of
white space made one space. A CII date of format `102` (`20261214`) is written
`2026-12-14`. Where the XML holds each term is given by EN 16931-1 and its syntax
bindings (CEN/TS 16931-3-2 for UBL, CEN/TS 16931-3-3 for CII); the reference code
(`tool/src/invoice-sig.ts`) reads them from UBL `Invoice` and `CreditNote` and from CII
`CrossIndustryInvoice`.

The **signature** is an entry of the form of section 5.1 (`alg`, `domain`, `kid`, `key`,
`at`, `sig`), Ed25519 as everywhere in this specification. The signed message is the bytes
of `BIX1-invoice`, one line feed (U+000A), and the canonical form (section 2.1) of:

```json
{ "alg": "...", "at": "...", "domain": "...", "invoice": <the statement>, "key": "...", "kid": "..." }
```

The prefix separates it from the signature of a BIX file (`BIX1`, section 5.2) and from a
log entry (`BIX1L`, section 14.4): a signature of one kind never verifies as another. The
statement holds a hash of the XML, so a signature fits one invoice only.

### 15.3 The signature file

```json
{
  "bixsig": "1.1",
  "invoice": {
    "xml": "c9cf2ea5ae04ae79841f737f616ce1137ed542bbde61abed305de3b97b7ea403",
    "format": "xrechnung-ubl",
    "number": "RE-2026-0042",
    "issued": "2026-12-14",
    "seller": { "name": "Muster GmbH", "vatId": "DE123456789", "taxNumber": "30/123/45678", "legalId": "HRB 123456 B" },
    "accounts": ["DE89370400440532013000"],
    "due": { "amount": "1190.00", "currency": "EUR" },
    "bix": "211df962142520ab..."
  },
  "signatures": [{ "alg": "Ed25519", "domain": "muster-gmbh.example", "kid": "56475aa75463474c", "key": "...", "at": "2026-12-14T10:00:00Z", "sig": "..." }]
}
```

1. One JSON object, UTF-8, the rules of section 1 items 5 and 6 and of section 2.1 for its strings. The file name ends in `.bixsig`; the media type is `application/vnd.taktwert.bixsig+json`, provisional like that of section 1.
2. `bixsig` is `"1.1"`. A reader refuses a version that does not start with `1.`, and reads a later `1.x` by these rules, ignoring members it does not know. In a `"1.1"` file no other member is allowed than those named here.
3. `invoice` is the statement of section 15.2. `signatures` holds 1 to 4 signatures, for a company that changes keys.
4. A file that breaks these rules is malformed: the result is `invalid` with the reason `malformed` (section 15.5).

### 15.4 Where it travels

The signature never goes into the XML. A signature inside the XML would change the bytes
it signs, and the XML is the invoice.

- **ZUGFeRD or Factur-X PDF.** As an embedded file beside the XML, in the way section 10 gives for a BIX file: in the `EmbeddedFiles` name tree and the `AF` list of the catalogue, `AFRelationship` `Supplement`, the media type as `Subtype`. Its name is the name of the XML and `.bixsig`: `factur-x.xml.bixsig` (`zugferd-invoice.xml.bixsig`, `xrechnung.xml.bixsig` for the older names). The XML, its name and its relationship stay as they are. The seller's BIX file MAY sit beside both. Such a signature carries no `pdf`. It is embedded before the PDF is signed or sealed, if it is, and before the invoice is sent: the PDF as sent is the original.
- **XRechnung or other XML.** As a file beside the XML, named after it: `RE-2026-0042.xml.bixsig`. In a mail both are attachments.
- **A PDF, signed from outside.** A signature file beside a PDF MAY carry `pdf`; then it also binds the PDF as sent, including its visible text. Its name is the name of the PDF and `.bixsig`.
- **Mail.** As an attachment, under the names above. A transport that carries only the XML, such as Peppol, carries no signature; a receiver then gets the invoice unsigned. This specification does not put the signature into the UBL document (for example as an attachment reference), because that changes the XML.

### 15.5 What a receiver checks

A receiver that implements this section judges an invoice and its signature file, if any:

1. **Find.** Inside a PDF: the XML under the names of section 15.4, and the embedded file named after it with `.bixsig`. For an XML: the file beside it named after it. A file given by the person counts as well.
2. **Each signature.** Whether it holds (section 5.3, over the message of section 15.2), and the keys of its domain, by sections 6 and 7 unchanged: key file or DNS record, `from`, `until`, `revoked`, the one-day cache of section 11. Each signature gets a result and reason code of the table of section 7.
3. **The invoice.** Compute SHA-256 over the XML bytes and compare with `xml`. If the signature file travelled beside a PDF and has `pdf`, compare that too. Read the business terms of section 15.2 from the XML and compare each with the statement: `number`, `issued`, `seller.name`, `seller.vatId` exactly; `seller.taxNumber` and `seller.legalId` if the statement has them; `accounts` as a set; `due.amount` by value (`1190`, `1190.0` and `1190.00` are equal); `due.currency` exactly.

The result, first rule that applies:

| Result | When | Reason code |
|---|---|---|
| `unsigned` | No signature file. | |
| `invalid` | The signature file is malformed (section 15.3). | `malformed` |
| `invalid` | A signature does not hold. | `signature-broken` |
| `revoked` | A signature's key is `revoked` by its domain. | `key-revoked` |
| `invalid` | A signature's key is not published, past `until`, or younger than the signature. | `key-not-published`, `key-expired`, `key-not-yet-valid` |
| `mismatch` | The XML hash differs from `xml`. | `xml-hash-differs` |
| `mismatch` | The PDF hash differs from `pdf`. | `pdf-hash-differs` |
| `mismatch` | The XML cannot be read as an EN 16931 invoice. | `xml-unreadable` |
| `mismatch` | A business term of the statement differs from the XML. | `values-differ`, with the members that differ |
| `confirmed` | At least one signature is confirmed (section 7). | |
| `unknown-key` | Otherwise: every signature holds, and the keys of its domain are not available. | |

What a reader shows and does:

- **`confirmed`**: "Invoice signed by muster-gmbh.example." It names the domain, as section 7 does; never just "verified".
- **`unknown-key`**: the invoice is whole, but nothing ties the key to the domain.
- **`unsigned`**: as today. Most invoices will be unsigned; that alone is no reason for distrust.
- **`invalid`, `revoked`, `mismatch`**: a signature that does not fit the invoice it came with is a sign of tampering, worse than none. The reader MUST NOT treat the invoice as signed, and SHOULD stop the payment until it is confirmed by phone on a number already known.

In every case the receiver pays from the values of the XML (section 15.7).

### 15.6 The invoice and the held file

The result of section 15.5 says who signed this invoice. It does not say that the account
is the seller's. The account rules of section 8 stay in charge:

| Code | When | Weight |
|---|---|---|
| `invoice-iban-not-in-file` | An account of the invoice (BT-84) is not among the IBANs of the BIX file the receiver holds for the seller. Whatever the result of section 15.5, `confirmed` included. | Stop. Confirm by phone, on a number already known, before paying. As `iban-changed-unproven`. |
| `invoice-no-file-held` | The receiver holds no file of the seller, and the invoice names an account. | Note: the account is confirmed by nothing the receiver holds. Confirm a first payment by a way already known. |
| `invoice-seller-differs` | The VAT ID of the invoice (BT-31) differs from that of the held file, or, if one of them has none, the seller name differs. | Stop: the invoice may not be from this seller. |
| `invoice-domain-differs` | The invoice is signed, and no signature is from a domain that signed the held file or that the receiver knows as the seller's. | Tell the person, and show the domain. A look-alike domain can publish a key too. |
| `invoice-card-differs` | The statement has `bix`, and it is not the hash of the held file. | Note: ask the seller for its current file. |

**An invoice signature never brings in an account.** A thief of the signing key can sign
an invoice to his own account as easily as a BIX file. Section 8 lets a confirmed new file
change the IBANs with a note (`iban-changed`), and the transparency log adds the recent
window (section 14.7); a single invoice gets neither. A new account reaches the receiver
only through a new BIX file, judged by section 8 (and, where used, sections 13 and 14).
An invoice whose account is not in the held file gets `invoice-iban-not-in-file` even when
its signature is confirmed. If the PDF carries a new BIX file beside the invoice, the
reader judges that file first by sections 7 and 8, and its warnings apply to it.

**The log (optional).** A receiver that implements section 14 MAY also check the signing
key of an invoice against the domain's log: a key in `revoked` of an entry makes the
invoice signature `revoked`, as `key-revoked-in-log` does for a file. The accounts of an
invoice cannot be checked against the payment commitment directly, because the salt is in
the BIX file; the receiver checks the held file against the log (section 14.7), and the
invoice against the held file (above).

### 15.7 Security considerations

- **Replay onto another invoice.** The statement holds the SHA-256 of the exact XML bytes. A signature copied to another invoice, or to the same invoice with one character changed, gives `xml-hash-differs`. A signature copied to another domain does not hold, because the domain is in the signed message.
- **A stolen key.** The thief can sign invoices that verify as `confirmed` until the company revokes the key (section 11). Section 15.6 is why that does not move money: the account of such an invoice is not in the held file, and the receiver calls. Revocation turns every invoice under the key into `revoked`, whatever its date.
- **The visible text of the PDF.** In a ZUGFeRD or Factur-X invoice the XML is the invoice; the PDF page is a picture of it. An attacker who leaves the XML and the signature alone and edits the page (another IBAN in the footer, another amount) passes the check of section 15.5, because the signature covers the XML, not the page. So a receiver MUST pay from the values of the XML: the accounts of BT-84 and the amount of BT-115, which the statement repeats and the check confirms. It MUST NOT take an account from the page, from OCR of the page, or from the mail text. A reader SHOULD show the values of the XML beside the page and say which is binding. A signature with `pdf` (section 15.4) also covers the page, but only where it travels outside the PDF.
- **Values in clear.** `accounts` and `due` are in the statement so that a receiver can show and compare them without trusting its own reading of a long XML, and so that tools that cannot parse XML can still match a payment. They bind nothing the hash does not already bind. A statement whose values differ from its own XML is `mismatch`, even though the hash fits: the signer contradicted itself, and the receiver asks.
- **Old invoices.** A genuine signed invoice paid twice is a matter for the receiver's own records (the invoice number and the content hash identify it), as with any invoice. The signature does not expire with the invoice; `at` proves no time (section 7).
- **What it is in law.** An invoice signature is a plain electronic signature of the seller's domain key, in substance close to an electronic seal (Article 3(25) of Regulation (EU) No 910/2014, eIDAS) but neither an advanced nor a qualified electronic seal: no certificate ties the key to the company, only the domain does (section 11). It is an integrity and origin proof among others. § 14 Abs. 3 UStG requires that the authenticity of origin, the integrity of content and the legibility of an invoice be ensured, and leaves the method to the business: any internal control procedure that creates a reliable audit trail between invoice and supply will do. A qualified electronic signature and EDI are named there as ways in which authenticity and integrity count as ensured; they are not required. So an invoice without an invoice signature is as valid as before, and an invoice with one is not more valid in law. What the signature adds is a check a machine can make before a payment leaves.
- **Archiving.** The receiver keeps the invoice as received, PDF with its embedded files or XML with its sidecar (GoBD). The signature file is part of what was received and is kept with it.

### 15.8 Test vectors

`invoice` in `test/vectors.json` holds: the two sample invoices of `examples/invoices/`
(invented; shaped after XRechnung 3.0 UBL and ZUGFeRD 2.3 EN 16931 CII, not run through a
validator) with their SHA-256 and the business terms read from them; two statements with
their signature and signed message; and cases a receiver must judge as written, each with
result, reason, differing members and warning codes: a signed UBL invoice, a signed CII
invoice, the amount in the XML changed after signing, a statement that names another
account than its XML, a new account signed with the domain key (confirmed, and
`invoice-iban-not-in-file`), a statement edited after signing, keys not available, a
revoked key, a forger's key, no signature, a look-alike domain, no held file, a statement
naming another BIX file, and a malformed signature file. `examples/invoices/` also holds
the signature file beside the UBL invoice and `RE-2026-0043.pdf`, a plain PDF (not PDF/A-3)
that carries the CII invoice as `factur-x.xml`, the seller's BIX file and
`factur-x.xml.bixsig`. Both implementations reproduce the vectors.
