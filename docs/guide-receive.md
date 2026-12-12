# Guide: receive and check a file

Author: Max Hester. Status: Draft 1, 05.12.2026; DNS digest record 12.12.2026.

This guide is for a firm, an accounts payable desk or a program that gets a BIX file
from a partner. Deutsch: [de/leitfaden-empfangen.md](de/leitfaden-empfangen.md).

All commands are from the reference tool in this repository and were run on the files
in [examples](../examples/) before they were written down. `bix` stands for
`node tool/bin/bix.mjs`, run in the repository folder after one `npm install`.

## The short version

1. Check every file before you take data from it.
2. Read the domain in the result. Ask yourself whether it is your partner's domain.
3. Keep the file you took the data from.
4. When a new file for the same partner arrives, check it against the one you keep.
5. A changed bank account that is not proven: stop, and call a number you already know.

## 1. Open

A `.bix` file is JSON text. Any text editor shows it. Nothing in it is executed.

A file may come inside a PDF, for example inside an invoice. Take it out:

```
bix extract rechnung.bix.pdf --out eingang
```

(the folder `eingang` must exist), or check it in place: `bix verify rechnung.bix.pdf`.

The file name is never trusted. The eight digits in the default name
(`Muster-GmbH-211df962.bix`) are the start of the content hash. They help people tell
two versions apart. Software compares the full hash:

```
$ bix hash examples/signed/Muster-GmbH-211df962.bix
211df962142520ab7920f7a0b6ed042bd3337dfa03246f00ee6af9aa752e0ecb
```

## 2. Check

```
bix verify Muster-GmbH-211df962.bix
```

The tool reads the file, looks up the keys of each signing domain at
`https://<domain>/.well-known/bix-keys.json` (and, if that gives no keys, in the DNS
record `_bix.<domain>`), and judges the file. With `--offline` it does no lookup. With
`--json` it prints the result for a program.

A check ends in one of four results. The names are those of the specification,
section 7.

| Result | Exit code | What it means | What you do |
|---|---|---|---|
| **Valid, domain confirmed** | 0 | The data is unchanged since it was signed, and the domain named publishes the key today. The file comes from whoever controls that domain's key. | Read the domain. If it is your partner's, take the data. |
| **Valid, key unknown** | 2 | The data is unchanged since it was signed, but nothing ties the key to the domain: no network, or the domain publishes no keys. Anyone can make such a file. | Treat it like an unsigned file, unless the key is one you already hold for this partner (section 4). Check again with a network. |
| **Unsigned** | 3 | No signature. | The data is as trustworthy as the mail it came in. Fine for saving typing; no proof of origin. |
| **Invalid** | 1 | A signature does not fit the content, or the domain publishes keys but not this one, or the key is revoked, expired or younger than the signature. Or the file is malformed. | Take no data from it. Ask the partner, by a way you already know, for a new file. |

### Valid, domain confirmed

The example domains do not exist, so this output was made with the examples' key file
on a local test server (see the [implementer guide](guide-implement.md#try-the-lookup-locally)).
That is why the note names a local address; with a real domain it names the HTTPS
address of the key file.

```
$ bix verify examples/signed/Muster-GmbH-211df962.bix
VALID, DOMAIN CONFIRMED
  company   Muster GmbH
  revision  1, issued 2026-12-05
  hash      211df962142520ab7920f7a0b6ed042bd3337dfa03246f00ee6af9aa752e0ecb
  signature muster-gmbh.example (key 56475aa75463474c): confirmed -- the domain publishes this key
  note      keys of muster-gmbh.example from https: http://127.0.0.1:48762/.well-known/bix-keys.json
```

Now the part no software does for you: **read the domain.** "Confirmed" says that
whoever controls `muster-gmbh.example` stands behind this file today. It does not say
that `muster-gmbh.example` belongs to Muster GmbH. `muster-gmbh-rechnung.example` is
another domain, and its owner gets the same green result for a file with any company
name and any bank account in it. Compare the domain with what you know from contracts,
earlier mail and the partner's website.

### Valid, key unknown

```
$ bix verify examples/signed/Muster-GmbH-211df962.bix --offline
VALID, KEY UNKNOWN
  company   Muster GmbH
  revision  1, issued 2026-12-05
  hash      211df962142520ab7920f7a0b6ed042bd3337dfa03246f00ee6af9aa752e0ecb
  signature muster-gmbh.example (key 56475aa75463474c): unknown -- the keys of the domain could not be looked up
```

"Valid" here means only: the signature fits the data. It does not mean the sender is
known. A forger can write any domain into a signature made with his own key, and
without a lookup the result is this one. The forged example in section 4 shows it.

### Unsigned

```
$ bix verify examples/unsigned/Muster-GmbH-211df962.bix
UNSIGNED
  company   Muster GmbH
  revision  1, issued 2026-12-05
  hash      211df962142520ab7920f7a0b6ed042bd3337dfa03246f00ee6af9aa752e0ecb
```

### Invalid

In this example one IBAN was changed after signing:

```
$ bix verify examples/tampered/Muster-GmbH-211df962.bix --offline
INVALID
  company   Muster GmbH
  revision  1, issued 2026-12-05
  hash      80a7111228d7a06aa33e093f65689a2374f093b7cdd01c81bfa1e76a7fbb62fe
  signature muster-gmbh.example (key 56475aa75463474c): invalid -- the signature does not fit the content
  note      the default name of this file is Muster-GmbH-80a71112.bix
```

A changed signed file is found without a network. Note the limit: an attacker who can
change a file can also remove its signatures, and then the file is "Unsigned", not
"Invalid". That case is caught only by comparison with the file you hold (section 4).

### Warnings

Besides the result the tool may warn (specification, section 7.1):

| Code | When |
|---|---|
| `expired` | The file's `validUntil` day has passed. Ask for a current one. |
| `declared-domain-differs` | The file names one domain as its own but is signed by another. |
| `domain-differs` | The website or a mail address in the file is at a host that is not the signing domain, nor below it, nor above it. |
| `document-expired` | A certificate in `documents` is past its `validUntil` day (BIX 1.1). Ask for the current paper before you rely on it. |
| `iban-not-in-dns` | The partner's domain publishes IBAN digests in DNS, and this IBAN is not among them. Stop, and confirm by phone on a number you already know. See below. |
| `value-not-in-dns` | Another value (VAT ID, tax number, ...) is not what the domain publishes in DNS. |
| `file-not-current` | The domain's DNS record names another file as the current one. Ask for the current file. |
| `digest-record-invalid` | The domain has a DNS digest record, but it is malformed. Nothing was checked. |

### Certificates and papers (BIX 1.1)

A 1.1 file can list the papers a business partner needs: for construction work in
Germany the Freistellungsbescheinigung (§ 48b EStG), the USt 1 TG certificate, the
Unbedenklichkeitsbescheinigungen of the health insurers and the Berufsgenossenschaft;
for anyone the liability insurance, a VS (formerly VSME) sustainability report and a data
processing agreement. `bix verify` lists them. Each entry may carry the SHA-256 of
the PDF. When the partner sends the PDF, match it:

```
$ bix match Mustermann-Bau-GmbH-306bd38e.bix examples/documents/freistellung-48b.pdf
MATCH -- de-freistellung-48b, Finanzamt Musterstadt, FB-2026-004711, valid until 2028-12-31
  The file lists this paper. It does not prove that the issuer made it: check the paper with the issuer.
```

The last line is the point. A listed document is the company's own statement, signed
like the rest of the file. It is not proof that the tax office, the health insurer or
the insurer issued it. Without a valid Freistellungsbescheinigung you must withhold
15 % of a payment for construction work (§ 48 EStG), so check it where the law
expects it: by the electronic query at the Bundeszentralamt für Steuern (§ 48b Abs. 6
EStG). Check the other papers with their issuers. A scanned or re-saved copy has
another hash; that proves nothing either way.

### The DNS digest record

A company may publish in DNS, at `_bix-digest.<domain>`, short digests of single
values of its file: its IBANs, VAT ID, tax number and others (specification, section
13). `bix verify` checks every value of the file against that record when there is
one. It uses the domain you give with `--domain` (the partner's domain as you know it),
else a signing domain, else `trust.domain` of the file.

```
$ bix verify Muster-GmbH-211df962.bix
UNSIGNED, IBAN CONFIRMED BY DNS OF muster-gmbh.example
  company   Muster GmbH
  revision  1, issued 2026-12-05
  hash      211df962142520ab7920f7a0b6ed042bd3337dfa03246f00ee6af9aa752e0ecb
  dns       IBAN DE89370400440532013000: match
  dns       IBAN DE02500105170137075030: match
  dns       VAT ID DE123456789: match
  dns       tax number 3012345678: match
  dns       not published: business ID, register number, Peppol ID, creditor ID, invoice e-mail
  dns       this is the file the domain names as current
```

(The example domain does not exist; this record was injected for the run.) The result
is still **Unsigned**, and the exit code is still 3. The DNS line adds: whoever controls
the DNS of `muster-gmbh.example` today publishes these two accounts. It does not say
who wrote the rest of the file, and it is not a signature. Read the domain, as with a
signature.

You can also check a single value with no BIX file at all, for example the IBAN on a
PDF invoice:

```
$ bix digest-check muster-gmbh.example --iban "DE89 3704 0044 0532 0130 00"
MATCH -- IBAN confirmed by DNS of muster-gmbh.example
  dns       IBAN DE89370400440532013000: match
  This says only that whoever controls the DNS of muster-gmbh.example publishes these values. Make sure muster-gmbh.example is your partner's domain.
```

Take the domain from what you know of the partner (contract, earlier mail, website you
found yourself), not from the invoice in front of you: a forger can publish a record
for his own look-alike domain. Other values: `--vat`, `--tax`, `--bid`, `--reg`,
`--peppol`, `--leitweg`, `--cid`, `--mail`.

| Result per value | Meaning | What you do |
|---|---|---|
| `match` | The domain publishes this value. | Read the domain. If it is your partner's, the value is confirmed by its DNS. |
| `NOT IN DNS` (mismatch) | The domain publishes values of this kind, and this one is not among them. | For an IBAN: stop. Call a number you already know before you pay. For other values: ask. |
| `not published` | The domain publishes nothing of this kind. | Nothing is confirmed and nothing is refused. |
| no record | The domain has no digest record. | Most domains have none. It is not a reason to distrust anything. |

The forged example from section 4, checked against a record that holds the company's
real accounts:

```
  dns       IBAN DE02120300000000202051: NOT IN DNS
  WARNING   The IBAN DE02120300000000202051 is not among the accounts muster-gmbh.example publishes in DNS. Confirm by phone, on a number you already know, before you pay.
```

Limits: without DNSSEC a record can be forged on a hostile network, so a DNS match alone
should not release a payment to an account that is new for this partner; a mismatch is
always a reason to stop. A partner who has just changed accounts may not have updated
the record yet: then you see `iban-not-in-dns` for a genuine account, and the call
clears it.

## 3. Hold the file

When you take a partner's data from a file, keep the file with the partner's record.
At the least keep its content hash, its IBANs, its revision, its document keys (BIX
1.1), and the domain and key of each signature that held. The specification, section 8, asks for this, and the whole
protection against a changed bank account rests on it.

Without a held file every new file is a first contact, and BIX tells you nothing about
a first contact beyond the domain name.

## 4. A new file for a partner you know

Check the new file against the held one:

```
bix verify new.bix --held old.bix
```

The tool then adds the warnings of section 8. The question behind them is
**continuity**: is the new file signed by a key that also signed the held file, or is
it confirmed under a domain that signed the held file?

| Code | When | Weight (specification, section 8) |
|---|---|---|
| `iban-changed-unproven` | The set of IBANs differs, and the new file does not continue the held one. | Stop. Confirm by phone, on a number already known, before paying. |
| `iban-changed` | The set of IBANs differs, and the new file continues the held one. | Tell the person. |
| `document-keys-changed-unproven` | BIX 1.1: the new file lists a document-signing key in `entity.powers` that the held file does not, and the new file does not continue the held one. | Accept no document signed with the new key until the change is confirmed by a way you already know. |
| `signer-changed` | The IBANs are the same, the held file was signed, and the new file does not continue it. | Tell the person. |
| `older-revision` | The new `revision` is lower. | Do not replace. |
| `same-revision` | The `revision` is equal and the hash differs. | Note only. |
| `not-linked` | The hash differs and `supersedes` is not the hash of the held file. | Note only: a revision may be missing in between. |
| `other-company` | Neither the VAT ID nor the name matches. | Do not replace. |

One more case (specification, section 8): if the new file does not continue the held
one, but every IBAN in it is a `match` in the DNS digest record of a domain that signed
the held file (or of the domain you give with `--domain`), a changed IBAN is reported
as `iban-changed`. That counts for the bank details only, never for a change of signer.

One exception is written into the rule: if the held file was unsigned and the new one
is confirmed, a changed IBAN is reported as `iban-changed`, not as unproven. So if you
hold an unsigned file, the comparison leans on the domain alone. Read it with care.

### A genuine change

The example holds revision 1 and gets revision 2 with a new bank account, signed by
the same key:

```
$ bix verify examples/revisions/genuine/Muster-GmbH-de7acf8e.bix --held examples/signed/Muster-GmbH-211df962.bix --offline
VALID, KEY UNKNOWN
  company   Muster GmbH
  revision  2, issued 2027-03-01
  hash      de7acf8e25fcf196d81559f82eba4ebc4f29f7a93fc4eafafb82eae632c48a6c
  signature muster-gmbh.example (key 56475aa75463474c): unknown -- the keys of the domain could not be looked up
  WARNING   The bank details differ from the file you hold. The new file comes from the same signer.
```

This is `iban-changed`. It works without a network: the key is the one in the held
file.

### A forged change

The same data, signed by another key under the same domain name:

```
$ bix verify examples/revisions/forged/Muster-GmbH-de7acf8e.bix --held examples/signed/Muster-GmbH-211df962.bix --offline
VALID, KEY UNKNOWN
  company   Muster GmbH
  revision  2, issued 2027-03-01
  hash      de7acf8e25fcf196d81559f82eba4ebc4f29f7a93fc4eafafb82eae632c48a6c
  signature muster-gmbh.example (key 24f6ed6acbfe1009): unknown -- the keys of the domain could not be looked up
  WARNING   The bank details differ from the file you hold, and the new file is not signed by the same sender. Confirm the change by phone, on a number you already know, before you pay.
```

This is `iban-changed-unproven`. Look at the first line: without the held file the
forged file is "Valid, key unknown", the same as the genuine one. Only the comparison
tells them apart. With a network the forged file is also `INVALID`, because the domain
publishes keys and this one is not among them.

### What to do

- `iban-changed-unproven`: do not change the master data and do not pay to the new account. Call the partner on a number you had before this file arrived. Not a number from the file or the mail.
- `iban-changed`: a person decides. The change comes from the same signer as before. For large sums, or if anything else is odd, call as well.
- `signer-changed`: ask the partner why. An unsigned file that replaces a signed one counts as a change of signer.
- After the decision, keep the new file as the held file.

## 5. What you still do by hand

BIX takes typing and one kind of forgery off your desk. It leaves these with you:

- **Check certificates with their issuer.** A § 48b certificate, an Unbedenklichkeitsbescheinigung or an insurance listed in a file is the partner's statement. The authority or insurer confirms it, not BIX.
- **Signing powers.** `entity.powers` (BIX 1.1) is the company's statement. A limit on a managing director or a Prokurist does not bind you under German law (§ 37 Abs. 2 GmbHG, § 50 Abs. 1 HGB); a limit on a Handlungsvollmacht can (§ 54 Abs. 3 HGB). For a large contract check the commercial register.
- **Know the domain.** A signature shows that the file comes from whoever controls the key of that domain. Whether the domain is your partner's is your knowledge. A look-alike domain yields a valid, confirmed file.
- **First contact.** For a partner you hold no file of, a signed file proves nothing beyond the domain name. Use your usual onboarding checks: register, VAT ID check, a call.
- **The bank account.** No bank has confirmed that the account belongs to the company. Your bank's Verification of Payee checks the name against the IBAN when you pay. Use it; do not opt out of it for accounts that are new or changed. BIX and Verification of Payee are complements.
- **A taken-over domain.** If the partner's web server or DNS is in other hands, a forged file is confirmed under the right domain, and the comparison accepts it as continuity. A call on a known number is the control that still works.
- **A DNS match.** "IBAN confirmed by DNS of ..." says whoever controls that domain's DNS today publishes the account. Without DNSSEC it can be forged on the network in between, and a taken-over domain publishes what its new owner wants. For a new account, call anyway.
- **Dual approval** and your other payment controls stay as they are.
- **Use of the data.** The file may hold personal data (a sole trader, a named contact). Use it for the business relationship it was sent for.

Comments and mistakes: open an issue at https://github.com/max-hester/business-identity-exchange.
