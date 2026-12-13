# BIX documentation

Author: Max Hester. Status: Draft 1, 05.12.2026; DNS digest record 12.12.2026; transparency log 14.12.2026. Licence of this documentation: CC BY 4.0.

BIX (Business Identity Exchange) is a small file that says who a company is, for the
people and programs that invoice it or pay it. The file can be signed with a key that
the company publishes under its own domain.

This page tells you what to read, in which order. Deutsch: [docs/de/README.md](de/README.md).

## What to read

### You are a firm and want to hand out your own file

1. [The one-pager](../papers/BIX-onepager.en.md): what the file is and what it is not.
2. [Guide: hand out your own file](guide-send.md): make it, sign it, publish the key, attach it to mail and PDF, change keys, change bank details.
3. [The examples](../examples/): a GmbH, a sole trader, a town and a construction firm with its certificates, to copy from. The drafts are in [examples/src](../examples/src/).
4. The FAQ below, above all "What does a signature not prove?".

### You are a firm or a program that receives a file

1. [The one-pager](../papers/BIX-onepager.en.md).
2. [Guide: receive and check a file](guide-receive.md): open it, check it, the four results, what to do when the bank account has changed, what you still do by hand.
3. [The white paper](../papers/BIX-whitepaper.en.md): how BIX sits beside Verification of Payee, the e-invoice and the identity standards.
4. [The specification](../spec/BIX-1.1.md), sections 3.10, 7, 8, 11, 13 (the DNS digest record) and 14 (the transparency log), if you set the rules for your accounts payable desk.

### You are a developer and implement the format

1. [The specification](../spec/BIX-1.1.md), in full. It is short. Version 1.1 keeps all of [1.0](../spec/BIX-1.0.md) and adds optional members.
2. [The JSON Schemas](../spec/bix-1.1.schema.json) ([1.0](../spec/bix-1.0.schema.json)) and [the field mapping](../spec/mapping.md) to EN 16931 and vCard.
3. [Guide: implement BIX](guide-implement.md): canonical JSON, hash, signature, key lookup, the continuity rule, test vectors, a conformance checklist.
4. [The reference tool](../tool/) in TypeScript, [the test vectors](../test/vectors.json), [the well-formedness cases](../test/well-formed.json) and [the second implementation in Python](../test/check_vectors.py).

### All documents

| Document | For whom | Language |
|---|---|---|
| [One-pager](../papers/BIX-onepager.en.md) ([PDF](../papers/BIX-onepager.en.pdf)) | Everyone | English |
| [One-pager](../papers/BIX-onepager.de.md) ([PDF](../papers/BIX-onepager.de.pdf)) | Everyone | German |
| [White paper](../papers/BIX-whitepaper.en.md) ([PDF](../papers/BIX-whitepaper.en.pdf)) | Bank security, accounting, standards people | English |
| [White paper](../papers/BIX-whitepaper.de.md) ([PDF](../papers/BIX-whitepaper.de.pdf)) | The same | German |
| [Guide: hand out your own file](guide-send.md) | Firms | English |
| [Guide: receive and check a file](guide-receive.md) | Firms, accounts payable | English |
| [Guide: implement BIX](guide-implement.md) | Developers | English only |
| [Dokumentation auf Deutsch](de/README.md) | Everyone | German |
| [Leitfaden: die eigene Datei weitergeben](de/leitfaden-senden.md) | Firms | German |
| [Leitfaden: eine Datei empfangen und prüfen](de/leitfaden-empfangen.md) | Firms, accounts payable | German |
| [Specification BIX 1.1](../spec/BIX-1.1.md) | Developers, auditors | English |
| [Specification BIX 1.0](../spec/BIX-1.0.md) | The same; 1.1 keeps all of it | English |
| [JSON Schema 1.1](../spec/bix-1.1.schema.json), [1.0](../spec/bix-1.0.schema.json) | Developers | -- |
| [Field mapping](../spec/mapping.md) | Developers, e-invoice people | English |
| [Examples](../examples/) | Everyone | -- |
| [Reference tool](../tool/) and [tests](../test/) | Developers | -- |

## BIX in five sentences

A `.bix` file is one JSON object with the legal name, address, tax numbers, register
entry, bank accounts, e-invoice address and contacts of one company. A SHA-256 hash
over the data in a fixed (canonical) form names the content. The company can sign that
hash with an Ed25519 key and publish the public key under its own domain, in a small
file on its web server or in a DNS record. A receiver looks the key up once and learns:
this file comes from whoever controls the key of that domain, and nobody changed it.
A receiver that keeps the file can hold the next one against it and sees whether a
changed bank account comes from the same signer.

None of the parts is new. JSON canonicalisation, SHA-256 and Ed25519 are the parts of
the W3C suite `eddsa-jcs-2022`, and a key under the sender's domain is what DKIM and
`did:web` do. A company signing its own IBAN is not new either: the EU business
wallet pilot WE BUILD defines a self-issued IBAN attestation (IBAN-OV, 24.11.2026),
inside a certified wallet. What BIX adds is the fixed set of fields in one plain file,
trust from the company's own domain alone, and the rule for a replaced file that
changes the bank account or a signing key without the same signer. We found no
standard, pilot or product with that rule. The search behind that sentence was broad,
not exhaustive; see the [white paper](../papers/BIX-whitepaper.en.md).

## Glossary

| Term | Meaning |
|---|---|
| BIX file | One JSON object with the members `bix`, `payload` and, if signed, `signatures`. The name ends in `.bix`. |
| Payload | The data: `meta`, `entity`, and where needed `einvoice`, `payment`, `contacts`, `channels`, `trust`, `ext`. |
| Canonical form | The payload written by fixed rules (RFC 8785, without fractions), so that the same data always gives the same bytes. |
| Content hash | SHA-256 over the canonical form, 64 hex digits. It covers the payload only, not the signatures. |
| Default file name | Company name plus the first eight digits of the content hash, such as `Muster-GmbH-211df962.bix`. A label for people, not a check. |
| Signature | An Ed25519 signature over the content hash, the signing domain, the key and a time. |
| Signing domain | The domain named in a signature. Its web server or DNS publishes the public key. |
| Key file | `https://<domain>/.well-known/bix-keys.json`: the public keys of a domain, with dates and a revocation mark. |
| Key ID (`kid`) | The first 16 hex digits of SHA-256 over the public key. |
| Result | What a check of one file ends in: "Valid, domain confirmed", "Valid, key unknown", "Unsigned" or "Invalid". |
| Held file | The file a receiver took a partner's data from and has kept, or a small record of it. |
| Continuity | A new file continues the held one if it is signed by a key that also signed the held file, or is confirmed under a domain that signed the held file. Specification, section 8. |
| Revision | A whole number in `meta.revision`. Each new file of the same company carries a higher one. |
| Verification of Payee (VoP) | The check of payee name against IBAN that banks in the euro area run before a credit transfer. |
| E-invoice (E-Rechnung) | A structured invoice by the European standard EN 16931, such as XRechnung or ZUGFeRD. |
| Leitweg-ID | The routing number of a German public buyer for e-invoices. |

## FAQ

### What is new in 1.1?

Optional members only. A 1.0 reader still reads every 1.1 file and gets the same hash.

| Member | What it holds |
|---|---|
| `channels.phones`, `channels.emails`, the same in `contacts` | Further numbers and addresses with a label (`mobile`, `fax`, `invoices`, free text). The singular stays the primary and is required when a list is there. |
| `documents` | Certificates a partner needs: § 48b Freistellungsbescheinigung, USt 1 TG, Unbedenklichkeitsbescheinigungen of health insurer and Berufsgenossenschaft, liability insurance, VS sustainability report (formerly VSME), data processing agreement. Each with issuer, number, validity and the SHA-256 of the PDF. |
| `payment.discounts`, `payment.methods` | Early-payment discounts (Skonto) as percent and days; accepted ways to pay. |
| `einvoice.receive.orders` | Whether an order number is required, which references (by EN 16931 BT number) every invoice must carry, and how orders reach suppliers. |
| `places` | Delivery places, sites and offices, with GLN and receiving hours. |
| `entity.powers` | Sole or joint representation, Prokura, a limit, and keys for document signatures. |

A listed document is the company's own statement. It is no proof that the authority
issued the paper. Check the paper with its issuer, as before; BIX only tells you
which PDF the company itself listed.

### Why not a vCard?

A vCard is made for address books. vCard 4.0 has no property for a bank account, a VAT
ID or a register entry, and it has no signature. BIX can be exported to a vCard
(`bix vcard`), but that is one way: the tax, payment and trust parts survive only as a
note. See [the mapping](../spec/mapping.md).

### Why not a W3C Verifiable Credential?

It is a fair question, and the cryptography is no reason. A BIX file could be written
as a self-issued Verifiable Credential with a `did:web` issuer and an `eddsa-jcs-2022`
proof with almost the same trust model: both use JSON canonicalisation (RFC 8785),
SHA-256, Ed25519 and a key under the issuer's domain. The reasons for a plain file are
practical. A BIX reader needs no JSON-LD context, no DID resolver and no wallet. The
Verifiable Credential standards define an envelope; they do not define the fields of
business master data, and they do not say what a receiver does when a second file with
another bank account arrives. BIX defines both. An export of a BIX file as a
Verifiable Credential is possible in principle; it is not part of Draft 1.

### What about Verification of Payee?

Use both. Verification of Payee (VoP) is the banks' check of payee name against IBAN
before a credit transfer. It answers: does this name hold this account? BIX cannot
answer that. BIX gets no statement from any bank.

BIX answers another question at another time: does this file with the new bank account
come from the same signer as the file I hold? It is asked when the master data is
changed, which can be days before a payment exists. BIX also carries the rest of the
master data, and its result can be stored with the partner's record.

So the two are complements. A look-alike domain yields a valid BIX file, and VoP may
catch it by the account name. A package of transfers may be sent without a VoP check,
and software that holds the earlier BIX file may catch the change before it is paid.

### What if my domain is taken over or lapses?

Then BIX does not protect your partners. Whoever controls the web server or the DNS of
a domain can publish a key of their own, and a file signed with it is "confirmed" for
that domain. The rule for replaced files (section 8) accepts a confirmed signature
under the same domain as continuity, because that is also how an honest change of key
looks. So keep the domain registered, guard its DNS and web server like you guard
online banking, and if you lose the domain, tell your partners by another way.

### Do I need a certificate or an account?

No certificate authority, no account, no fee, no registration with anybody. You need a
domain you control and one of two things: a web server that serves one small file over
HTTPS (so it needs its ordinary TLS certificate), or the right to set one DNS TXT
record. The signing key is made on your own computer.

### Can a partner check my IBAN without any key?

Yes, if you publish a DNS digest record (specification, section 13; guide-send,
section 8). It holds short digests of your IBANs and other values at
`_bix-digest.<your domain>`. A partner checks one value against it, from an unsigned
file or from a plain PDF invoice. Its software shows "Unsigned, IBAN confirmed by DNS
of your domain", never "valid": DNS confirms the value, not who wrote the file.

### Can my partners see when my bank details changed, and can I see who changes them?

Yes, if you use a transparency log (specification, section 14, since 1.1 draft 3; it is
optional). You sign a short entry with your domain key for each change of keys or
accounts and send it to a public log. The entry holds your domain, your public keys and a
commitment to your accounts, never the IBAN: the commitment is made with a secret salt
that sits only inside your file. A partner who holds your file checks that its accounts
are the ones you logged, and when they changed; a change of a few days ago gets a
warning, because that is when most frauds happen. You, or a service, watch the log for
entries under your domain: an entry you did not make means your key is stolen. No log is
operated yet; the format, the rules and the test vectors are done.

### Can I sign a single invoice?

Yes, since 1.1 draft 4 (specification, section 15; optional). Your domain key signs a
short statement about one e-invoice: the SHA-256 of the exact XML, and in clear the
invoice number, date, seller, the accounts to pay to (BT-84) and the amount due (BT-115).
The signature is a file of its own. In a ZUGFeRD or Factur-X PDF it sits beside
`factur-x.xml` as `factur-x.xml.bixsig`; beside an XRechnung it is `rechnung.xml.bixsig`.
The XML is never touched, so EN 16931 validation and the archived original stay as they
are. The receiver checks the signature against your domain, recomputes the hash and
compares the accounts and the amount with the XML. A changed XML, or a signature copied
from another invoice, fails.

Two things it does not do. It does not bring in a new account: an account that is not in
the file your partner holds still means a call first, signed or not, because a thief of
your key could sign an invoice too. And it is not a qualified electronic seal: § 14
Abs. 3 UStG leaves the way of ensuring origin and integrity to you, so an invoice is valid
without it, and no more valid with it. It is a check a machine makes before the money
leaves.

### What is the EUID for?

The European Unique Identifier names a company in every business register of the EU and
the EEA, such as `DEF1103R.HRB123456B` for HRB 123456 B at the Amtsgericht
Charlottenburg. Since 1.1 draft 4 it is a known entry of `entity.ids`, like the LEI
(specification, section 3.2.1). Copy it from the BRIS search of the European e-Justice
Portal; never build it from the court name. The EU business wallets use it to identify
legal persons, so a partner can match your file to a wallet attestation of your company.

### Who can read the file?

Anyone who gets it. A BIX file is not encrypted; a signature does not hide anything.
Send the full file only to partners. If you put a file on your public website, put in
only what your imprint shows anyway. A named contact person is personal data: prefer
role mailboxes. See the specification, section 9.

### What does a signature not prove?

- It does not prove that the domain belongs to the company named in the file. A signature shows that the file comes from whoever controls the key of that domain. A look-alike domain (`muster-gmbh-rechnung.example` instead of `muster-gmbh.example`) yields a valid, confirmed file. A person has to look at the domain.
- It does not prove that the bank account belongs to the company. No bank has confirmed anything. That is what the banks' Verification of Payee checks.
- It says nothing more about a first contact than the domain name. Protection against a changed bank account starts with the second file, and only in software that holds the first one.
- The time in a signature is written by the signer and proves no time.
- "Valid, key unknown" is not "confirmed". Without one key lookup over HTTPS or DNS, no reader can say that a domain stands behind a key.

### How do I change my bank account without alarming my customers?

Make the next revision with the new account and sign it with the same key that signed
the file your partners hold. Software that holds the earlier file then reports
`iban-changed`: "tell the person". If the new file is unsigned, or signed by a key the
receiver cannot tie to your earlier file, the report is `iban-changed-unproven`:
"Stop. Confirm by phone, on a number already known, before paying." Do not change the
key and the bank account in one step. Steps and commands are in the
[sender guide](guide-send.md#7-change-your-bank-details).

Expect a call anyway. A careful accounts payable desk confirms every changed account,
and a signed file does not replace that for large sums.

### File name and media type?

The name ends in `.bix`. The default name is the company name plus the first eight
digits of the content hash: `Muster-GmbH-211df962.bix`. The eight digits tell two
versions apart at a glance; they are not a security check, and a file may carry any
name.

No media type is registered yet. The specification names a provisional vendor type in
section 1; expect it to change when a type is registered. The well-known path
`/.well-known/bix-keys.json` is not registered with IANA either. Since 1.1 draft 2 a
file is never fetched from a company's website; it always comes from the sender. The extension `.bix` is also used by a few unrelated file formats, so a
double-click may open another program on some computers.

### Licence?

The specification, the schema, the mapping, the examples, this documentation and the
papers are under CC BY 4.0. The reference tool and the tests are under the MIT licence.
Anyone may implement the format; that needs no permission. See [LICENSE](../LICENSE).

### Is there an implementation?

The reference tool in this repository (TypeScript, command line) and a second,
independent check of the core in Python. A first implementation in a desktop office
program is in work.

### How do I comment or report a mistake?

Open an issue at https://github.com/max-hester/business-identity-exchange.
