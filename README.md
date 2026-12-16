# BIX -- Business Identity Exchange

One small file that says who a company is, for the people and programs that have to
invoice it or pay it.

A `.bix` file carries the legal name, address, tax numbers, register entry, bank
accounts, the e-invoice address and the right contacts. It travels as a mail
attachment or inside a PDF. It can be signed with a key that the company publishes
under its own domain. The receiver can then check that the file comes from whoever
controls that domain's key and that nobody changed it on the way.

It is a cross of a vCard, the party data of an e-invoice (EN 16931), a company
imprint and a trust check.

Version 1.1 adds optional members: several phone numbers and mail addresses,
certificates a partner needs (such as the § 48b Freistellungsbescheinigung), early-payment
discounts and payment methods, purchase order rules, delivery places and signing
powers. A 1.0 reader still reads every 1.1 file.

## Why

- Master data is typed by hand from mail footers and PDFs. For e-invoices it must be exact.
- "Our bank details have changed" in a forged mail is a known invoice fraud. Software that holds the earlier file of a partner and applies section 8 of the specification sees whether a new file with another bank account comes from the same signer. Without a held file there is nothing to compare.

What a signature does not prove: that the domain belongs to the company named (a
look-alike domain yields a valid file), or that the bank account belongs to the
company (that is what the banks' Verification of Payee checks; BIX and that check are
complements). The cryptography and the key under the domain are not new: DKIM,
`did:web` and W3C Verifiable Credentials with `eddsa-jcs-2022` use the same parts. A
company signing its own IBAN is not new either: the EU business wallet pilot WE BUILD
defines an IBAN attestation a company may issue about itself (rulebook IBAN-OV, version
1.3 of 24.11.2026), and Verifiable PayString (archived 2024) had receivers check later
payment addresses against a key they kept. What BIX adds is the combination in one
plain file: master data, bank accounts, e-invoice routing and supplier papers, signed
under a key of the company's own domain, with no wallet, register or operator in
between, and a written rule (section 8) for a later file that changes the bank account
or a signing key without the same signer. We found no standard, pilot or product with
that rule.

## Documentation

| Document | Content |
|---|---|
| [docs/README.md](docs/README.md) | The documentation guide: what to read in which order, a glossary and an FAQ. |
| [docs/guide-send.md](docs/guide-send.md) | Hand out your own file: make, sign, publish the key, attach, change keys and bank details. |
| [docs/guide-receive.md](docs/guide-receive.md) | Receive and check a file: the four results, the changed bank account, what stays manual. |
| [docs/guide-implement.md](docs/guide-implement.md) | For developers: canonical JSON, hash, signature, key lookup, the continuity rule, test vectors, a checklist. |
| [docs/de/README.md](docs/de/README.md) | Dokumentation auf Deutsch, with [Leitfaden senden](docs/de/leitfaden-senden.md) and [Leitfaden empfangen](docs/de/leitfaden-empfangen.md). |
| White paper | [English](papers/BIX-whitepaper.en.md) ([PDF](papers/BIX-whitepaper.en.pdf)), [Deutsch](papers/BIX-whitepaper.de.md) ([PDF](papers/BIX-whitepaper.de.pdf)) |
| One-pager | [English](papers/BIX-onepager.en.md) ([PDF](papers/BIX-onepager.en.pdf)), [Deutsch](papers/BIX-onepager.de.md) ([PDF](papers/BIX-onepager.de.pdf)) |
| The Hybrid Contract | White paper, draft 8, December 2026: a PDF/A-3 contract that carries its text, the parties' BIX files, its evidence and an optional selfie video confirmation. [PDF](papers/hybrid-contract-whitepaper.pdf) |

## What is here

| Path | Content |
|---|---|
| `spec/BIX-1.1.md` | The format. Read this first. Version 1.1 keeps all of 1.0 and adds optional members. |
| `spec/BIX-1.0.md` | Version 1.0, unchanged. |
| `spec/bix-1.1.schema.json`, `spec/bix-1.0.schema.json` | JSON Schema of a file of each version. |
| `spec/mapping.md` | Each member against EN 16931 and vCard. |
| `examples/` | A GmbH, a sole trader, a town, and a construction firm with its certificates (1.1): unsigned, signed, tampered, a genuine and a forged change of bank details, and invented sample papers in `examples/documents/`, and two signed sample e-invoices (UBL and a PDF with CII) in `examples/invoices/`. |
| `tool/` | The reference implementation in TypeScript and the `bix` command. |
| `test/` | Test vectors, well-formedness cases, the tests, and a second implementation in Python. |
| `docs/` | Guides for senders, receivers and developers, in English and German. |
| `papers/` | White paper and one-pager, in English and German, as Markdown and PDF. `papers/build.sh` makes the PDFs. |

## The file in short

```json
{
  "bix": "1.1",
  "payload": { "meta": {}, "entity": {}, "einvoice": {}, "payment": {}, "contacts": [], "channels": {}, "trust": {}, "documents": [], "places": [], "ext": {} },
  "signatures": []
}
```

- JSON inside, `.bix` outside.
- The content hash is SHA-256 over the payload in canonical JSON (RFC 8785).
- The default file name is the company name plus the first eight digits of that hash: `Muster-GmbH-211df962.bix`. Signing does not change it.
- Signatures are Ed25519. The company publishes its public key at `https://<domain>/.well-known/bix-keys.json`, or in a DNS TXT record.
- A check ends in one of four results: valid and confirmed by the domain, valid with an unknown key, unsigned, invalid.
- Optional, since 1.1 draft 4: an invoice signature. The domain's key signs one e-invoice: the SHA-256 of the exact XML (XRechnung, or the XML inside a ZUGFeRD or Factur-X PDF) and, in clear, invoice number, date, seller, payment accounts and amount due. It travels beside the XML (`factur-x.xml.bixsig` inside the PDF, `rechnung.xml.bixsig` beside an XRechnung) and never changes it. A valid signature never brings in a new account: an account that is not in the held file still means a call first.
- Since 1.1 draft 4: the EUID, the European Unique Identifier of the business registers (BRIS), as a known identifier beside LEI and GLN: `DEF1103R.HRB123456B`. It is the identifier the EU business wallets use for legal persons, so a file can be matched to a wallet attestation.
- Optional, since 1.1 draft 3: a public transparency log of a domain's key and payment-data changes (RFC 9162 Merkle tree, C2SP checkpoints and tiles). Entries are signed by the domain's own key and hold a commitment to the accounts under a secret salt that only the file carries, never an IBAN. A receiver sees when the accounts last changed and is warned about a recent change; a company sees every entry made under its domain. No log is operated yet.
- Optional, since 1.1 draft 2: a DNS digest record at `_bix-digest.<domain>` with short scrypt digests of single values. A receiver checks an IBAN, from an unsigned file or read off a plain PDF invoice, against the domain without any key. The file format does not change.

## The tool

Needs Node 22.18 or later. No build step.

```
npm install
node tool/bin/bix.mjs help

bix new                                   # asks for the data, writes Firma-xxxxxxxx.bix
bix keygen --domain firma.de              # writes firma.de.bixkey -- keep it secret
bix keys --key firma.de.bixkey            # the bix-keys.json to put on the web server
bix sign Firma-xxxxxxxx.bix --key firma.de.bixkey
bix verify Firma-xxxxxxxx.bix             # looks the key up and judges the file
bix verify new.bix --held old.bix         # also warns about changed bank details
bix attach Firma-xxxxxxxx.bix rechnung.pdf
bix extract rechnung.bix.pdf
bix vcard Firma-xxxxxxxx.bix
bix sha256 freistellung.pdf               # the hash to list a certificate under documents
bix match Firma-xxxxxxxx.bix paper.pdf    # which listed document a PDF copy is
bix digest Firma-xxxxxxxx.bix --new-salt  # the TXT record for _bix-digest.firma.de
bix digest-check firma.de --iban DE...    # one IBAN against the domain's digest record
bix invoice-sign rechnung.xml --key firma.de.bixkey   # writes rechnung.xml.bixsig
bix invoice-sign rechnung.pdf --key firma.de.bixkey   # signature embedded beside factur-x.xml
bix invoice-verify rechnung.pdf --held Firma-xxxxxxxx.bix
```

## Tests

```
npm test          # the TypeScript tests, then the Python cross-check
npm run typecheck
npm run build:spec   # rewrites the schemas, the examples and the vectors from their sources
```

The keys in `examples/` and `test/vectors.json` are public test keys. A signature
made with them proves nothing.

## Licence

The specification, schema, mapping, examples, documentation and papers: CC BY 4.0.
The tool and the tests: MIT. See `LICENSE`. Anyone may implement the format.

## Status

BIX 1.0 draft 1, 05.12.2026. BIX 1.1 draft 4, 14.12.2026 (draft 2 adds the DNS digest record, draft 3 the transparency log, draft 4 the EUID and the invoice signature). No media type and no well-known path is registered yet. Comments
are welcome as issues at https://github.com/max-hester/business-identity-exchange.
