# BIX: Business Identity Exchange

Max Hester. White paper. BIX 1.1, Draft 2, 12.12.2026. Licence: CC BY 4.0.

## 1. The problem

**Master data is typed by hand.** A company's legal name, address, VAT ID, register entry, bank account and e-invoice address reach its partners in mail footers, PDFs and supplier forms. Someone types them into an accounting program. An e-invoice needs this data exact.

**Bank details are changed by mail.** A forged message says "our bank details have changed" and names the forger's account. Credit transfer fraud in the European Economic Area was EUR 2.2 billion in 2024, and payment service users bore about 85% of the losses [1]. No source we found isolates changed bank details inside that total, so we give no figure for it. The e-invoice does not end the problem: the chamber of industry and commerce in Munich warns of manipulated e-invoices in which the account data of the invoicing party is swapped, and its advice is a manual check [2].

**Papers are chased by mail.** Before a firm pays a subcontractor in construction, it needs papers: in Germany the exemption certificate of § 48b EStG (without it the firm usually withholds 15% of each payment, § 48 EStG), the USt 1 TG for reverse charge, clearance certificates of the health insurer and the Berufsgenossenschaft, proof of liability insurance. Large buyers add sustainability questionnaires and data processing agreements. Each arrives as a PDF in a mail, and someone tracks when it runs out.

## 2. The idea

One small file in which a company states its own master data, signed with a key that the company's own domain publishes. A receiver keeps the file. When a later file names another bank account, the receiver's software checks whether it comes from the same signer. It does so when the master data is changed, before a payment exists. No bank, register, vendor or account stands in between.

## 3. How it works

- **The file.** One JSON object in a file ending in `.bix`: legal name, address, tax numbers, register entry, bank accounts, e-invoice routing (formats, mailbox, Peppol ID, Leitweg-ID) and contacts, each with several phone numbers and mail addresses if needed. The fields map to the business terms of EN 16931. The file travels as a mail attachment or embedded in a PDF, beside the XML of a ZUGFeRD invoice.
- **What 1.1 adds.** A list of documents (the papers above, the VS sustainability report (formerly VSME) and a data processing agreement under Art. 28 GDPR), each with issuer, number, validity and the SHA-256 of its PDF; Skonto terms and accepted payment methods; order rules (is an order number required, which references must be on every invoice); places such as delivery addresses with receiving hours; and signing powers with keys for signed documents. All members are optional. A 1.0 reader reads a 1.1 file and ignores what it does not know.
- **The DNS digest record (draft 2).** A company may publish one TXT record at `_bix-digest.<domain>` with short scrypt digests (8 hex digits) of single values: IBANs, VAT ID, tax number and a few more, with a public per-domain salt. A receiver can then check an IBAN from an unsigned file, or read off a plain PDF invoice, against the domain without any key. A mismatch stops like a forged bank change. The digests keep no secret: an IBAN at a known bank can be found by guessing for a few hundred euros of computing, so the record suits business accounts that are printed on every invoice anyway, and each field is optional.
- **The hash.** SHA-256 over the data in canonical JSON (RFC 8785, without fractions). The same data always gives the same hash. Its first eight digits are in the default file name: `Muster-GmbH-211df962.bix`.
- **The signature.** Ed25519 (RFC 8032) over the hash, the signing domain, the key and a time. Signing is optional. An unsigned file still saves the typing.
- **The key under the domain.** The company publishes its public key at `https://<domain>/.well-known/bix-keys.json`, with a start date, an end date and a revocation mark, or in a DNS TXT record at `_bix.<domain>`. A reader fetches it over HTTPS with a valid certificate.
- **The check.** It ends in one of four results: "Valid, domain confirmed", "Valid, key unknown", "Unsigned", "Invalid". A reader names the domain ("Signed by muster-gmbh.example") and never says just "verified". From an invalid file no data is taken.
- **The comparison with the held file.** A receiver keeps the file it took the data from. A new file continues the held one if it is signed by a key that also signed the held file, or is confirmed under a domain that signed it. If the IBANs differ and the new file does not continue the held one, the code is `iban-changed-unproven`: "Stop. Confirm by phone, on a number already known, before paying." If it does continue, the code is `iban-changed`: "Tell the person." An unsigned file that replaces a signed one counts as a change of signer. A new key for signed documents that does not continue the held file gets the same stop: `document-keys-changed-unproven`.

## 4. What it proves and what it does not

| A BIX file shows | A BIX file does not show |
|---|---|
| The data is unchanged since it was signed. This check needs no network. | That the domain belongs to the company named. A look-alike domain yields a valid, confirmed file. A person must read the domain. |
| "Confirmed": the file comes from whoever controls the key of the named domain today. This needs one key lookup over HTTPS or DNS. | That the bank account belongs to the company. No bank has confirmed anything. |
| With a held file: a new file comes from the same signer as before. Against a key already held this needs no network. | Anything about a first contact beyond the domain name. Without a held file there is nothing to compare. |
| | That a listed document was issued by the authority. The entry is the company's own statement; the receiver checks the paper itself (the § 48b certificate can be queried at the Federal Central Tax Office). |
| | That a signing power limits anyone. A limit on a managing director or a Prokurist has no effect against third parties (§ 37 (2) GmbHG, § 50 (1) HGB). |
| A DNS digest match: the value is the one the domain's DNS publishes today. | Who wrote the file. Without DNSSEC a DNS answer can be forged, so a match alone should not release a payment to a new account. |
| | Anything, if the domain's web server or DNS is taken over. The time in a signature proves no time. |

A changed bank account is caught only by software that holds the earlier file and applies section 8 of the specification. One advantage is real: the signing key need not sit in the mail system, so a broken-into mailbox alone gives no validly signed file.

## 5. Beside existing systems

None of the parts is new. Canonical JSON, SHA-256 and Ed25519 are the parts of the W3C suite `eddsa-jcs-2022`. A key under the sender's domain is the pattern of DKIM and of `did:web`. "DKIM for a data file" is a fair short description. A company signing its own IBAN is not new either. The EU business wallet pilot WE BUILD defines an IBAN attestation that a company may issue about itself for supplier onboarding (rulebook IBAN-OV by Robert Bosch GmbH and Deutsche Bank AG, version 1.3 of 24.11.2026) [10]; the EUDI wallet consortium EWC had defined a bank-issued IBAN attestation for legal persons since January 2025 [11]. Verifiable PayString, archived in 2024, had receivers keep the payee's key and check later payment addresses against it [12]. What we found nowhere else is the combination: one plain file with master data, bank accounts, e-invoice routing and supplier papers, signed under a key of the company's own domain with no wallet, register or operator in between, and a written rule for a later file that changes the IBAN or a signing key without the same signer. IBAN-OV says only that a changed account is revoked and reissued; its trust and revocation chapters are not yet written. We found no standard, pilot, product or patent with that rule. The search was broad, not exhaustive. A pending patent application of Giesecke+Devrient (WO2025176302A1) describes authenticating account data shown on a vendor website through a database tied to that website, DNS among them; a BIX file comes from the sender, by mail, inside a PDF or by upload, never from the vendor's website. Draft 2 withdraws the website path that 1.0 allowed.

| System | What it does | How BIX sits beside it |
|---|---|---|
| Verification of Payee (banks, euro area, since 09.10.2025) [3] | Checks payee name against IBAN before a credit transfer. Results: match, close match, no match, other. | Complement. VoP answers "does this name hold this account", which BIX cannot. BIX answers "same signer as before", earlier, when master data changes, and carries the data. Companies that submit transfers as a package can opt out of VoP; at Deutsche Bank 76% to 84% of such files ran opted out from October 2025 to January 2026 [4]. |
| E-invoice (EN 16931, Peppol) [5] | Carries seller, buyer and bank account as structured data. Peppol signs the message with the certificate of the sending access point. | BIX uses the same fields and adds a signature of the company itself. It can sit inside the invoice PDF. It changes nothing in the invoice. |
| vLEI and the European Business Wallet [6][7] | Signed company identity from an issuer chain or a wallet. The wallet is a Commission proposal of 19.11.2025; press reports name a provisional agreement of Parliament and Council in the night of 10 to 11.12.2026 (no official text seen). | Stronger on who a company is than a domain can be. No vLEI credential type carries a bank account. |
| WE BUILD IBAN-OV and EWC RB-003 [10][11] | A signed IBAN attestation in the business wallet, issued by the bank or, since 24.11.2026, by the company itself. | The nearest relative. It needs a certified wallet and a register-checked wallet identity; BIX needs a domain. It has no rule for a changed account beyond revocation. For a firm with a business wallet it answers the account question better than BIX; BIX serves the firms without one and can name such an attestation as evidence. |
| W3C Verifiable Credentials 2.0 [8] | A signed envelope for any claim; Recommendations since 15.05.2025. | Closest relative by mechanism: a self-issued credential with a `did:web` issuer and an `eddsa-jcs-2022` proof. It defines no master data fields and no rule for a replaced file. `did:web` is not a W3C Recommendation [9]. |

## 6. Status and how to take part

BIX 1.1 is draft 2 of 12.12.2026, which adds the DNS digest record and withdraws the website path; 1.0 of 05.12.2026 stays valid unchanged. No media type is registered, and the well-known paths are not registered with IANA [9]. The repository holds the specifications 1.0 and 1.1, a JSON Schema for each, examples including a construction firm with all documents, a reference tool in TypeScript, test vectors, 38 well-formedness cases and a second implementation in Python that checks both versions. A first implementation in a desktop office program is in work. The specification is under CC BY 4.0, the tool under MIT. Anyone may implement the format.

Read the specification, run the test vectors, and open an issue at https://github.com/max-hester/business-identity-exchange. Wanted most: review of sections 7, 8 and 11 by people who run payment controls.

## References (as of 12.12.2026)

1. European Banking Authority, press release on the joint EBA and ECB report on payment fraud (figures for 2024). https://www.eba.europa.eu/publications-and-media/press-releases/joint-eba-ecb-report-payment-fraud-strong-authentication-remains-effective-fraudsters-are-adapting
2. IHK München, "Achtung: manipulierte E-Rechnung". https://www.ihk-muenchen.de/magazin/betrieb-und-praxis/digitalisierung/achtung-manipulierte-e-rechnung.html
3. European Central Bank, Instant Payments Regulation. https://www.ecb.europa.eu/paym/retail/instant_payments/html/instant_payments_regulation.en.html
4. Deutsche Bank, flow briefing "Verification of Payee". https://flow.db.com/files/documents/more/publications/flow-briefing/Deutsche-Bank-flow-briefing-Verification-of-Payee.pdf
5. Peppol AS4 profile. https://docs.peppol.eu/edelivery/as4/specification
6. GLEIF, list of Qualified vLEI Issuers. https://www.gleif.org/en/vlei/get-a-vlei-list-of-qualified-vlei-issuing-organizations
7. EUR-Lex, procedure 2025/0358 (European Business Wallet). https://eur-lex.europa.eu/procedure/EN/2025_358
8. W3C, "The Verifiable Credentials 2.0 family of specifications is now a W3C Recommendation". https://www.w3.org/news/2025/the-verifiable-credentials-2-0-family-of-specifications-is-now-a-w3c-recommendation
9. IANA, Well-Known URIs registry. https://www.iana.org/assignments/well-known-uris/well-known-uris.xhtml
10. WE BUILD consortium, attestation rulebook IBAN-OV, version 1.3 of 24.11.2026. https://github.com/webuild-consortium/webuild-attestation-rulebooks-catalog/blob/main/rulebooks/rb-iban-ov/README.md
11. EWC consortium, RB-003 IBAN attestation. https://github.com/EWC-consortium/eudi-wallet-rulebooks-and-schemas/blob/main/rulebooks/rb003_IBAN_attestation.md
12. PayString, Verifiable PayString tutorial (project archived 2024). https://paystring-documentation.vercel.app/verifiable-paystring-tutorial
