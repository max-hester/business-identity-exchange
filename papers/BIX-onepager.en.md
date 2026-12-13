# BIX: your company's details in one file

Max Hester. One-pager. BIX 1.1, Draft 3, 14.12.2026. Licence: CC BY 4.0.

## What it is

BIX (Business Identity Exchange) is a small file with everything another company needs to invoice you, pay you and work with you: legal name, address, tax numbers, register entry, bank accounts, the address for e-invoices, contacts. Since version 1.1 also the papers that buyers otherwise chase every quarter. You attach the file to a mail or put it inside a PDF. If it is signed, your partner checks it against a key under your own internet domain.

## Why

- **Nobody types your details any more.** Today they are copied by hand from mail footers. An e-invoice needs them exact.
- **"Our bank details have changed" is the forger's sentence.** A program that has kept your earlier file can tell whether a new file with another account comes from the same signer. If not, it stops.
- **Missing papers cost money.** In Germany, a buyer in construction without your exemption certificate usually withholds 15% of each invoice (§ 48 EStG). BIX carries the certificate, with its expiry date.

## New in BIX 1.1

| Area | Content |
|---|---|
| Reach | Several phone numbers and mail addresses, each with a label: mobile, office, invoices. |
| Documents | Exemption certificate (§ 48b EStG), USt 1 TG (§ 13b UStG), clearance certificates of the health insurer and the Berufsgenossenschaft, liability insurance, VS sustainability report, data processing agreement (Art. 28 GDPR). Each with issuer, validity and the checksum of its PDF. |
| Payment | Skonto terms and the payment methods you accept. |
| Orders | Whether an order number is required, and which references must be on every invoice. |
| Places | Delivery addresses and sites with receiving hours. |
| Powers | Who signs alone or jointly, Prokura, keys for signed documents. |
| DNS check | One DNS record lets anyone check an IBAN from an invoice against your domain, without a key. |
| Transparency log | A public log shows when your accounts last changed, without naming the IBAN. You see every entry made under your domain. |

## How it works

You sign the file with your own key; its public half sits on your website. No certificate authority, no fee. Your partner keeps the file. A changed bank account from another signer is stopped by their program.

## What it does not do

- It does not prove that a domain belongs to the company named, nor that an account belongs to it. That is the job of the banks' Verification of Payee. Use both.
- A listed document is your own statement, not a confirmation by the authority. The exemption certificate can be checked with the Federal Central Tax Office.

## Where to start

The format is open; anyone may implement it. Every program for BIX 1.0 also reads 1.1. Specification, tool and guides: https://github.com/max-hester/business-identity-exchange
