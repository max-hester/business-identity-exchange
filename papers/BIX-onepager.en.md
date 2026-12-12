# BIX: your company's details in one file

Max Hester. One-pager. Draft 1, 05.12.2026. Licence: CC BY 4.0.

## What it is

BIX (Business Identity Exchange) is a small file with what another company needs to invoice you, to pay you and to reach the right desk: legal name, address, tax numbers, register entry, bank accounts, the address for e-invoices, contacts. You attach it to a mail or put it inside a PDF. Your partner's program reads it. You can sign it, and your partner can check the signature against a key that your own internet domain publishes.

## Why

- **Nobody types your details any more.** Today they are copied by hand from mail footers and PDFs. An e-invoice needs them exact.
- **"Our bank details have changed" is the forger's sentence.** A program that has kept your earlier file can tell whether a new file with another account comes from the same signer. If not, it says: stop, and confirm by phone on a number you already know.

## How it works, in three steps

1. **You make the file and sign it.** The signing key is made on your own computer. You put its public half on your website, under your own domain. No certificate authority, no account, no fee.
2. **Your partner checks it.** The program looks the key up under your domain once and then says "Signed by muster-gmbh.example". It names the domain so that a person can read it.
3. **Your partner keeps it.** When your next file arrives, the program holds it against the one it kept. A changed bank account from the same signer is shown to a person. A changed bank account from anyone else is stopped.

## What it does not do

- It does not prove that a domain belongs to the company named in the file. A look-alike domain gives a valid file. Someone has to read the domain.
- It does not prove that a bank account belongs to the company. No bank has confirmed anything. That is the job of the banks' Verification of Payee. Use both.
- It says nothing more about a first contact than the domain name. The protection starts with the second file, in a program that has kept the first.
- It does not replace the call on a known number, or the second approver.

## What is new, and what is not

The cryptography and the key under the domain are not new: signed mail (DKIM) and W3C Verifiable Credentials use the same parts. We found no standard or product that combines these parts with company master data and a rule for a changed bank account.

## Where to start

BIX 1.0 is Draft 1 of 05.12.2026. No media type is registered yet. The format is open, and anyone may implement it. Specification, examples, a free command-line tool and guides for senders, receivers and developers: https://github.com/max-hester/business-identity-exchange. Questions and comments: open an issue there.
