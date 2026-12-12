# Guide: hand out your own file

Author: Max Hester. Status: Draft 1, 05.12.2026; BIX 1.1 parts and DNS digest record 12.12.2026.

This guide is for a firm that wants to give its partners a BIX file: make it, sign it,
publish the key, send it, and later change the key or the bank account.
Deutsch: [de/leitfaden-senden.md](de/leitfaden-senden.md).

All commands are from the reference tool in this repository. They were run on the
examples before they were written down. The output shown is the tool's output.

## What you need

- Node 22.18 or later, this repository, and one `npm install` in it.
- A domain you control, with either a web server that serves files over HTTPS or the right to set a DNS TXT record.
- No certificate authority, no account, no registration.

In this guide `bix` stands for `node tool/bin/bix.mjs`, run in the repository folder.
`bix help` lists all commands.

## 1. Make the file

Either answer questions:

```
bix new
```

The tool asks for the company name as registered, legal form, street, post code, city,
country, VAT ID, tax number, register court and number, IBAN, BIC, bank, the mailbox
for incoming e-invoices, the Leitweg-ID, website, e-mail, phone, mobile phone, payment
term, early-payment discount (percent and days, such as `2 10`), and your domain for
signing. Leave a line empty to skip it.

Or write the data as JSON and pass it. This gives you every field of the format. The
drafts in [examples/src](../examples/src/) are made to be copied:

```
$ bix new --from examples/src/muster-gmbh.json
Muster-GmbH-211df962.bix
```

The tool checks the data (for example the check digits of the IBAN) and writes nothing
if it finds a problem. The file name is the company name plus the first eight digits
of the content hash. It changes whenever the data changes, and it does not change when
you sign.

What to put in:

- Only what a partner needs to invoice you, pay you or reach the right desk.
- Role mailboxes (`buchhaltung@...`) instead of named people where you can. A named person is personal data and must know about it.
- `trust.domain`: the domain you will sign with.

The tool writes version `1.0` unless you use a member that BIX 1.1 adds; then it
writes `1.1`. Readers of 1.0 still read a 1.1 file.

### What BIX 1.1 adds

All optional. The full draft of a construction firm is
[examples/src/mustermann-bau.json](../examples/src/mustermann-bau.json).

- **More numbers and addresses.** `phones` and `emails` beside `phone` and `email`, in `channels` and in each contact, each with a `label` such as `mobile`, `fax` or `invoices`. The singular is your primary number and must be there when you give a list. Do not repeat it in the list.
- **Certificates.** `documents`: the papers partners ask you for, such as the Freistellungsbescheinigung under § 48b EStG, the USt 1 TG certificate, the Unbedenklichkeitsbescheinigungen, the liability insurance, a VS (formerly VSME) sustainability report or your data processing agreement. Give issuer, number, validity, and the SHA-256 of the PDF: `bix sha256 freistellung.pdf` prints it. When you get a new paper, issue a new revision.
- **Skonto and payment methods.** `payment.discounts`, such as `[{ "percent": "2", "days": 14 }]`. The percentage is a text, never a JSON number. `payment.methods`, such as `sepa-credit-transfer`.
- **Order rules.** `einvoice.receive.orders`: whether every invoice must carry your order number, which references (EN 16931 BT numbers) you check, how your orders reach suppliers.
- **Places.** `places`: delivery places and sites with GLN and receiving hours in OpenStreetMap `opening_hours` form (`Mo-Fr 07:00-15:30; PH off`).
- **Signing powers.** `entity.powers`: who may act alone or jointly, Prokura, a limit, and public keys for document signatures. Name a person only with their knowledge. Leave limits and keys out of a file you put on your website.

A listed document is your own statement, signed by you. Partners still check the paper
with its issuer. The file saves them from asking you for it, and lets them match the
PDF you send.

An unsigned file is a complete BIX file. It saves typing and typing mistakes. It
proves nothing about where it comes from: it is as trustworthy as the mail it came in.

## 2. Make a signing key

```
$ bix keygen --domain muster-gmbh.example
muster-gmbh.example.bixkey
Key 1ac2bf2e6ad39f17 for muster-gmbh.example. Keep this file secret and backed up.
Next: bix keys --key muster-gmbh.example.bixkey   and publish the output at https://muster-gmbh.example/.well-known/bix-keys.json
```

Your key ID will differ; a key is random. The `.bixkey` file holds the private key.

- Keep it secret. Whoever has it can sign in your name.
- Keep a backup. A lost key cannot be made again.
- Do not keep it in your mailbox or send it by mail. If the key is not in the mail system, a broken-into mailbox alone does not give an attacker a validly signed file.

The tool does not overwrite a key file: a second `keygen` for the same domain stops
with a message, unless you give another file name with `--out`.

## 3. Publish the public key

Print the key file:

```
$ bix keys --key muster-gmbh.example.bixkey
{
  "bix-keys": "1.0",
  "domain": "muster-gmbh.example",
  "keys": [
    {
      "kid": "1ac2bf2e6ad39f17",
      "alg": "Ed25519",
      "key": "uyMs6V7tSLsDOD-9d0oUeYiCexCU__8wfSGA3bcBWkU",
      "from": "2026-12-07"
    }
  ]
}
```

Save this output as `bix-keys.json` (`bix keys --key muster-gmbh.example.bixkey > bix-keys.json`)
and put it on your web server so that it answers at

```
https://<your domain>/.well-known/bix-keys.json
```

The rules a reader applies (specification, section 6.1):

- HTTPS only, with a valid certificate. There is no fallback to HTTP.
- A redirect is followed only to the domain itself or to a subdomain of it.
- `domain` in the key file must equal the domain that was asked.

It holds public keys only. It is meant to be public.

If you cannot put a file on your web server, set a DNS TXT record instead:

```
$ bix keys --key muster-gmbh.example.bixkey --dns
_bix.muster-gmbh.example. IN TXT "v=BIX1; k=ed25519; p=uyMs6V7tSLsDOD-9d0oUeYiCexCU__8wfSGA3bcBWkU"
```

A DNS record has no dates and no revocation mark: to withdraw a key you remove the
record. A reader asks DNS only when the key file gave no keys. The key file is the
better place.

The path `/.well-known/bix-keys.json` is not registered with IANA yet.

## 4. Sign and check

```
$ bix sign Muster-GmbH-211df962.bix --key muster-gmbh.example.bixkey
Muster-GmbH-211df962.bix
```

The signature is added to the file. The file name stays, because the hash covers the
data only. Now check the file the way a receiver does:

```
bix verify Muster-GmbH-211df962.bix
```

Once your key file is online, the first line of the output must be
`VALID, DOMAIN CONFIRMED`, and the command ends with exit code 0. Before the key is
published, or without a network, you get this:

```
$ bix verify Muster-GmbH-211df962.bix --offline
VALID, KEY UNKNOWN
  company   Muster GmbH
  revision  1, issued 2026-12-05
  hash      211df962142520ab7920f7a0b6ed042bd3337dfa03246f00ee6af9aa752e0ecb
  signature muster-gmbh.example (key 1ac2bf2e6ad39f17): unknown -- the keys of the domain could not be looked up
```

Do not hand out the file before your own check says `VALID, DOMAIN CONFIRMED`.
A file whose key is published but does not match is `INVALID` for every receiver.

## 5. Hand it out

**By mail.** Attach the `.bix` file under its default name. Put it in your mail
signature routine, in your offer and order templates, in the "new supplier" form you
are asked to fill in.

**Inside a PDF.** The file can travel inside an invoice or a letterhead PDF:

```
$ bix attach Muster-GmbH-211df962.bix rechnung.pdf
rechnung.bix.pdf
```

The PDF looks the same; the `.bix` is an embedded file. In a ZUGFeRD or Factur-X
invoice it sits beside `factur-x.xml` and does not replace or change it. Attach the
file before the PDF is signed or sealed: the tool writes the PDF anew, and that breaks
a PDF signature made earlier. A receiver takes it out with `bix extract rechnung.bix.pdf`
or checks it in place with `bix verify rechnung.bix.pdf`.

**On your website.** You may serve your current file at
`https://<your domain>/.well-known/bix.bix`. A file on a public website is public: put
there only what your imprint shows anyway, and send the full file to partners directly.

**As a vCard.** For address books:

```
bix vcard Muster-GmbH-211df962.bix --out muster.vcf
```

This is one way. The vCard has no signature; tax, payment and e-invoice data survive
only as a note.

## 6. Change your key

Change a key on a schedule you choose, or when a person who had access leaves.

1. Make the new key under another file name:

   ```
   bix keygen --domain muster-gmbh.example --out muster-gmbh.example-2027.bixkey
   ```

2. Publish both keys. Give the old one an end date:

   ```
   bix keys --key muster-gmbh.example.bixkey --until 2027-06-30 > old-keys.json
   bix keys --key muster-gmbh.example-2027.bixkey --add old-keys.json > bix-keys.json
   ```

   The new `bix-keys.json` lists the old key with `"until": "2027-06-30"` and the new
   key. Put it on your web server.

3. Sign your current file with the new key and send it out again:

   ```
   bix sign Muster-GmbH-211df962.bix --key muster-gmbh.example-2027.bixkey
   ```

   `sign` adds a signature and keeps the ones that are there. While both keys are
   good, a file may carry both signatures. A receiver that holds your earlier file
   then sees the old key again and needs no lookup to tie the new file to you.

4. Before the end date of the old key, issue the file again with the new key's
   signature only. After that date, signatures of the old key are invalid, and one
   invalid signature makes the whole file invalid.

Change the key and the bank account in separate steps (see section 7).

**A lost or stolen key.** Open your `bix-keys.json`, add `"revoked": true` to that key
and publish the file. The tool has no command for this; it is one line of JSON. From
then on every file under that key is invalid for a reader that looks the key up. Make
a new key and sign and send your file again. A DNS record cannot carry a revocation:
remove it.

## 7. Change your bank details

"Our bank details have changed" is the sentence the forger writes too. So do it in the
way that a receiver's software can tell from a forgery.

1. Write the new data. Copy your draft, or the current `.bix` file itself, and change
   the account.
2. Make the next revision:

   ```
   $ bix revise Muster-GmbH-211df962.bix --from draft2.json
   Muster-GmbH-65c3691e.bix
   ```

   `revise` sets today's date, raises `revision` by one and writes the hash of the old
   file into `meta.supersedes`. The data is new, so the hash and the file name are new.

3. Sign it **with the same key** that signed the file your partners hold:

   ```
   bix sign Muster-GmbH-65c3691e.bix --key muster-gmbh.example.bixkey
   ```

4. Check it against your own earlier file, as a receiver would:

   ```
   $ bix verify Muster-GmbH-65c3691e.bix --held Muster-GmbH-211df962.bix --offline
   VALID, KEY UNKNOWN
     company   Muster GmbH
     revision  2, issued 2026-12-07
     hash      65c3691e197d597d55bc62c464903df3514f7d2d229498fa01451f4bfe4e0b55
     signature muster-gmbh.example (key 1ac2bf2e6ad39f17): unknown -- the keys of the domain could not be looked up
     WARNING   The bank details differ from the file you hold. The new file comes from the same signer.
   ```

   The warning is the code `iban-changed`: "tell the person". That is the best a
   changed account can get, and it works even without a network, because the receiver
   knows the key from the held file. Had you forgotten to sign, the same check says:

   ```
   WARNING   The bank details differ from the file you hold, and the new file is not signed by the same sender. Confirm the change by phone, on a number you already know, before you pay.
   ```

   That is the code `iban-changed-unproven`.

5. Send the new file the way you sent the old one. Announce the change in the same
   places you would announce it without BIX. Keep the old account open for a while.

What this does and does not do:

- A receiver whose software holds your earlier file and applies section 8 of the specification sees that the change comes from the same signer.
- A receiver who never kept your file sees a signed file from your domain, and nothing more. For that receiver the new account is a first contact.
- A careful payer will still call you on a number already known. Answer that call. The signed file does not replace it for large sums.
- No bank has confirmed the new account. The payer's bank may still run a Verification of Payee on the name.

## 8. Publish a DNS digest record (optional)

A DNS digest record lets a partner check single values, above all your IBAN, against
your domain: in an unsigned file, or read off a plain PDF invoice that carries no BIX
file at all. You need no key for it, only the right to set a TXT record. The record
holds short digests, not the values (specification, section 13).

Make the record from your file:

```
$ bix digest Muster-GmbH-211df962.bix --new-salt
_bix-digest.muster-gmbh.example. IN TXT "v=BIX1D; s=HhDE9vDSLkgvSOTcRSkGiw; f=211df962142520ab; iban=0ea90e19,9f31e3e6; vat=75a408b2; tax=54b69177"
A new salt. Keep it (s=...) if you want to update the record later with --salt; a new salt is allowed any time.
```

Your salt and digests will differ; the salt is random. It takes about a second: each
digest is made slow on purpose.

- `s` is the salt. It is public. Note it if you want to update the record later with `--salt`.
- `f` is the start of the hash of your current file. With it, a partner sees whether the file in hand is your current one. Leave it out with `--no-current` if you will not update the record with every new file.
- By default the record holds `iban`, `vat` and `tax`. Choose others with `--fields`, such as `--fields iban,vat,peppol,mail`, or `--fields all`. The tags are `iban`, `vat`, `tax`, `bid` (business ID), `reg` (register number), `peppol`, `leitweg`, `cid` (SEPA creditor ID) and `mail` (your invoicing mailboxes).
- The domain is `trust.domain` of your file; give another with `--domain`.

**Privacy.** The salt is public, so anyone can test guesses against the record. Your
business IBAN, VAT ID and tax number are printed on every invoice you send, so the
record tells little new. A private account is different: if you are a sole trader and
invoice from a private account, leave `iban` out (`--fields vat,tax`). The tool warns
when a file has no register entry. Put only role mailboxes (`rechnung@...`) under
`mail`.

### Set it in your DNS panel

Make one TXT record. Most panels want three things:

| Field | What to enter |
|---|---|
| Type | `TXT` |
| Name, Host or Subdomain | `_bix-digest` (the panel adds your domain; if it shows the full name, `_bix-digest.muster-gmbh.example`) |
| Value, Content or Text | The text between the quotes: `v=BIX1D; s=...; f=...; iban=...; vat=...; tax=...` |
| TTL | `3600` (one hour), or the panel's default |

Notes for common panels:

- **Cloudflare:** DNS, Records, Add record. Type TXT, Name `_bix-digest`, Content the text without quotes. Long values are split for you.
- **IONOS, Strato, All-Inkl, Hetzner and most hosting panels:** a new TXT record with host or prefix `_bix-digest` and the value without quotes.
- **AWS Route 53:** Record name `_bix-digest`, type TXT, value with the quotes, exactly as the tool prints it. A value over 255 characters must stay split into the quoted parts the tool prints.
- **A zone file (BIND, Knot, NSD):** paste the tool's line as it is.

Then check it from outside, as a partner would:

```
$ bix digest-check muster-gmbh.example --iban "DE89 3704 0044 0532 0130 00"
MATCH -- IBAN confirmed by DNS of muster-gmbh.example
  dns       IBAN DE89370400440532013000: match
  This says only that whoever controls the DNS of muster-gmbh.example publishes these values. Make sure muster-gmbh.example is your partner's domain.
```

(`dig TXT _bix-digest.muster-gmbh.example` shows the raw record.) There must be one
record with `v=BIX1D` at that name, not two.

### Keep it current

- **New account:** publish the new record first (both accounts, while both are in use), wait an hour (the TTL), then send the new file. A partner who gets the file before the record sees `iban-not-in-dns` and will call you.
- **New file with `f`:** run `bix digest` with `--salt` and your salt, and replace the record.
- **Every account you ask to be paid to belongs in it.** An account left out is reported as not in DNS.
- **New salt:** allowed at any time with `--new-salt`; replace the whole record.
- If you cannot keep the record current, remove it. A wrong record stops genuine payments.
- Sign your DNS zone with DNSSEC if your provider offers it (many do with one switch). Without it, a record can be forged on a hostile network.

What the record does not do: it does not sign your file, and it does not tell a partner
who wrote the rest of an unsigned file. A partner's software shows "Unsigned, IBAN
confirmed by DNS of muster-gmbh.example", never "valid". Whoever takes over your DNS
can change the record as he can change your keys.

## 9. What your file does not prove

Say this to your partners rather than let them assume more:

- The signature shows that the file comes from whoever controls the key of your domain. It does not show that the domain is yours. Tell partners your domain on paper, in contracts, on the phone, so they know which one to expect.
- It does not show that the bank account is yours. That is what the banks' Verification of Payee checks.
- If your domain lapses or its DNS or web server is taken over, someone else can publish a key and sign in the domain's name. Keep the domain registered and guarded.
- A first "confirmed by the domain" needs one key lookup over HTTPS or DNS. Without a network a reader can check that the file is unchanged and that it is signed by a key it already holds, no more.

Comments and mistakes: open an issue at https://github.com/max-hester/business-identity-exchange.
