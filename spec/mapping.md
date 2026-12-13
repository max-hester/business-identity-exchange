# BIX 1.0 and 1.1 field mapping

How each BIX member maps to the European e-invoice standard EN 16931 and to
vCard 4.0 (RFC 6350).

A company is the **seller** on invoices it sends and the **buyer** on invoices it
gets. So most members map to two business terms (BT): one for each side.

## Company

| BIX | EN 16931 as seller | EN 16931 as buyer | vCard 4.0 |
|---|---|---|---|
| `entity.name` | BT-27 Seller name | BT-44 Buyer name | `ORG` |
| `entity.tradingName` | BT-28 Seller trading name | BT-45 Buyer trading name | `FN` |
| `entity.legalForm` | part of BT-33 | -- | -- |
| `entity.address.line1` | BT-35 | BT-50 | `ADR` street |
| `entity.address.line2` | BT-36 | BT-51 | `ADR` extended |
| `entity.address.line3` | BT-162 | BT-163 | `ADR` extended |
| `entity.address.city` | BT-37 | BT-52 | `ADR` locality |
| `entity.address.postCode` | BT-38 | BT-53 | `ADR` postal code |
| `entity.address.subdivision` | BT-39 | BT-54 | `ADR` region |
| `entity.address.country` | BT-40 | BT-55 | `ADR` country |
| `entity.vatId` | BT-31 Seller VAT identifier | BT-48 Buyer VAT identifier | `NOTE` |
| `entity.taxNumber` | BT-32 Seller tax registration identifier | -- | `NOTE` |
| `entity.businessId` | BT-29 Seller identifier | BT-46 Buyer identifier | -- |
| `entity.register.number` | BT-30 Seller legal registration identifier | BT-47 Buyer legal registration identifier | `NOTE` |
| `entity.register.court` | part of BT-33 | -- | `NOTE` |
| `entity.legalNotice` | BT-33 Seller additional legal information | -- | -- |
| `entity.smallBusiness` | VAT category E with the exemption reason (BT-120, BT-121) | -- | -- |
| `entity.ids[]` | BT-29 with scheme (BT-29-1): GLN 0088, LEI 0199, DUNS 0060 | BT-46 with scheme | -- |
| `entity.ids[]` with scheme `EUID` (1.1 draft 4) | BT-30 Seller legal registration identifier, without scheme (no ISO 6523 code for the EUID was found) | BT-47 | -- |

## E-invoice

| BIX | EN 16931 as seller | EN 16931 as buyer | vCard 4.0 |
|---|---|---|---|
| `einvoice.receive.email` | -- | BT-49 Buyer electronic address, scheme `EM` | `NOTE` |
| `einvoice.receive.peppolId` | -- | BT-49 with the four digits as scheme (BT-49-1) | `NOTE` |
| `einvoice.receive.leitwegId` | -- | BT-10 Buyer reference; BT-49 with scheme `0204` | `NOTE` |
| `einvoice.receive.buyerReference` | -- | BT-10 Buyer reference | -- |
| `einvoice.receive.formats` | -- | chooses syntax and profile (BT-24) | -- |
| `channels.email` | BT-34 Seller electronic address, scheme `EM` | -- | `EMAIL` |

If both `leitwegId` and `buyerReference` are set, `buyerReference` goes into BT-10.

### Purchase order rules (1.1)

| BIX | EN 16931 as seller | EN 16931 as buyer | vCard 4.0 |
|---|---|---|---|
| `einvoice.receive.orders.numberRequired` | -- | BT-13 Purchase order reference must be filled | -- |
| `einvoice.receive.orders.references[]` | -- | each names a business term the invoice must fill, such as BT-10, BT-11, BT-12, BT-13, BT-14, BT-19 | -- |
| `einvoice.receive.orders.via`, `.url` | -- | -- | -- |

These are rules for the seller who writes an invoice to the company. A seller's
software can check them before it sends the invoice.

## Payment

| BIX | EN 16931 as seller | vCard 4.0 |
|---|---|---|
| `payment.accounts[].iban` | BT-84 Payment account identifier | `NOTE` (default account) |
| `payment.accounts[].holder` | BT-85 Payment account name | -- |
| `payment.accounts[].bic` | BT-86 Payment service provider identifier | `NOTE` |
| `payment.creditorId` | BT-90 Bank assigned creditor identifier | -- |
| `payment.termsDays` | basis for BT-9 Payment due date and BT-20 Payment terms | -- |
| `payment.discounts[]` (1.1) | BT-20 Payment terms. In an XRechnung, one line per entry in the structured form `#SKONTO#TAGE=14#PROZENT=2.00#` | -- |
| `payment.methods[]` (1.1) | BT-81 Payment means type code (UNTDID 4461): `sepa-credit-transfer` 58, `sepa-direct-debit` 59, `epc-qr` 58, `card` 48, `paypal` 68 | -- |

EN 16931 has no separate business term for an early-payment discount. The percentage
is written with two decimals in the XRechnung form; `"2"` becomes `2.00`.

The buyer side has no bank terms, except the debited account BT-91 for direct
debits, which a company gives in a mandate, not in a BIX file.

## Contacts and channels

| BIX | EN 16931 as seller | EN 16931 as buyer | vCard 4.0 |
|---|---|---|---|
| contact with role `invoicing`, else `general`: `name` | BT-41 Seller contact point | -- | -- |
| the same: `phone` | BT-42 | -- | -- |
| the same: `email` | BT-43 | -- | -- |
| contact with role `payables`, else `purchasing`: `name` | -- | BT-56 Buyer contact point | -- |
| the same: `phone` | -- | BT-57 | -- |
| the same: `email` | -- | BT-58 | -- |
| `channels.phone` | BT-42 if no contact fits | BT-57 if no contact fits | `TEL` (with `PREF=1` if `phones` is set) |
| `channels.fax` | -- | -- | `TEL;TYPE=fax` |
| `channels.website` | -- | -- | `URL` |
| `channels.phones[]` (1.1) | -- | -- | `TEL`; `TYPE=work,cell` for the label `mobile`, `TYPE=work,fax` for `fax`, else `TYPE=work,voice` |
| `channels.emails[]` (1.1) | -- | -- | `EMAIL;TYPE=work` |
| `contacts[].phones[]`, `contacts[].emails[]` (1.1) | -- | -- | -- |

EN 16931 has one phone and one mail per contact point. The primary (`phone`,
`email`) goes there; the lists do not.

## Places (1.1)

| BIX | EN 16931 as seller | EN 16931 as buyer | vCard 4.0 |
|---|---|---|---|
| place with role `delivery`: `name` | -- | BT-70 Deliver to party name | -- |
| the same: `gln` | -- | BT-71 Deliver to location identifier, scheme (BT-71-1) `0088` | -- |
| the same: `address.line1`, `line2`, `line3` | -- | BT-75, BT-76, BT-165 | -- |
| the same: `address.city`, `postCode`, `subdivision`, `country` | -- | BT-77, BT-78, BT-79, BT-80 | -- |
| place with another role, `hours`, `note` | -- | -- | -- |

A buyer with several delivery places tells the seller which one an order is for; the
seller copies that place into BG-13 Delivery information and BG-15 Deliver to address.

## Documents (1.1)

| BIX | EN 16931 as seller | EN 16931 as buyer | vCard 4.0 |
|---|---|---|---|
| `documents[]`, when the seller attaches the paper to an invoice: `number` | BT-122 Supporting document reference | -- | -- |
| the same: `type` and `issuer` | BT-123 Supporting document description | -- | -- |
| the same: `url` | BT-124 External document location | -- | -- |
| the same: the PDF itself | BT-125 Attached document | -- | -- |

A § 48b certificate attached to a construction invoice is the usual case. The
receiver can compare the SHA-256 of the attached PDF with `hash`.

## Not in an invoice

`meta`, `trust`, `ext`, `einvoice.send`, `einvoice.receive.note`,
`entity.representatives`, `entity.powers` (1.1) and the other contact roles have no
place in EN 16931.
They are for the people and programs that set the relationship up.

The vCard export also writes the content hash into the note (`BIX: <hash>`), so an
address book entry can be traced to the file it came from.

## Invoice signature (1.1 draft 4, section 15)

The statement of an invoice signature repeats these business terms of the invoice it signs.

| Statement member | EN 16931 | UBL | CII |
|---|---|---|---|
| `number` | BT-1 | `cbc:ID` | `rsm:ExchangedDocument/ram:ID` |
| `issued` | BT-2 | `cbc:IssueDate` | `ram:IssueDateTime/udt:DateTimeString` (format 102) |
| `seller.name` | BT-27 | `cac:AccountingSupplierParty/cac:Party/cac:PartyLegalEntity/cbc:RegistrationName` | `ram:SellerTradeParty/ram:Name` |
| `seller.vatId` | BT-31 | `cac:PartyTaxScheme/cbc:CompanyID` with `cac:TaxScheme/cbc:ID` `VAT` | `ram:SpecifiedTaxRegistration/ram:ID` with `schemeID="VA"` |
| `seller.taxNumber` | BT-32 | `cac:PartyTaxScheme/cbc:CompanyID` with another tax scheme | `ram:SpecifiedTaxRegistration/ram:ID` with `schemeID="FC"` |
| `seller.legalId` | BT-30 | `cac:PartyLegalEntity/cbc:CompanyID` | `ram:SpecifiedLegalOrganization/ram:ID` |
| `accounts` | BT-84 | `cac:PaymentMeans/cac:PayeeFinancialAccount/cbc:ID` | `ram:PayeePartyCreditorFinancialAccount/ram:IBANID` (or `ram:ProprietaryID`) |
| `due.amount` | BT-115 | `cac:LegalMonetaryTotal/cbc:PayableAmount` | `ram:SpecifiedTradeSettlementHeaderMonetarySummation/ram:DuePayableAmount` |
| `due.currency` | BT-5 | `cbc:DocumentCurrencyCode` | `ram:InvoiceCurrencyCode` |
