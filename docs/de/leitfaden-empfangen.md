# Leitfaden: eine Datei empfangen und prüfen

Autor: Max Hester. Stand: Draft 1, 05.12.2026; DNS-Digest-Eintrag 12.12.2026.

Dieser Leitfaden ist für ein Unternehmen, eine Kreditorenbuchhaltung oder ein
Programm, das von einem Geschäftspartner eine BIX-Datei erhält. English:
[guide-receive.md](../guide-receive.md).

Alle Befehle stammen aus dem Referenzwerkzeug in diesem Repository und wurden an den
Dateien in [examples](../../examples/) ausgeführt, bevor sie hier aufgeschrieben
wurden. `bix` steht für `node tool/bin/bix.mjs`, ausgeführt im Ordner des Repositorys
nach einmal `npm install`. Die Ausgabe des Werkzeugs ist englisch. Die Namen der
Ergebnisse und die Codes stehen hier so, wie die Spezifikation sie schreibt.

## Die Kurzfassung

1. Prüfen Sie jede Datei, bevor Sie Daten daraus übernehmen.
2. Lesen Sie die Domain im Ergebnis. Fragen Sie sich, ob es die Domain Ihres Partners ist.
3. Bewahren Sie die Datei auf, aus der Sie die Stammdaten übernommen haben.
4. Trifft eine neue Datei für denselben Partner ein, prüfen Sie sie gegen die aufbewahrte.
5. Eine geänderte Bankverbindung, die nicht belegt ist: anhalten und eine Nummer anrufen, die Sie schon kennen.

## 1. Öffnen

Eine `.bix`-Datei ist JSON-Text. Jeder Texteditor zeigt sie an. Nichts darin wird
ausgeführt.

Eine Datei kann in einer PDF-Datei stecken, zum Beispiel in einer Rechnung. Holen Sie
sie heraus:

```
bix extract rechnung.bix.pdf --out eingang
```

(der Ordner `eingang` muss vorhanden sein), oder prüfen Sie sie an Ort und Stelle:
`bix verify rechnung.bix.pdf`.

Dem Dateinamen wird nie vertraut. Die acht Ziffern im Standardnamen
(`Muster-GmbH-211df962.bix`) sind der Anfang des Inhalts-Hashs. Sie helfen Menschen,
zwei Fassungen zu unterscheiden. Software vergleicht den ganzen Hash:

```
$ bix hash examples/signed/Muster-GmbH-211df962.bix
211df962142520ab7920f7a0b6ed042bd3337dfa03246f00ee6af9aa752e0ecb
```

## 2. Prüfen

```
bix verify Muster-GmbH-211df962.bix
```

Das Werkzeug liest die Datei, ruft die Schlüssel jeder Signaturdomain unter
`https://<domain>/.well-known/bix-keys.json` ab (und, wenn das keine Schlüssel
liefert, im DNS-Eintrag `_bix.<domain>`) und beurteilt die Datei. Mit `--offline`
unterbleibt der Abruf. Mit `--json` gibt es das Ergebnis für ein Programm aus.

Eine Prüfung endet mit einem von vier Ergebnissen. Die Namen sind die der
Spezifikation, Abschnitt 7.

| Ergebnis | Exit-Code | Was es bedeutet | Was Sie tun |
|---|---|---|---|
| **Valid, domain confirmed** (gültig, von der Domain bestätigt) | 0 | Die Daten sind seit der Signatur unverändert, und die genannte Domain veröffentlicht den Schlüssel heute. Die Datei kommt von demjenigen, der den Schlüssel dieser Domain kontrolliert. | Lesen Sie die Domain. Ist es die Ihres Partners, übernehmen Sie die Daten. |
| **Valid, key unknown** (gültig, Schlüssel unbekannt) | 2 | Die Daten sind seit der Signatur unverändert, aber nichts verbindet den Schlüssel mit der Domain: kein Netz, oder die Domain veröffentlicht keine Schlüssel. Eine solche Datei kann jeder herstellen. | Behandeln Sie sie wie eine unsignierte Datei, außer Sie bewahren den Schlüssel für diesen Partner schon auf (Abschnitt 4). Prüfen Sie erneut mit Netz. |
| **Unsigned** (unsigniert) | 3 | Keine Signatur. | Die Daten sind so vertrauenswürdig wie die E-Mail, in der sie kamen. Gut, um Tipparbeit zu sparen. Kein Beleg der Herkunft. |
| **Invalid** (ungültig) | 1 | Eine Signatur passt nicht zum Inhalt, oder die Domain veröffentlicht Schlüssel, aber nicht diesen, oder der Schlüssel ist gesperrt, abgelaufen oder jünger als die Signatur. Oder die Datei ist fehlerhaft aufgebaut. | Übernehmen Sie keine Daten. Bitten Sie den Partner auf einem Weg, den Sie schon kennen, um eine neue Datei. |

### Valid, domain confirmed

Die Domains der Beispiele gibt es nicht. Diese Ausgabe entstand deshalb mit der
Schlüsseldatei der Beispiele auf einem lokalen Testserver (siehe
[Guide: implement BIX](../guide-implement.md#try-the-lookup-locally)). Darum nennt die
Notiz eine lokale Adresse. Bei einer echten Domain nennt sie die HTTPS-Adresse der
Schlüsseldatei.

```
$ bix verify examples/signed/Muster-GmbH-211df962.bix
VALID, DOMAIN CONFIRMED
  company   Muster GmbH
  revision  1, issued 2026-12-05
  hash      211df962142520ab7920f7a0b6ed042bd3337dfa03246f00ee6af9aa752e0ecb
  signature muster-gmbh.example (key 56475aa75463474c): confirmed -- the domain publishes this key
  note      keys of muster-gmbh.example from https: http://127.0.0.1:48762/.well-known/bix-keys.json
```

Jetzt kommt der Teil, den Ihnen keine Software abnimmt: **Lesen Sie die Domain.**
„Confirmed“ heißt, dass derjenige, der `muster-gmbh.example` kontrolliert, heute
hinter dieser Datei steht. Es heißt nicht, dass `muster-gmbh.example` der Muster GmbH
gehört. `muster-gmbh-rechnung.example` ist eine andere Domain, und ihr Inhaber erhält
dasselbe grüne Ergebnis für eine Datei mit beliebigem Firmennamen und beliebiger
Bankverbindung. Vergleichen Sie die Domain mit dem, was Sie aus Verträgen, früheren
E-Mails und von der Website des Partners kennen.

### Valid, key unknown

```
$ bix verify examples/signed/Muster-GmbH-211df962.bix --offline
VALID, KEY UNKNOWN
  company   Muster GmbH
  revision  1, issued 2026-12-05
  hash      211df962142520ab7920f7a0b6ed042bd3337dfa03246f00ee6af9aa752e0ecb
  signature muster-gmbh.example (key 56475aa75463474c): unknown -- the keys of the domain could not be looked up
```

„Valid“ heißt hier nur: Die Signatur passt zu den Daten. Es heißt nicht, dass der
Absender bekannt ist. Ein Fälscher kann in eine Signatur mit seinem eigenen Schlüssel
jede Domain schreiben, und ohne Abruf lautet das Ergebnis genau so. Das gefälschte
Beispiel in Abschnitt 4 zeigt es.

### Unsigned

```
$ bix verify examples/unsigned/Muster-GmbH-211df962.bix
UNSIGNED
  company   Muster GmbH
  revision  1, issued 2026-12-05
  hash      211df962142520ab7920f7a0b6ed042bd3337dfa03246f00ee6af9aa752e0ecb
```

### Invalid

In diesem Beispiel wurde nach dem Signieren eine IBAN geändert:

```
$ bix verify examples/tampered/Muster-GmbH-211df962.bix --offline
INVALID
  company   Muster GmbH
  revision  1, issued 2026-12-05
  hash      80a7111228d7a06aa33e093f65689a2374f093b7cdd01c81bfa1e76a7fbb62fe
  signature muster-gmbh.example (key 56475aa75463474c): invalid -- the signature does not fit the content
  note      the default name of this file is Muster-GmbH-80a71112.bix
```

Eine veränderte signierte Datei wird ohne Netz erkannt. Beachten Sie die Grenze: Ein
Angreifer, der eine Datei verändern kann, kann auch ihre Signaturen entfernen. Dann
ist die Datei „Unsigned“ und nicht „Invalid“. Diesen Fall erkennt nur der Vergleich
mit der Datei, die Sie aufbewahren (Abschnitt 4).

### Warnungen

Neben dem Ergebnis kann das Werkzeug warnen (Spezifikation, Abschnitt 7.1):

| Code | Wann |
|---|---|
| `expired` | Der Tag `validUntil` der Datei ist vorbei. Bitten Sie um eine aktuelle. |
| `declared-domain-differs` | Die Datei nennt eine Domain als ihre eigene, ist aber von einer anderen signiert. |
| `domain-differs` | Die Website oder eine E-Mail-Adresse in der Datei liegt bei einem Host, der weder die Signaturdomain ist noch unter ihr noch über ihr liegt. |
| `document-expired` | Eine Bescheinigung in `documents` ist über ihren Tag `validUntil` hinaus (BIX 1.1). Fordern Sie das aktuelle Papier an, bevor Sie sich darauf verlassen. |
| `iban-not-in-dns` | Die Domain des Partners veröffentlicht IBAN-Prüfwerte im DNS, und diese IBAN ist nicht dabei. Anhalten und unter einer bekannten Nummer anrufen. Siehe unten. |
| `value-not-in-dns` | Ein anderer Wert (USt-IdNr., Steuernummer, ...) ist nicht der, den die Domain im DNS veröffentlicht. |
| `file-not-current` | Der DNS-Eintrag der Domain nennt eine andere Datei als die aktuelle. Bitten Sie um die aktuelle. |
| `digest-record-invalid` | Die Domain hat einen DNS-Digest-Eintrag, aber er ist fehlerhaft. Nichts wurde geprüft. |

### Bescheinigungen und Papiere (BIX 1.1)

Eine Datei der Version 1.1 kann die Papiere aufführen, die ein Geschäftspartner
braucht: bei Bauleistungen in Deutschland die Freistellungsbescheinigung (§ 48b EStG),
die Bescheinigung USt 1 TG und die Unbedenklichkeitsbescheinigungen der Krankenkassen
und der Berufsgenossenschaft; für alle die Betriebshaftpflicht, einen VS-Nachhaltigkeitsbericht (vormals VSME) und
einen Vertrag zur Auftragsverarbeitung. `bix verify` zeigt sie an. Jeder Eintrag kann
den SHA-256 der PDF tragen. Schickt der Partner die PDF, gleichen Sie sie ab:

```
$ bix match Mustermann-Bau-GmbH-306bd38e.bix examples/documents/freistellung-48b.pdf
MATCH -- de-freistellung-48b, Finanzamt Musterstadt, FB-2026-004711, valid until 2028-12-31
  The file lists this paper. It does not prove that the issuer made it: check the paper with the issuer.
```

Auf die letzte Zeile kommt es an. Eine aufgeführte Bescheinigung ist die eigene
Aussage des Unternehmens, signiert wie der Rest der Datei. Sie beweist nicht, dass das
Finanzamt, die Krankenkasse oder der Versicherer sie ausgestellt hat. Ohne gültige
Freistellungsbescheinigung müssen Sie von einer Zahlung für Bauleistungen 15 %
einbehalten (§ 48 EStG). Prüfen Sie sie also dort, wo das Gesetz es vorsieht: über die
elektronische Abfrage beim Bundeszentralamt für Steuern (§ 48b Abs. 6 EStG). Die
übrigen Papiere prüfen Sie beim Aussteller. Eine eingescannte oder neu gespeicherte
Kopie hat einen anderen Hash; das beweist weder das eine noch das andere.

### Der DNS-Digest-Eintrag

Ein Unternehmen kann im DNS, unter `_bix-digest.<domain>`, kurze Prüfwerte einzelner
Werte seiner Datei veröffentlichen: IBANs, USt-IdNr., Steuernummer und andere
(Spezifikation, Abschnitt 13). `bix verify` prüft jeden Wert der Datei gegen diesen
Eintrag, wenn es einen gibt. Es nimmt die Domain, die Sie mit `--domain` angeben (die
Domain des Partners, wie Sie sie kennen), sonst eine Signaturdomain, sonst
`trust.domain` der Datei.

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

(Die Beispieldomain gibt es nicht; der Eintrag wurde für den Lauf eingespielt.) Das
Ergebnis bleibt **Unsigned**, der Exit-Code bleibt 3. Die DNS-Zeile ergänzt: Wer heute
das DNS von `muster-gmbh.example` kontrolliert, veröffentlicht diese beiden Konten. Sie
sagt nicht, wer den Rest der Datei geschrieben hat, und sie ist keine Signatur. Lesen
Sie die Domain, wie bei einer Signatur.

Einen einzelnen Wert prüfen Sie auch ganz ohne BIX-Datei, etwa die IBAN auf einer
PDF-Rechnung:

```
$ bix digest-check muster-gmbh.example --iban "DE89 3704 0044 0532 0130 00"
MATCH -- IBAN confirmed by DNS of muster-gmbh.example
  dns       IBAN DE89370400440532013000: match
  This says only that whoever controls the DNS of muster-gmbh.example publishes these values. Make sure muster-gmbh.example is your partner's domain.
```

Nehmen Sie die Domain aus dem, was Sie über den Partner wissen (Vertrag, frühere Mails,
eine Website, die Sie selbst gefunden haben), nicht aus der Rechnung vor Ihnen: Ein
Fälscher kann einen Eintrag für seine eigene, ähnlich klingende Domain veröffentlichen.
Weitere Werte: `--vat`, `--tax`, `--bid`, `--reg`, `--peppol`, `--leitweg`, `--cid`,
`--mail`.

| Ergebnis je Wert | Bedeutung | Was Sie tun |
|---|---|---|
| `match` | Die Domain veröffentlicht diesen Wert. | Lesen Sie die Domain. Ist es die Ihres Partners, ist der Wert durch dessen DNS bestätigt. |
| `NOT IN DNS` (mismatch) | Die Domain veröffentlicht Werte dieser Art, und dieser ist nicht dabei. | Bei einer IBAN: anhalten. Vor der Zahlung unter einer bekannten Nummer anrufen. Bei anderen Werten: nachfragen. |
| `not published` | Die Domain veröffentlicht nichts dieser Art. | Nichts ist bestätigt, nichts abgelehnt. |
| kein Eintrag | Die Domain hat keinen Digest-Eintrag. | Die meisten Domains haben keinen. Das ist kein Grund für Misstrauen. |

Grenzen: Ohne DNSSEC kann ein Eintrag in einem fremden Netz gefälscht werden; ein
DNS-Treffer allein sollte deshalb keine Zahlung auf ein für diesen Partner neues Konto
freigeben. Ein `NOT IN DNS` ist immer ein Grund anzuhalten. Ein Partner, der gerade das
Konto gewechselt hat, hat den Eintrag vielleicht noch nicht erneuert; dann sehen Sie
`iban-not-in-dns` für ein echtes Konto, und der Anruf klärt es.

## 3. Datei aufbewahren

Wenn Sie die Stammdaten eines Partners aus einer Datei übernehmen, bewahren Sie die
Datei beim Partner auf. Bewahren Sie mindestens ihren Inhalts-Hash, ihre IBANs, ihre
Revision, ihre Dokumentschlüssel (BIX 1.1) sowie Domain und Schlüssel jeder Signatur
auf, die gehalten hat. Die
Spezifikation verlangt das in Abschnitt 8, und der ganze Schutz vor einer geänderten
Bankverbindung beruht darauf.

Ohne aufbewahrte Datei ist jede neue Datei ein Erstkontakt, und über einen Erstkontakt
sagt BIX Ihnen nicht mehr als den Namen der Domain.

## 4. Eine neue Datei für einen bekannten Partner

Prüfen Sie die neue Datei gegen die aufbewahrte:

```
bix verify new.bix --held old.bix
```

Das Werkzeug ergänzt dann die Warnungen aus Abschnitt 8. Die Frage dahinter ist die
**Kontinuität**: Hat ein Schlüssel die neue Datei signiert, der auch die aufbewahrte
signiert hat, oder ist sie unter einer Domain bestätigt, die die aufbewahrte signiert
hat?

Ein weiterer Fall (Spezifikation, Abschnitt 8): Setzt die neue Datei die aufbewahrte
nicht fort, steht aber jede ihrer IBANs als `match` im DNS-Digest-Eintrag einer Domain,
die die aufbewahrte Datei signiert hat (oder der Domain, die Sie mit `--domain`
angeben), dann wird eine geänderte IBAN als `iban-changed` gemeldet. Das gilt nur für
die Bankverbindung, nie für einen Wechsel des Signierenden.

| Code | Wann | Gewicht (Spezifikation, Abschnitt 8) |
|---|---|---|
| `iban-changed-unproven` | Die Menge der IBANs weicht ab, und die neue Datei setzt die aufbewahrte nicht fort. | „Stop. Confirm by phone, on a number already known, before paying.“ Anhalten und vor der Zahlung telefonisch bestätigen lassen, unter einer bereits bekannten Nummer. |
| `iban-changed` | Die Menge der IBANs weicht ab, und die neue Datei setzt die aufbewahrte fort. | „Tell the person.“ Den Menschen informieren. |
| `document-keys-changed-unproven` | BIX 1.1: Die neue Datei nennt in `entity.powers` einen Schlüssel für Dokumentsignaturen, den die aufbewahrte nicht nennt, und setzt sie nicht fort. | Kein mit dem neuen Schlüssel signiertes Dokument annehmen, bis die Änderung auf einem bekannten Weg bestätigt ist. |
| `signer-changed` | Die IBANs sind gleich, die aufbewahrte Datei war signiert, und die neue setzt sie nicht fort. | „Tell the person.“ |
| `older-revision` | Die neue `revision` ist niedriger. | „Do not replace.“ Nicht ersetzen. |
| `same-revision` | Die `revision` ist gleich und der Hash weicht ab. | Nur ein Hinweis. |
| `not-linked` | Der Hash weicht ab, und `supersedes` ist nicht der Hash der aufbewahrten Datei. | Nur ein Hinweis: Dazwischen kann eine Revision fehlen. |
| `other-company` | Weder die Umsatzsteuer-Identifikationsnummer noch der Name stimmt überein. | „Do not replace.“ |

Eine Ausnahme steht in der Regel selbst: War die aufbewahrte Datei unsigniert und ist
die neue bestätigt, wird eine geänderte IBAN als `iban-changed` gemeldet und nicht als
unbelegt. Bewahren Sie also eine unsignierte Datei auf, stützt sich der Vergleich
allein auf die Domain. Lesen Sie sie genau.

### Eine echte Änderung

Im Beispiel wird Revision 1 aufbewahrt, und es trifft Revision 2 mit neuer
Bankverbindung ein, signiert mit demselben Schlüssel:

```
$ bix verify examples/revisions/genuine/Muster-GmbH-de7acf8e.bix --held examples/signed/Muster-GmbH-211df962.bix --offline
VALID, KEY UNKNOWN
  company   Muster GmbH
  revision  2, issued 2027-03-01
  hash      de7acf8e25fcf196d81559f82eba4ebc4f29f7a93fc4eafafb82eae632c48a6c
  signature muster-gmbh.example (key 56475aa75463474c): unknown -- the keys of the domain could not be looked up
  WARNING   The bank details differ from the file you hold. The new file comes from the same signer.
```

Das ist `iban-changed`. Es klappt ohne Netz: Der Schlüssel ist der aus der
aufbewahrten Datei.

### Eine gefälschte Änderung

Dieselben Daten, mit einem anderen Schlüssel unter demselben Domainnamen signiert:

```
$ bix verify examples/revisions/forged/Muster-GmbH-de7acf8e.bix --held examples/signed/Muster-GmbH-211df962.bix --offline
VALID, KEY UNKNOWN
  company   Muster GmbH
  revision  2, issued 2027-03-01
  hash      de7acf8e25fcf196d81559f82eba4ebc4f29f7a93fc4eafafb82eae632c48a6c
  signature muster-gmbh.example (key 24f6ed6acbfe1009): unknown -- the keys of the domain could not be looked up
  WARNING   The bank details differ from the file you hold, and the new file is not signed by the same sender. Confirm the change by phone, on a number you already know, before you pay.
```

Das ist `iban-changed-unproven`. Sehen Sie auf die erste Zeile: Ohne die aufbewahrte
Datei ist die gefälschte Datei „Valid, key unknown“, genau wie die echte. Nur der
Vergleich unterscheidet die beiden. Mit Netz ist die gefälschte Datei außerdem
`INVALID`, weil die Domain Schlüssel veröffentlicht und dieser nicht darunter ist.

### Was Sie tun

- `iban-changed-unproven`: Ändern Sie die Stammdaten nicht und zahlen Sie nicht auf das neue Konto. Rufen Sie den Partner unter einer Nummer an, die Sie schon hatten, bevor diese Datei eintraf. Keine Nummer aus der Datei oder aus der E-Mail.
- `iban-changed`: Ein Mensch entscheidet. Die Änderung kommt vom selben Unterzeichner wie zuvor. Bei großen Beträgen, oder wenn sonst etwas auffällt, rufen Sie zusätzlich an.
- `signer-changed`: Fragen Sie den Partner nach dem Grund. Eine unsignierte Datei, die eine signierte ersetzt, zählt als Wechsel des Unterzeichners.
- Nach der Entscheidung bewahren Sie die neue Datei als die aufbewahrte Datei auf.

## 5. Was Sie weiter von Hand tun

BIX nimmt Ihnen Tipparbeit und eine Art von Fälschung ab. Dies bleibt bei Ihnen:

- **Bescheinigungen beim Aussteller prüfen.** Eine Freistellungsbescheinigung, eine Unbedenklichkeitsbescheinigung oder eine Versicherung in der Datei ist die Aussage des Partners. Bestätigen kann sie die Behörde oder der Versicherer, nicht BIX.
- **Vertretungsmacht.** `entity.powers` (BIX 1.1) ist die Aussage des Unternehmens. Ein Betragsrahmen für Geschäftsführer oder Prokuristen bindet Sie nach deutschem Recht nicht (§ 37 Abs. 2 GmbHG, § 50 Abs. 1 HGB); einer für eine Handlungsvollmacht kann es (§ 54 Abs. 3 HGB). Bei einem großen Auftrag prüfen Sie das Handelsregister.
- **Die Domain kennen.** Eine Signatur zeigt, dass die Datei von demjenigen kommt, der den Schlüssel dieser Domain kontrolliert. Ob die Domain Ihrem Partner gehört, wissen nur Sie. Eine täuschend ähnliche Domain ergibt eine gültige, bestätigte Datei.
- **Der Erstkontakt.** Für einen Partner, von dem Sie keine Datei aufbewahren, beweist eine signierte Datei nicht mehr als den Namen der Domain. Nutzen Sie Ihre üblichen Prüfungen bei der Neuanlage: Register, Prüfung der Umsatzsteuer-Identifikationsnummer, ein Anruf.
- **Die Bankverbindung.** Keine Bank hat bestätigt, dass das Konto dem Unternehmen gehört. Die Empfängerüberprüfung Ihrer Bank (Verification of Payee) gleicht bei der Zahlung den Namen mit der IBAN ab. Nutzen Sie sie, und verzichten Sie bei neuen oder geänderten Konten nicht darauf. BIX und die Empfängerüberprüfung ergänzen sich.
- **Eine übernommene Domain.** Sind Webserver oder DNS des Partners in fremder Hand, ist eine gefälschte Datei unter der richtigen Domain bestätigt, und der Vergleich nimmt sie als Kontinuität an. Ein Anruf unter einer bekannten Nummer ist die Kontrolle, die dann noch wirkt.
- **Ein DNS-Treffer.** "IBAN confirmed by DNS of ..." sagt: Wer heute das DNS dieser Domain kontrolliert, veröffentlicht das Konto. Ohne DNSSEC kann das auf dem Weg gefälscht werden, und eine übernommene Domain veröffentlicht, was ihr neuer Inhaber will. Bei einem neuen Konto rufen Sie trotzdem an.
- **Das Vier-Augen-Prinzip** und Ihre übrigen Zahlungskontrollen bleiben, wie sie sind.
- **Die Verwendung der Daten.** Die Datei kann personenbezogene Daten enthalten (eine Einzelunternehmerin, eine namentlich genannte Ansprechperson). Verwenden Sie sie für die Geschäftsbeziehung, für die sie gesendet wurde.

Hinweise und Fehler: Eröffnen Sie ein Issue unter https://github.com/max-hester/business-identity-exchange.
