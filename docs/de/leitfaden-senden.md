# Leitfaden: die eigene Datei weitergeben

Autor: Max Hester. Stand: Draft 1, 05.12.2026; Teile zu BIX 1.1 vom 12.12.2026.

Dieser Leitfaden ist für ein Unternehmen, das seinen Geschäftspartnern eine BIX-Datei
geben möchte: erstellen, signieren, Schlüssel veröffentlichen, versenden und später
den Schlüssel oder die Bankverbindung ändern. English: [guide-send.md](../guide-send.md).

Alle Befehle stammen aus dem Referenzwerkzeug in diesem Repository. Sie wurden an den
Beispielen ausgeführt, bevor sie hier aufgeschrieben wurden. Die gezeigte Ausgabe ist
die Ausgabe des Werkzeugs, sie ist englisch.

## Was Sie brauchen

- Node 22.18 oder neuer, dieses Repository und einmal `npm install` darin.
- Eine Domain, die Sie kontrollieren, mit einem Webserver, der Dateien über HTTPS ausliefert, oder mit dem Recht, einen DNS-TXT-Eintrag zu setzen.
- Keine Zertifizierungsstelle, kein Konto, keine Anmeldung.

In diesem Leitfaden steht `bix` für `node tool/bin/bix.mjs`, ausgeführt im Ordner des
Repositorys. `bix help` zeigt alle Befehle.

## 1. Datei erstellen

Entweder Sie beantworten Fragen:

```
bix new
```

Das Werkzeug fragt nach dem Firmennamen laut Register, der Rechtsform, Straße,
Postleitzahl, Ort, Land, Umsatzsteuer-Identifikationsnummer, Steuernummer,
Registergericht und Registernummer, IBAN, BIC, Bank, dem Postfach für eingehende
E-Rechnungen, der Leitweg-ID, Website, E-Mail, Telefon, Mobiltelefon, Zahlungsziel,
Skonto (Prozent und Tage, etwa `2 10`) und Ihrer Domain für die Signatur. Eine leere
Zeile überspringt die Frage.

Oder Sie schreiben die Daten als JSON und übergeben sie. So stehen Ihnen alle Felder
des Formats offen. Die Entwürfe in [examples/src](../../examples/src/) sind zum
Abschreiben gedacht:

```
$ bix new --from examples/src/muster-gmbh.json
Muster-GmbH-211df962.bix
```

Das Werkzeug prüft die Daten (zum Beispiel die Prüfziffern der IBAN) und schreibt
nichts, wenn es einen Fehler findet. Der Dateiname ist der Firmenname plus die ersten
acht Ziffern des Inhalts-Hashs. Er ändert sich, sobald sich die Daten ändern. Durch
das Signieren ändert er sich nicht.

Was hineingehört:

- Nur, was ein Partner braucht, um Ihnen eine Rechnung zu schreiben, Sie zu bezahlen oder die richtige Stelle zu erreichen.
- Funktionspostfächer (`buchhaltung@...`) statt Personennamen, wo es geht. Eine namentlich genannte Person ist ein personenbezogenes Datum und muss davon wissen.
- `trust.domain`: die Domain, mit der Sie signieren werden.

Das Werkzeug schreibt die Version `1.0`, solange Sie kein Feld verwenden, das BIX 1.1
ergänzt; dann schreibt es `1.1`. Leser für 1.0 lesen eine Datei der Version 1.1
weiter.

### Was BIX 1.1 ergänzt

Alles optional. Der vollständige Entwurf eines Bauunternehmens steht in
[examples/src/mustermann-bau.json](../../examples/src/mustermann-bau.json).

- **Mehr Nummern und Adressen.** `phones` und `emails` neben `phone` und `email`, in `channels` und bei jeder Ansprechstelle, jeweils mit einer Bezeichnung `label` wie `mobile`, `fax` oder `invoices`. Die Einzelangabe ist Ihre Hauptnummer und muss vorhanden sein, wenn Sie eine Liste angeben. Wiederholen Sie sie nicht in der Liste.
- **Bescheinigungen.** `documents`: die Papiere, nach denen Partner fragen, etwa die Freistellungsbescheinigung nach § 48b EStG, die Bescheinigung USt 1 TG, die Unbedenklichkeitsbescheinigungen, die Betriebshaftpflicht, ein VS-Nachhaltigkeitsbericht (vormals VSME) oder Ihr Vertrag zur Auftragsverarbeitung. Geben Sie Aussteller, Nummer, Gültigkeit und den SHA-256 der PDF an: `bix sha256 freistellung.pdf` gibt ihn aus. Kommt ein neues Papier, geben Sie eine neue Revision heraus.
- **Skonto und Zahlungswege.** `payment.discounts`, etwa `[{ "percent": "2", "days": 14 }]`. Der Prozentsatz ist ein Text, nie eine JSON-Zahl. `payment.methods`, etwa `sepa-credit-transfer`.
- **Regeln für Bestellungen.** `einvoice.receive.orders`: ob jede Rechnung Ihre Bestellnummer tragen muss, welche Referenzen (BT-Nummern der EN 16931) Sie prüfen, wie Ihre Bestellungen zu den Lieferanten kommen.
- **Orte.** `places`: Lieferadressen und Baustellen mit GLN und Annahmezeiten in der Schreibweise von OpenStreetMap `opening_hours` (`Mo-Fr 07:00-15:30; PH off`).
- **Vertretungsmacht.** `entity.powers`: wer allein oder gemeinsam handeln darf, Prokura, ein Betragsrahmen und öffentliche Schlüssel für Dokumentsignaturen. Nennen Sie eine Person nur mit ihrem Wissen. Lassen Sie Betragsrahmen und Schlüssel aus einer Datei weg, die Sie auf Ihre Website stellen.

Eine aufgeführte Bescheinigung ist Ihre eigene Aussage, von Ihnen signiert. Partner
prüfen das Papier weiterhin beim Aussteller. Die Datei erspart ihnen die Nachfrage und
lässt sie die PDF abgleichen, die Sie senden.

Eine unsignierte Datei ist eine vollständige BIX-Datei. Sie erspart Tipparbeit und
Tippfehler. Über ihre Herkunft beweist sie nichts: Sie ist so vertrauenswürdig wie die
E-Mail, in der sie kam.

## 2. Signaturschlüssel erzeugen

```
$ bix keygen --domain muster-gmbh.example
muster-gmbh.example.bixkey
Key 1ac2bf2e6ad39f17 for muster-gmbh.example. Keep this file secret and backed up.
Next: bix keys --key muster-gmbh.example.bixkey   and publish the output at https://muster-gmbh.example/.well-known/bix-keys.json
```

Ihre Schlüssel-ID wird anders lauten, ein Schlüssel ist zufällig. Die Datei `.bixkey`
enthält den privaten Schlüssel.

- Halten Sie sie geheim. Wer sie hat, kann in Ihrem Namen signieren.
- Legen Sie eine Sicherung an. Ein verlorener Schlüssel lässt sich nicht wiederherstellen.
- Bewahren Sie sie nicht im E-Mail-Postfach auf und versenden Sie sie nicht per E-Mail. Liegt der Schlüssel nicht im E-Mail-System, bekommt ein Angreifer mit einem geknackten Postfach allein keine gültig signierte Datei.

Das Werkzeug überschreibt keine Schlüsseldatei: Ein zweites `keygen` für dieselbe
Domain bricht mit einer Meldung ab, außer Sie geben mit `--out` einen anderen
Dateinamen an.

## 3. Öffentlichen Schlüssel veröffentlichen

Schlüsseldatei ausgeben:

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

Speichern Sie diese Ausgabe als `bix-keys.json`
(`bix keys --key muster-gmbh.example.bixkey > bix-keys.json`) und legen Sie sie so auf
Ihren Webserver, dass sie unter dieser Adresse antwortet:

```
https://<Ihre Domain>/.well-known/bix-keys.json
```

Die Regeln, die ein Leser anwendet (Spezifikation, Abschnitt 6.1):

- Nur HTTPS, mit gültigem Zertifikat. Es gibt keinen Rückfall auf HTTP.
- Einer Weiterleitung wird nur zur Domain selbst oder zu einer ihrer Subdomains gefolgt.
- `domain` in der Schlüsseldatei muss der abgefragten Domain entsprechen.

Die Datei enthält nur öffentliche Schlüssel. Sie soll öffentlich sein.

Wenn Sie keine Datei auf Ihren Webserver legen können, setzen Sie stattdessen einen
DNS-TXT-Eintrag:

```
$ bix keys --key muster-gmbh.example.bixkey --dns
_bix.muster-gmbh.example. IN TXT "v=BIX1; k=ed25519; p=uyMs6V7tSLsDOD-9d0oUeYiCexCU__8wfSGA3bcBWkU"
```

Ein DNS-Eintrag hat keine Daten und keinen Sperrvermerk: Um einen Schlüssel
zurückzuziehen, löschen Sie den Eintrag. Ein Leser fragt das DNS nur, wenn die
Schlüsseldatei keine Schlüssel geliefert hat. Die Schlüsseldatei ist der bessere Ort.

Der Pfad `/.well-known/bix-keys.json` ist bei der IANA noch nicht registriert.

## 4. Signieren und prüfen

```
$ bix sign Muster-GmbH-211df962.bix --key muster-gmbh.example.bixkey
Muster-GmbH-211df962.bix
```

Die Signatur wird in die Datei geschrieben. Der Dateiname bleibt, weil der Hash nur
die Daten abdeckt. Prüfen Sie die Datei jetzt so, wie ein Empfänger es tut:

```
bix verify Muster-GmbH-211df962.bix
```

Sobald Ihre Schlüsseldatei online ist, muss die erste Zeile der Ausgabe
`VALID, DOMAIN CONFIRMED` lauten, und der Befehl endet mit dem Exit-Code 0. Bevor der
Schlüssel veröffentlicht ist, oder ohne Netz, erhalten Sie dies:

```
$ bix verify Muster-GmbH-211df962.bix --offline
VALID, KEY UNKNOWN
  company   Muster GmbH
  revision  1, issued 2026-12-05
  hash      211df962142520ab7920f7a0b6ed042bd3337dfa03246f00ee6af9aa752e0ecb
  signature muster-gmbh.example (key 1ac2bf2e6ad39f17): unknown -- the keys of the domain could not be looked up
```

Geben Sie die Datei nicht weiter, bevor Ihre eigene Prüfung `VALID, DOMAIN CONFIRMED`
meldet. Eine Datei, deren Schlüssel nicht zu den veröffentlichten passt, ist für jeden
Empfänger `INVALID`.

## 5. Weitergeben

**Per E-Mail.** Hängen Sie die `.bix`-Datei unter ihrem Standardnamen an. Nehmen Sie
sie in Ihre Angebots- und Auftragsvorlagen auf und legen Sie sie dem Formular „Neuer
Lieferant“ bei, das Sie ausfüllen sollen.

**In einer PDF-Datei.** Die Datei kann in einer Rechnung oder einem Briefbogen
mitreisen:

```
$ bix attach Muster-GmbH-211df962.bix rechnung.pdf
rechnung.bix.pdf
```

Die PDF-Datei sieht aus wie vorher, die `.bix` ist eine eingebettete Datei. In einer
ZUGFeRD- oder Factur-X-Rechnung liegt sie neben `factur-x.xml` und ersetzt oder
verändert diese nicht. Betten Sie die Datei ein, bevor die PDF-Datei signiert oder
gesiegelt wird: Das Werkzeug schreibt die PDF-Datei neu, und das bricht eine vorher
angebrachte PDF-Signatur. Ein Empfänger holt die Datei mit
`bix extract rechnung.bix.pdf` heraus oder prüft sie an Ort und Stelle mit
`bix verify rechnung.bix.pdf`.

**Auf Ihrer Website.** Sie können Ihre aktuelle Datei unter
`https://<Ihre Domain>/.well-known/bix.bix` bereitstellen. Eine Datei auf einer
öffentlichen Website ist öffentlich: Nehmen Sie dort nur auf, was ohnehin in Ihrem
Impressum steht, und senden Sie die vollständige Datei direkt an Ihre Partner.

**Als vCard.** Für Adressbücher:

```
bix vcard Muster-GmbH-211df962.bix --out muster.vcf
```

Das geht nur in diese Richtung. Die vCard hat keine Signatur. Steuer-, Zahlungs- und
E-Rechnungsdaten überleben nur als Notiz.

## 6. Schlüssel wechseln

Wechseln Sie den Schlüssel nach einem Plan, den Sie selbst festlegen, oder wenn jemand
ausscheidet, der Zugriff hatte.

1. Erzeugen Sie den neuen Schlüssel unter einem anderen Dateinamen:

   ```
   bix keygen --domain muster-gmbh.example --out muster-gmbh.example-2027.bixkey
   ```

2. Veröffentlichen Sie beide Schlüssel. Geben Sie dem alten ein Enddatum:

   ```
   bix keys --key muster-gmbh.example.bixkey --until 2027-06-30 > old-keys.json
   bix keys --key muster-gmbh.example-2027.bixkey --add old-keys.json > bix-keys.json
   ```

   Die neue `bix-keys.json` führt den alten Schlüssel mit `"until": "2027-06-30"` und
   den neuen Schlüssel. Legen Sie sie auf Ihren Webserver.

3. Signieren Sie Ihre aktuelle Datei mit dem neuen Schlüssel und versenden Sie sie
   erneut:

   ```
   bix sign Muster-GmbH-211df962.bix --key muster-gmbh.example-2027.bixkey
   ```

   `sign` fügt eine Signatur hinzu und behält die vorhandenen. Solange beide Schlüssel
   gelten, darf eine Datei beide Signaturen tragen. Ein Empfänger, der Ihre frühere
   Datei aufbewahrt, sieht dann den alten Schlüssel wieder und braucht keinen Abruf,
   um die neue Datei Ihnen zuzuordnen.

4. Geben Sie die Datei vor dem Enddatum des alten Schlüssels noch einmal aus, nur mit
   der Signatur des neuen Schlüssels. Nach diesem Datum sind Signaturen des alten
   Schlüssels ungültig, und eine ungültige Signatur macht die ganze Datei ungültig.

Wechseln Sie Schlüssel und Bankverbindung in getrennten Schritten (siehe Abschnitt 7).

**Verlorener oder gestohlener Schlüssel.** Öffnen Sie Ihre `bix-keys.json`, ergänzen
Sie bei diesem Schlüssel `"revoked": true` und veröffentlichen Sie die Datei. Das
Werkzeug hat dafür keinen Befehl, es ist eine Zeile JSON. Von da an ist jede Datei
unter diesem Schlüssel ungültig, für jeden Leser, der den Schlüssel abruft. Erzeugen
Sie einen neuen Schlüssel, signieren Sie Ihre Datei neu und versenden Sie sie. Ein
DNS-Eintrag kann keine Sperrung tragen: Löschen Sie ihn.

## 7. Bankverbindung ändern

„Unsere Bankverbindung hat sich geändert“ ist der Satz, den auch der Betrüger
schreibt. Gehen Sie deshalb so vor, dass die Software des Empfängers Ihre Änderung von
einer Fälschung unterscheiden kann.

1. Schreiben Sie die neuen Daten. Kopieren Sie Ihren Entwurf oder die aktuelle
   `.bix`-Datei selbst und ändern Sie das Konto.
2. Erstellen Sie die nächste Revision:

   ```
   $ bix revise Muster-GmbH-211df962.bix --from draft2.json
   Muster-GmbH-65c3691e.bix
   ```

   `revise` setzt das heutige Datum, erhöht `revision` um eins und schreibt den Hash
   der alten Datei in `meta.supersedes`. Die Daten sind neu, also sind auch Hash und
   Dateiname neu.

3. Signieren Sie sie **mit demselben Schlüssel**, der die Datei signiert hat, die Ihre
   Partner aufbewahren:

   ```
   bix sign Muster-GmbH-65c3691e.bix --key muster-gmbh.example.bixkey
   ```

4. Prüfen Sie sie gegen Ihre eigene frühere Datei, wie ein Empfänger es täte:

   ```
   $ bix verify Muster-GmbH-65c3691e.bix --held Muster-GmbH-211df962.bix --offline
   VALID, KEY UNKNOWN
     company   Muster GmbH
     revision  2, issued 2026-12-07
     hash      65c3691e197d597d55bc62c464903df3514f7d2d229498fa01451f4bfe4e0b55
     signature muster-gmbh.example (key 1ac2bf2e6ad39f17): unknown -- the keys of the domain could not be looked up
     WARNING   The bank details differ from the file you hold. The new file comes from the same signer.
   ```

   Die Warnung ist der Code `iban-changed`: „Tell the person“, also den Menschen
   informieren. Besser kann eine geänderte Bankverbindung nicht abschneiden, und es
   klappt sogar ohne Netz, weil der Empfänger den Schlüssel aus der aufbewahrten Datei
   kennt. Hätten Sie das Signieren vergessen, meldet dieselbe Prüfung:

   ```
   WARNING   The bank details differ from the file you hold, and the new file is not signed by the same sender. Confirm the change by phone, on a number you already know, before you pay.
   ```

   Das ist der Code `iban-changed-unproven`.

5. Versenden Sie die neue Datei auf dem Weg, auf dem Sie die alte versendet haben.
   Kündigen Sie die Änderung dort an, wo Sie sie auch ohne BIX ankündigen würden.
   Lassen Sie das alte Konto noch eine Weile bestehen.

Was das leistet und was nicht:

- Ein Empfänger, dessen Software Ihre frühere Datei aufbewahrt und Abschnitt 8 der Spezifikation anwendet, sieht, dass die Änderung vom selben Unterzeichner kommt.
- Ein Empfänger, der Ihre Datei nie aufbewahrt hat, sieht eine signierte Datei von Ihrer Domain und nicht mehr. Für ihn ist das neue Konto ein Erstkontakt.
- Ein sorgfältiger Zahler ruft Sie trotzdem unter einer bereits bekannten Nummer an. Nehmen Sie diesen Anruf an. Bei großen Beträgen ersetzt die signierte Datei ihn nicht.
- Keine Bank hat das neue Konto bestätigt. Die Bank des Zahlers kann den Namen weiterhin mit der Empfängerüberprüfung (Verification of Payee) abgleichen.

## 8. Was Ihre Datei nicht beweist

Sagen Sie das Ihren Partnern, statt sie mehr annehmen zu lassen:

- Die Signatur zeigt, dass die Datei von demjenigen kommt, der den Schlüssel Ihrer Domain kontrolliert. Sie zeigt nicht, dass die Domain Ihnen gehört. Nennen Sie Ihren Partnern Ihre Domain auf Papier, in Verträgen, am Telefon, damit sie wissen, welche sie erwarten.
- Sie zeigt nicht, dass die Bankverbindung Ihnen gehört. Das prüft die Empfängerüberprüfung der Banken.
- Läuft Ihre Domain aus oder werden ihr DNS oder ihr Webserver übernommen, kann jemand anderes einen Schlüssel veröffentlichen und im Namen der Domain signieren. Halten Sie die Domain registriert und geschützt.
- Ein erstes „von der Domain bestätigt“ braucht einen Schlüsselabruf über HTTPS oder DNS. Ohne Netz kann ein Leser prüfen, dass die Datei unverändert ist und dass ein Schlüssel sie signiert hat, den er bereits aufbewahrt, mehr nicht.

Hinweise und Fehler: Eröffnen Sie ein Issue unter https://github.com/max-hester/business-identity-exchange.
