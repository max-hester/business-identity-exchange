# BIX-Dokumentation

Autor: Max Hester. Stand: Draft 1, 05.12.2026; DNS-Digest-Eintrag 12.12.2026; Transparenzlog 14.12.2026. Lizenz dieser Dokumentation: CC BY 4.0.

BIX (Business Identity Exchange) ist eine kleine Datei, die sagt, wer ein Unternehmen
ist. Sie ist für die Menschen und Programme gedacht, die diesem Unternehmen Rechnungen
schreiben oder Geld überweisen. Die Datei kann signiert werden, mit einem Schlüssel,
den das Unternehmen unter seiner eigenen Domain veröffentlicht.

Diese Seite sagt Ihnen, was Sie in welcher Reihenfolge lesen. English:
[docs/README.md](../README.md).

## Was Sie lesen

### Sie sind ein Unternehmen und möchten Ihre eigene Datei weitergeben

1. [Die Kurzübersicht](../../papers/BIX-onepager.de.md): was die Datei ist und was nicht.
2. [Leitfaden: die eigene Datei weitergeben](leitfaden-senden.md): erstellen, signieren, Schlüssel veröffentlichen, an E-Mail und PDF anhängen, Schlüssel wechseln, Bankverbindung ändern.
3. [Die Beispiele](../../examples/): eine GmbH, eine Einzelunternehmerin, eine Stadt und ein Bauunternehmen mit seinen Bescheinigungen, zum Abschreiben. Die Entwürfe liegen in [examples/src](../../examples/src/).
4. Die Fragen und Antworten unten, vor allem „Was beweist eine Signatur nicht?“.

### Sie sind ein Unternehmen oder ein Programm, das eine Datei empfängt

1. [Die Kurzübersicht](../../papers/BIX-onepager.de.md).
2. [Leitfaden: eine Datei empfangen und prüfen](leitfaden-empfangen.md): öffnen, prüfen, die vier Ergebnisse, was bei geänderter Bankverbindung zu tun ist, was Sie weiter von Hand tun.
3. [Das Whitepaper](../../papers/BIX-whitepaper.de.md): wie BIX neben der Empfängerüberprüfung der Banken, der E-Rechnung und den Identitätsstandards steht.
4. [Die Spezifikation](../../spec/BIX-1.1.md), Abschnitte 3.10, 7, 8, 11, 13 (der DNS-Digest-Eintrag) und 14 (das Transparenzlog), wenn Sie die Regeln für Ihre Kreditorenbuchhaltung festlegen. Die Spezifikation ist englisch.

### Sie entwickeln Software und setzen das Format um

1. [Die Spezifikation](../../spec/BIX-1.1.md), ganz. Sie ist kurz. Version 1.1 behält alles aus [1.0](../../spec/BIX-1.0.md) und ergänzt optionale Felder.
2. [Die JSON Schemas](../../spec/bix-1.1.schema.json) ([1.0](../../spec/bix-1.0.schema.json)) und [die Feldzuordnung](../../spec/mapping.md) zu EN 16931 und vCard.
3. [Guide: implement BIX](../guide-implement.md): kanonisches JSON, Hash, Signatur, Schlüsselabruf, die Regel der Kontinuität, Testvektoren, Prüfliste. Dieser Leitfaden liegt nur auf Englisch vor.
4. [Das Referenzwerkzeug](../../tool/) in TypeScript, [die Testvektoren](../../test/vectors.json), [die Fälle zur Wohlgeformtheit](../../test/well-formed.json) und [die zweite Umsetzung in Python](../../test/check_vectors.py).

### Alle Dokumente

| Dokument | Für wen | Sprache |
|---|---|---|
| [Kurzübersicht](../../papers/BIX-onepager.de.md) ([PDF](../../papers/BIX-onepager.de.pdf)) | Alle | Deutsch |
| [One-pager](../../papers/BIX-onepager.en.md) ([PDF](../../papers/BIX-onepager.en.pdf)) | Alle | Englisch |
| [Whitepaper](../../papers/BIX-whitepaper.de.md) ([PDF](../../papers/BIX-whitepaper.de.pdf)) | Banksicherheit, Buchhaltung, Normung | Deutsch |
| [White paper](../../papers/BIX-whitepaper.en.md) ([PDF](../../papers/BIX-whitepaper.en.pdf)) | Dieselben | Englisch |
| [Leitfaden: die eigene Datei weitergeben](leitfaden-senden.md) | Unternehmen | Deutsch |
| [Leitfaden: eine Datei empfangen und prüfen](leitfaden-empfangen.md) | Unternehmen, Kreditorenbuchhaltung | Deutsch |
| [Guide: implement BIX](../guide-implement.md) | Entwickler | nur Englisch |
| [Documentation in English](../README.md) | Alle | Englisch |
| [Spezifikation BIX 1.1](../../spec/BIX-1.1.md) | Entwickler, Prüfer | Englisch |
| [Spezifikation BIX 1.0](../../spec/BIX-1.0.md) | Dieselben; 1.1 behält alles daraus | Englisch |
| [JSON Schema 1.1](../../spec/bix-1.1.schema.json), [1.0](../../spec/bix-1.0.schema.json) | Entwickler | ohne |
| [Feldzuordnung](../../spec/mapping.md) | Entwickler, E-Rechnung | Englisch |
| [Beispiele](../../examples/) | Alle | ohne |
| [Referenzwerkzeug](../../tool/) und [Tests](../../test/) | Entwickler | ohne |

## BIX in fünf Sätzen

Eine `.bix`-Datei ist ein JSON-Objekt mit dem rechtlichen Namen, der Anschrift, den
Steuernummern, dem Registereintrag, den Bankverbindungen, der Adresse für E-Rechnungen
und den Ansprechstellen eines Unternehmens. Ein SHA-256-Hash über die Daten in einer
festen (kanonischen) Form benennt den Inhalt. Das Unternehmen kann diesen Hash mit
einem Ed25519-Schlüssel signieren und den öffentlichen Schlüssel unter seiner eigenen
Domain veröffentlichen, in einer kleinen Datei auf seinem Webserver oder in einem
DNS-Eintrag. Ein Empfänger ruft den Schlüssel einmal ab und weiß dann: Diese Datei
kommt von demjenigen, der den Schlüssel dieser Domain kontrolliert, und niemand hat sie
verändert. Ein Empfänger, der die Datei aufbewahrt, kann die nächste dagegenhalten und
sieht, ob eine geänderte Bankverbindung vom selben Unterzeichner kommt.

Keiner der Bausteine ist neu. JSON-Kanonisierung, SHA-256 und Ed25519 sind die
Bausteine der W3C-Suite `eddsa-jcs-2022`, und ein Schlüssel unter der Domain des
Absenders ist das Prinzip von DKIM und `did:web`. Auch dass ein Unternehmen seine
eigene IBAN signiert, ist nicht neu: Das Pilotprojekt WE BUILD der EU-Business-Wallet
beschreibt einen selbst ausgestellten IBAN-Nachweis (IBAN-OV, 24.11.2026), in einer
zertifizierten Wallet. Was BIX hinzufügt: der feste Satz an Feldern in einer schlichten
Datei, Vertrauen allein aus der eigenen Domain des Unternehmens und die Regel für eine
ersetzte Datei, die Bankverbindung oder Signaturschlüssel ohne denselben Unterzeichner
ändert. Wir haben keinen Standard, kein Pilotprojekt und kein Produkt mit dieser Regel
gefunden. Die Suche hinter diesem Satz war breit, aber nicht erschöpfend. Näheres steht im
[Whitepaper](../../papers/BIX-whitepaper.de.md).

## Begriffe

| Begriff | Bedeutung |
|---|---|
| BIX-Datei | Ein JSON-Objekt mit den Teilen `bix`, `payload` und, wenn signiert, `signatures`. Der Name endet auf `.bix`. |
| Nutzdaten (`payload`) | Die Daten: `meta`, `entity` und nach Bedarf `einvoice`, `payment`, `contacts`, `channels`, `trust`, `ext`. |
| Kanonische Form | Die Nutzdaten, nach festen Regeln geschrieben (RFC 8785, ohne Kommazahlen), damit gleiche Daten immer gleiche Bytes ergeben. |
| Inhalts-Hash | SHA-256 über die kanonische Form, 64 Hex-Ziffern. Er deckt nur die Nutzdaten ab, nicht die Signaturen. |
| Standard-Dateiname | Firmenname plus die ersten acht Ziffern des Inhalts-Hashs, etwa `Muster-GmbH-211df962.bix`. Ein Etikett für Menschen, keine Prüfung. |
| Signatur | Eine Ed25519-Signatur über den Inhalts-Hash, die Signaturdomain, den Schlüssel und eine Zeitangabe. |
| Signaturdomain | Die Domain, die in einer Signatur steht. Ihr Webserver oder ihr DNS veröffentlicht den öffentlichen Schlüssel. |
| Schlüsseldatei | `https://<domain>/.well-known/bix-keys.json`: die öffentlichen Schlüssel einer Domain, mit Daten und Sperrvermerk. |
| Schlüssel-ID (`kid`) | Die ersten 16 Hex-Ziffern von SHA-256 über den öffentlichen Schlüssel. |
| Ergebnis | Womit die Prüfung einer Datei endet: „Valid, domain confirmed“, „Valid, key unknown“, „Unsigned“ oder „Invalid“. |
| Aufbewahrte Datei | Die Datei, aus der ein Empfänger die Stammdaten eines Partners übernommen und die er behalten hat, oder ein kleiner Vermerk davon. |
| Kontinuität | Eine neue Datei setzt die aufbewahrte fort, wenn ein Schlüssel sie signiert hat, der auch die aufbewahrte signiert hat, oder wenn sie unter einer Domain bestätigt ist, die die aufbewahrte signiert hat. Spezifikation, Abschnitt 8. |
| Revision | Eine ganze Zahl in `meta.revision`. Jede neue Datei desselben Unternehmens trägt eine höhere. |
| Empfängerüberprüfung (Verification of Payee, VoP) | Der Abgleich von Empfängername und IBAN, den Banken im Euroraum vor einer Überweisung durchführen. |
| E-Rechnung | Eine strukturierte Rechnung nach der europäischen Norm EN 16931, etwa XRechnung oder ZUGFeRD. |
| Leitweg-ID | Die Kennung, über die E-Rechnungen an einen öffentlichen Auftraggeber in Deutschland geleitet werden. |

Die Namen der Ergebnisse und die Codes der Warnungen stehen in dieser Dokumentation
so, wie die Spezifikation sie schreibt, also auf Englisch. So finden Sie sie in jedem
Programm wieder.

## Fragen und Antworten

### Was ist neu in 1.1?

Nur optionale Felder. Ein Leser für 1.0 liest jede Datei der Version 1.1 weiter und
erhält denselben Hash.

| Feld | Was es enthält |
|---|---|
| `channels.phones`, `channels.emails`, dasselbe in `contacts` | Weitere Nummern und Adressen mit einer Bezeichnung (`mobile`, `fax`, `invoices`, freier Text). Die Einzelangabe bleibt die Hauptnummer und ist Pflicht, sobald es eine Liste gibt. |
| `documents` | Bescheinigungen, die ein Partner braucht: Freistellungsbescheinigung nach § 48b EStG, USt 1 TG, Unbedenklichkeitsbescheinigungen von Krankenkasse und Berufsgenossenschaft, Betriebshaftpflicht, VS-Nachhaltigkeitsbericht (vormals VSME), Vertrag zur Auftragsverarbeitung. Jeweils mit Aussteller, Nummer, Gültigkeit und dem SHA-256 der PDF. |
| `payment.discounts`, `payment.methods` | Skonto als Prozent und Tage; die angenommenen Zahlungswege. |
| `einvoice.receive.orders` | Ob eine Bestellnummer Pflicht ist, welche Referenzen (nach BT-Nummer der EN 16931) jede Rechnung tragen muss, und wie Bestellungen zu den Lieferanten kommen. |
| `places` | Lieferadressen, Baustellen und Büros, mit GLN und Annahmezeiten. |
| `entity.powers` | Einzel- oder Gesamtvertretung, Prokura, ein Betragsrahmen und Schlüssel für Dokumentsignaturen. |

Eine aufgeführte Bescheinigung ist die eigene Aussage des Unternehmens. Sie beweist
nicht, dass die Behörde sie ausgestellt hat. Prüfen Sie das Papier wie bisher beim
Aussteller; BIX sagt Ihnen nur, welche PDF das Unternehmen selbst aufgeführt hat.

### Warum keine vCard?

Eine vCard ist für Adressbücher gemacht. vCard 4.0 kennt kein Feld für eine
Bankverbindung, eine Umsatzsteuer-Identifikationsnummer oder einen Registereintrag, und
sie hat keine Signatur. Eine BIX-Datei lässt sich als vCard ausgeben (`bix vcard`),
aber nur in diese Richtung: Steuer-, Zahlungs- und Vertrauensdaten überleben nur als
Notiz. Siehe [die Feldzuordnung](../../spec/mapping.md).

### Warum kein W3C Verifiable Credential?

Die Frage ist berechtigt, und an der Kryptografie liegt es nicht. Eine BIX-Datei ließe
sich als selbst ausgestelltes Verifiable Credential mit einem `did:web`-Aussteller und
einem `eddsa-jcs-2022`-Nachweis schreiben, mit fast demselben Vertrauensmodell: Beide
nutzen JSON-Kanonisierung (RFC 8785), SHA-256, Ed25519 und einen Schlüssel unter der
Domain des Ausstellers. Die Gründe für eine schlichte Datei sind praktisch. Ein
BIX-Leser braucht keinen JSON-LD-Kontext, keinen DID-Resolver und keine Wallet. Die
Standards für Verifiable Credentials legen eine Hülle fest. Sie legen nicht fest,
welche Felder Stammdaten eines Unternehmens haben, und sie sagen nicht, was ein
Empfänger tut, wenn eine zweite Datei mit einer anderen Bankverbindung eintrifft. BIX
legt beides fest. Eine Ausgabe einer BIX-Datei als Verifiable Credential ist im
Grundsatz möglich. Sie ist nicht Teil von Draft 1.

### Und die Empfängerüberprüfung der Banken?

Nutzen Sie beides. Die Empfängerüberprüfung (Verification of Payee, VoP) ist der
Abgleich von Empfängername und IBAN, den die Bank vor einer Überweisung durchführt.
Sie beantwortet: Führt dieser Name dieses Konto? Das kann BIX nicht beantworten. BIX
erhält keine Aussage irgendeiner Bank.

BIX beantwortet eine andere Frage zu einem anderen Zeitpunkt: Kommt diese Datei mit
der neuen Bankverbindung vom selben Unterzeichner wie die Datei, die ich aufbewahre?
Die Frage stellt sich, wenn die Stammdaten geändert werden, und das kann Tage vor
einer Zahlung sein. BIX trägt außerdem die übrigen Stammdaten, und das Ergebnis lässt
sich beim Partner ablegen.

Die beiden ergänzen sich also. Eine täuschend ähnliche Domain ergibt eine gültige
BIX-Datei, und die Empfängerüberprüfung kann den Fall am Kontonamen erkennen. Eine
Sammelüberweisung kann ohne Empfängerüberprüfung eingereicht werden, und eine Software,
die die frühere BIX-Datei aufbewahrt, kann die Änderung erkennen, bevor gezahlt wird.

### Was ist, wenn meine Domain übernommen wird oder ausläuft?

Dann schützt BIX Ihre Partner nicht. Wer den Webserver oder das DNS einer Domain
kontrolliert, kann einen eigenen Schlüssel veröffentlichen, und eine damit signierte
Datei ist für diese Domain „confirmed“. Die Regel für ersetzte Dateien (Abschnitt 8)
nimmt eine bestätigte Signatur unter derselben Domain als Kontinuität an, denn genau
so sieht auch ein ehrlicher Schlüsselwechsel aus. Halten Sie also die Domain
registriert, schützen Sie DNS und Webserver so sorgfältig wie Ihr Online-Banking, und
wenn Sie die Domain verlieren, sagen Sie es Ihren Partnern auf einem anderen Weg.

### Brauche ich ein Zertifikat oder ein Konto?

Keine Zertifizierungsstelle, kein Konto, keine Gebühr, keine Anmeldung bei irgendwem.
Sie brauchen eine Domain, die Sie kontrollieren, und eines von beidem: einen Webserver,
der eine kleine Datei über HTTPS ausliefert (er braucht dafür sein gewöhnliches
TLS-Zertifikat), oder das Recht, einen DNS-TXT-Eintrag zu setzen. Der
Signaturschlüssel entsteht auf Ihrem eigenen Rechner.

### Kann ein Partner meine IBAN ohne Schlüssel prüfen?

Ja, wenn Sie einen DNS-Digest-Eintrag veröffentlichen (Spezifikation, Abschnitt 13;
Leitfaden Senden, Abschnitt 8). Er enthält unter `_bix-digest.<Ihre Domain>` kurze
Prüfwerte Ihrer IBANs und anderer Werte. Ein Partner prüft einen Wert dagegen, aus
einer unsignierten Datei oder von einer einfachen PDF-Rechnung. Seine Software zeigt
"Unsigned, IBAN confirmed by DNS of Ihre Domain", nie "gültig": Das DNS bestätigt den
Wert, nicht, wer die Datei geschrieben hat.

### Sehen meine Partner, wann sich meine Bankverbindung geändert hat, und sehe ich, wer sie ändert?

Ja, wenn Sie ein Transparenzlog nutzen (Spezifikation, Abschnitt 14, seit 1.1 Draft 3;
freiwillig). Für jede Änderung von Schlüsseln oder Konten signieren Sie mit dem Schlüssel
Ihrer Domain einen kurzen Eintrag und senden ihn an ein öffentliches Log. Der Eintrag
enthält Ihre Domain, Ihre öffentlichen Schlüssel und eine Festlegung (Commitment) auf Ihre
Konten, nie die IBAN: Die Festlegung entsteht mit einem geheimen Salt, das nur in Ihrer
Datei steht. Ein Partner, der Ihre Datei hat, prüft, ob ihre Konten die eingetragenen
sind und seit wann; eine Änderung vor wenigen Tagen wird gemeldet, denn dann geschehen die
meisten Betrugsfälle. Sie selbst, oder ein Dienst, beobachten das Log auf Einträge unter
Ihrer Domain: Ein Eintrag, den Sie nicht gemacht haben, heißt, Ihr Schlüssel ist gestohlen.
Ein Log wird noch nicht betrieben; Format, Regeln und Testvektoren stehen.

### Kann ich eine einzelne Rechnung signieren?

Ja, seit 1.1 Draft 4 (Spezifikation, Abschnitt 15; freiwillig). Der Schlüssel Ihrer
Domain signiert eine kurze Erklärung zu einer E-Rechnung: den SHA-256 des genauen XML und
im Klartext Rechnungsnummer, Datum, Verkäufer, die Konten, auf die gezahlt werden soll
(BT-84), und den fälligen Betrag (BT-115). Die Signatur ist eine eigene Datei. In einer
ZUGFeRD- oder Factur-X-PDF liegt sie neben `factur-x.xml` als `factur-x.xml.bixsig`, neben
einer XRechnung als `rechnung.xml.bixsig`. Das XML bleibt unberührt, die Prüfung nach
EN 16931 und das archivierte Original bleiben, wie sie sind. Der Empfänger prüft die
Signatur gegen Ihre Domain, rechnet den Hash nach und vergleicht Konten und Betrag mit dem
XML. Ein geändertes XML oder eine von einer anderen Rechnung kopierte Signatur fällt durch.

Zwei Dinge leistet sie nicht. Sie führt kein neues Konto ein: Ein Konto, das nicht in der
Datei steht, die Ihr Partner von Ihnen hat, heißt weiter erst anrufen, signiert oder nicht,
denn wer Ihren Schlüssel stiehlt, kann auch eine Rechnung signieren. Und sie ist kein
qualifiziertes elektronisches Siegel: § 14 Abs. 3 UStG überlässt Ihnen, wie Sie Echtheit
der Herkunft und Unversehrtheit des Inhalts gewährleisten. Eine Rechnung ist ohne sie
gültig und mit ihr nicht gültiger. Sie ist eine Prüfung, die eine Maschine macht, bevor das
Geld abfließt.

### Wofür ist die EUID?

Die Europäische Einheitliche Kennung (EUID) bezeichnet ein Unternehmen in allen
Unternehmensregistern der EU und des EWR, etwa `DEF1103R.HRB123456B` für HRB 123456 B beim
Amtsgericht Charlottenburg. Seit 1.1 Draft 4 ist sie ein bekannter Eintrag in
`entity.ids`, wie der LEI (Spezifikation, Abschnitt 3.2.1). Übernehmen Sie sie aus der
BRIS-Suche des Europäischen Justizportals; bauen Sie sie nie aus dem Gerichtsnamen. Die
EU-Business-Wallets erkennen juristische Personen an ihr, so kann ein Partner Ihre Datei
einem Wallet-Nachweis Ihres Unternehmens zuordnen.

### Wer kann die Datei lesen?

Jeder, der sie bekommt. Eine BIX-Datei ist nicht verschlüsselt, und eine Signatur
verbirgt nichts. Senden Sie die vollständige Datei nur an Geschäftspartner. Wenn Sie
eine Datei auf Ihre öffentliche Website stellen, nehmen Sie nur auf, was ohnehin in
Ihrem Impressum steht. Eine namentlich genannte Ansprechperson ist ein
personenbezogenes Datum: Funktionspostfächer sind die bessere Wahl. Siehe
Spezifikation, Abschnitt 9.

### Was beweist eine Signatur nicht?

- Sie beweist nicht, dass die Domain dem Unternehmen gehört, das in der Datei steht. Eine Signatur zeigt, dass die Datei von demjenigen kommt, der den Schlüssel dieser Domain kontrolliert. Eine täuschend ähnliche Domain (`muster-gmbh-rechnung.example` statt `muster-gmbh.example`) ergibt eine gültige, bestätigte Datei. Ein Mensch muss die Domain ansehen.
- Sie beweist nicht, dass die Bankverbindung dem Unternehmen gehört. Keine Bank hat etwas bestätigt. Das prüft die Empfängerüberprüfung der Banken.
- Über einen Erstkontakt sagt sie nicht mehr als den Namen der Domain. Der Schutz vor einer geänderten Bankverbindung beginnt mit der zweiten Datei, und nur in einer Software, die die erste aufbewahrt.
- Die Zeitangabe in einer Signatur schreibt der Unterzeichner selbst. Sie beweist keinen Zeitpunkt.
- „Valid, key unknown“ ist nicht „confirmed“. Ohne einen Schlüsselabruf über HTTPS oder DNS kann kein Leser sagen, dass eine Domain hinter einem Schlüssel steht.

### Wie ändere ich meine Bankverbindung, ohne meine Kunden zu beunruhigen?

Erstellen Sie die nächste Revision mit dem neuen Konto und signieren Sie sie mit
demselben Schlüssel, der die Datei signiert hat, die Ihre Partner aufbewahren. Eine
Software, die die frühere Datei aufbewahrt, meldet dann `iban-changed`: „Tell the
person“, also den Menschen informieren. Ist die neue Datei unsigniert oder mit einem
Schlüssel signiert, den der Empfänger nicht mit Ihrer früheren Datei verbinden kann,
lautet die Meldung `iban-changed-unproven`: „Stop. Confirm by phone, on a number
already known, before paying.“ Wechseln Sie Schlüssel und Bankverbindung nicht in einem
Schritt. Schritte und Befehle stehen im
[Leitfaden für Absender](leitfaden-senden.md#7-bankverbindung-ändern).

Rechnen Sie trotzdem mit einem Anruf. Eine sorgfältige Kreditorenbuchhaltung lässt
sich jede geänderte Bankverbindung bestätigen, und bei großen Beträgen ersetzt eine
signierte Datei das nicht.

### Dateiname und Medientyp?

Der Name endet auf `.bix`. Der Standardname ist der Firmenname plus die ersten acht
Ziffern des Inhalts-Hashs: `Muster-GmbH-211df962.bix`. An den acht Ziffern erkennt
man zwei Fassungen auf einen Blick. Sie sind keine Sicherheitsprüfung, und eine Datei
darf jeden Namen tragen.

Ein Medientyp ist noch nicht registriert. Die Spezifikation nennt in Abschnitt 1
einen vorläufigen Herstellertyp. Rechnen Sie damit, dass er sich ändert, sobald ein
Typ registriert ist. Auch der Pfad `/.well-known/bix-keys.json` ist bei der IANA nicht registriert. Seit
1.1 Draft 2 wird eine Datei nie von der Website eines Unternehmens geholt; sie kommt
immer vom Absender. Die Endung `.bix` wird
außerdem von einigen anderen Dateiformaten benutzt, die mit BIX nichts zu tun haben.
Ein Doppelklick kann deshalb auf manchen Rechnern ein anderes Programm öffnen.

### Lizenz?

Spezifikation, Schema, Feldzuordnung, Beispiele, diese Dokumentation und die Papiere
stehen unter CC BY 4.0. Das Referenzwerkzeug und die Tests stehen unter der
MIT-Lizenz. Jeder darf das Format umsetzen, eine Erlaubnis ist nicht nötig. Siehe
[LICENSE](../../LICENSE).

### Gibt es eine Umsetzung?

Das Referenzwerkzeug in diesem Repository (TypeScript, Kommandozeile) und eine zweite,
unabhängige Prüfung des Kerns in Python. Eine erste Umsetzung in einem Büroprogramm
für den Desktop ist in Arbeit.

### Wie melde ich einen Fehler oder einen Hinweis?

Eröffnen Sie ein Issue unter https://github.com/max-hester/business-identity-exchange.
