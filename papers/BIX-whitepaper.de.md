# BIX: Business Identity Exchange

Max Hester. Whitepaper. BIX 1.1, Draft 1, 12.12.2026. Lizenz: CC BY 4.0.

## 1. Das Problem

**Stammdaten werden von Hand abgetippt.** Name, Anschrift, Umsatzsteuer-Identifikationsnummer, Registereintrag, Bankverbindung und E-Rechnungsadresse eines Unternehmens erreichen seine Partner in E-Mail-Fußzeilen, PDF-Dateien und Lieferantenformularen. Jemand tippt sie in ein Buchhaltungsprogramm. Eine E-Rechnung braucht diese Daten genau.

**Bankverbindungen werden per E-Mail geändert.** Eine gefälschte Nachricht sagt „Unsere Bankverbindung hat sich geändert“ und nennt das Konto des Betrügers. Der Betrug mit Überweisungen im Europäischen Wirtschaftsraum lag 2024 bei 2,2 Milliarden Euro, und rund 85 % der Verluste trugen die Zahlungsdienstnutzer [1]. Keine Quelle, die wir gefunden haben, weist geänderte Bankverbindungen darin gesondert aus, deshalb nennen wir dafür keine Zahl. Die E-Rechnung beendet das Problem nicht: Die IHK München warnt vor manipulierten E-Rechnungen, in denen die Kontodaten des Rechnungsstellers ausgetauscht sind, und rät zur Prüfung von Hand [2].

**Nachweise werden per E-Mail eingesammelt.** Bevor ein Auftraggeber am Bau einen Nachunternehmer bezahlt, braucht er Papiere: die Freistellungsbescheinigung nach § 48b EStG (ohne sie behält er in der Regel 15 % jeder Zahlung ein, § 48 EStG), die USt 1 TG für das Reverse-Charge-Verfahren, Unbedenklichkeitsbescheinigungen von Krankenkasse und Berufsgenossenschaft, den Nachweis der Betriebshaftpflicht. Große Abnehmer verlangen dazu Nachhaltigkeitsfragebögen und Verträge zur Auftragsverarbeitung. Jedes Papier kommt als PDF in einer E-Mail, und jemand verfolgt, wann es abläuft.

## 2. Die Idee

Eine kleine Datei, in der ein Unternehmen seine eigenen Stammdaten angibt, signiert mit einem Schlüssel, den die eigene Domain des Unternehmens veröffentlicht. Der Empfänger bewahrt die Datei auf. Nennt eine spätere Datei eine andere Bankverbindung, prüft die Software des Empfängers, ob sie vom selben Unterzeichner kommt. Das geschieht bei der Änderung der Stammdaten, bevor es eine Zahlung gibt. Keine Bank, kein Register, kein Anbieter und kein Konto steht dazwischen.

## 3. So funktioniert es

- **Die Datei.** Ein JSON-Objekt in einer Datei mit der Endung `.bix`: rechtlicher Name, Anschrift, Steuernummern, Registereintrag, Bankverbindungen, E-Rechnungsangaben (Formate, Postfach, Peppol-ID, Leitweg-ID) und Ansprechstellen, bei Bedarf mit mehreren Telefonnummern und E-Mail-Adressen. Die Felder sind der EN 16931 zugeordnet. Die Datei reist als E-Mail-Anhang oder eingebettet in eine PDF-Datei, neben dem XML einer ZUGFeRD-Rechnung.
- **Was 1.1 hinzufügt.** Eine Liste von Nachweisen (die Papiere oben, der VS-Nachhaltigkeitsbericht (vormals VSME) und ein Vertrag zur Auftragsverarbeitung nach Art. 28 DSGVO), je mit Aussteller, Nummer, Gültigkeit und dem SHA-256 der PDF-Datei; Skonto und angenommene Zahlungswege; Bestellregeln (ist eine Bestellnummer Pflicht, welche Angaben müssen auf jeder Rechnung stehen); Orte wie Lieferadressen mit Warenannahmezeiten; und Vertretungsbefugnisse mit Schlüsseln für signierte Dokumente. Alle Angaben sind freiwillig. Ein Leser für 1.0 liest eine Datei 1.1 und übergeht, was er nicht kennt.
- **Der Hash.** SHA-256 über die Daten in kanonischem JSON (RFC 8785, ohne Kommazahlen). Gleiche Daten ergeben immer denselben Hash. Seine ersten acht Ziffern stehen im Standard-Dateinamen: `Muster-GmbH-211df962.bix`.
- **Die Signatur.** Ed25519 (RFC 8032) über den Hash, die Signaturdomain, den Schlüssel und eine Zeitangabe. Signieren ist freiwillig, auch eine unsignierte Datei erspart das Abtippen.
- **Der Schlüssel unter der Domain.** Das Unternehmen veröffentlicht seinen öffentlichen Schlüssel unter `https://<domain>/.well-known/bix-keys.json`, mit Anfangsdatum, Enddatum und Sperrvermerk, oder in einem DNS-TXT-Eintrag unter `_bix.<domain>`. Ein Leser ruft ihn über HTTPS mit gültigem Zertifikat ab.
- **Die Prüfung.** Sie endet mit einem von vier Ergebnissen: „Valid, domain confirmed“, „Valid, key unknown“, „Unsigned“, „Invalid“. Ein Leser nennt die Domain („Signed by muster-gmbh.example“) und sagt nie bloß „geprüft“. Aus einer ungültigen Datei werden keine Daten übernommen.
- **Der Vergleich mit der aufbewahrten Datei.** Eine neue Datei setzt die aufbewahrte fort, wenn ein Schlüssel sie signiert hat, der auch die aufbewahrte signiert hat, oder wenn sie unter einer Domain bestätigt ist, die die aufbewahrte signiert hat. Weichen die IBANs ab und setzt die neue Datei die aufbewahrte nicht fort, lautet der Code `iban-changed-unproven`: „Stop. Confirm by phone, on a number already known, before paying.“ Setzt sie sie fort, lautet der Code `iban-changed`: „Tell the person.“ Eine unsignierte Datei, die eine signierte ersetzt, zählt als Wechsel des Unterzeichners. Ein neuer Schlüssel für signierte Dokumente, der die aufbewahrte Datei nicht fortsetzt, bekommt denselben Halt: `document-keys-changed-unproven`.

## 4. Was die Datei belegt und was nicht

| Eine BIX-Datei zeigt | Eine BIX-Datei zeigt nicht |
|---|---|
| Die Daten sind seit der Signatur unverändert. Diese Prüfung braucht kein Netz. | Dass die Domain dem genannten Unternehmen gehört. Eine täuschend ähnliche Domain ergibt eine gültige, bestätigte Datei. Ein Mensch muss die Domain lesen. |
| „Confirmed“: Die Datei kommt von demjenigen, der heute den Schlüssel der genannten Domain kontrolliert. Das braucht einen Schlüsselabruf über HTTPS oder DNS. | Dass die Bankverbindung dem Unternehmen gehört. Keine Bank hat etwas bestätigt. |
| Mit aufbewahrter Datei: Eine neue Datei kommt vom selben Unterzeichner wie zuvor. Gegen einen bereits aufbewahrten Schlüssel braucht das kein Netz. | Etwas über einen Erstkontakt, das über den Namen der Domain hinausgeht. Ohne aufbewahrte Datei gibt es nichts zu vergleichen. |
| | Dass ein aufgeführter Nachweis von der Behörde ausgestellt wurde. Der Eintrag ist die eigene Angabe des Unternehmens; der Empfänger prüft das Papier selbst (die Freistellungsbescheinigung lässt sich beim Bundeszentralamt für Steuern abfragen). |
| | Dass eine Vertretungsbefugnis jemanden begrenzt. Eine Grenze für Geschäftsführer oder Prokuristen wirkt nicht gegenüber Dritten (§ 37 Abs. 2 GmbHG, § 50 Abs. 1 HGB). |
| | Irgendetwas, wenn Webserver oder DNS der Domain übernommen sind. Die Zeitangabe in einer Signatur beweist keinen Zeitpunkt. |

Eine geänderte Bankverbindung erkennt nur eine Software, die die frühere Datei aufbewahrt und Abschnitt 8 der Spezifikation anwendet. Ein Vorteil ist echt: Der Signaturschlüssel muss nicht im E-Mail-System liegen, ein geknacktes Postfach allein ergibt also keine gültig signierte Datei.

## 5. Neben bestehenden Systemen

Keiner der Bausteine ist neu. Kanonisches JSON, SHA-256 und Ed25519 sind die Bausteine der W3C-Suite `eddsa-jcs-2022`. Ein Schlüssel unter der Domain des Absenders ist das Prinzip von DKIM und von `did:web`. „DKIM für eine Datendatei“ ist eine treffende Kurzbeschreibung. Auch dass ein Unternehmen seine eigene IBAN signiert, ist nicht neu. Das Pilotprojekt WE BUILD der EU-Business-Wallet beschreibt einen IBAN-Nachweis, den ein Unternehmen für das Lieferanten-Onboarding über sich selbst ausstellen darf (Regelwerk IBAN-OV von Robert Bosch GmbH und Deutsche Bank AG, Version 1.3 vom 24.11.2026) [10]; das EUDI-Wallet-Konsortium EWC beschreibt seit Januar 2025 einen von der Bank ausgestellten IBAN-Nachweis für juristische Personen [11]. Verifiable PayString, 2024 archiviert, ließ Empfänger den Schlüssel des Zahlungsempfängers aufbewahren und spätere Zahlungsadressen dagegen prüfen [12]. Nirgends sonst gefunden haben wir die Verbindung: eine schlichte Datei mit Stammdaten, Bankverbindungen, E-Rechnungsangaben und Nachweisen, unter einem Schlüssel der eigenen Domain signiert, ohne Wallet, Register oder Betreiber dazwischen, und eine geschriebene Regel für eine spätere Datei, die IBAN oder Signaturschlüssel ohne denselben Unterzeichner ändert. IBAN-OV sagt nur, dass ein geändertes Konto gesperrt und neu ausgestellt wird; seine Kapitel zu Vertrauen und Sperrung sind noch nicht geschrieben. Wir haben keinen Standard, kein Pilotprojekt, kein Produkt und kein Patent mit dieser Regel gefunden. Die Suche war breit, aber nicht erschöpfend. Eine anhängige Patentanmeldung von Giesecke+Devrient (WO2025176302A1) beschreibt, auf einer Händler-Website gezeigte Kontodaten über eine mit dieser Website verbundene Datenbank zu prüfen, darunter DNS; eine BIX-Datei reist per E-Mail und wird gegen den Schlüssel der signierenden Domain geprüft.

| System | Was es tut | Wie BIX daneben steht |
|---|---|---|
| Empfängerüberprüfung, Verification of Payee (Banken, Euroraum, seit 09.10.2025) [3] | Gleicht vor einer Überweisung den Empfängernamen mit der IBAN ab. Ergebnisse: match, close match, no match, other. | Ergänzung. Sie beantwortet „Führt dieser Name dieses Konto?“, das kann BIX nicht. BIX beantwortet „Derselbe Unterzeichner wie zuvor?“, früher, bei der Änderung der Stammdaten, und trägt die Daten. Wer Überweisungen gesammelt einreicht, kann auf die Empfängerüberprüfung verzichten. Bei der Deutschen Bank liefen von Oktober 2025 bis Januar 2026 76 % bis 84 % solcher Dateien ohne sie [4]. |
| E-Rechnung (EN 16931, Peppol) [5] | Trägt Verkäufer, Käufer und Bankverbindung als strukturierte Daten. Peppol signiert die Nachricht mit dem Zertifikat des sendenden Access Points. | BIX nutzt dieselben Felder und fügt eine Signatur des Unternehmens selbst hinzu. Die Datei kann in der Rechnungs-PDF liegen. An der Rechnung ändert sie nichts. |
| vLEI und European Business Wallet [6][7] | Signierte Unternehmensidentität aus einer Ausstellerkette oder einer Wallet. Die Wallet ist ein Vorschlag der Kommission vom 19.11.2025; Presseberichte nennen eine vorläufige Einigung von Parlament und Rat in der Nacht vom 10. auf den 11.12.2026 (kein amtlicher Text gesehen). | In der Frage, wer ein Unternehmen ist, stärker als eine Domain. Kein vLEI-Nachweis trägt eine Bankverbindung. |
| WE BUILD IBAN-OV und EWC RB-003 [10][11] | Ein signierter IBAN-Nachweis in der Business-Wallet, ausgestellt von der Bank oder seit dem 24.11.2026 vom Unternehmen selbst. | Der nächste Verwandte. Er braucht eine zertifizierte Wallet und eine registergeprüfte Wallet-Identität; BIX braucht eine Domain. Für ein geändertes Konto kennt er nur die Sperrung. Für ein Unternehmen mit Business-Wallet beantwortet er die Kontofrage besser als BIX; BIX dient den Unternehmen ohne Wallet und kann einen solchen Nachweis als Beleg nennen. |
| W3C Verifiable Credentials 2.0 [8] | Eine signierte Hülle für beliebige Aussagen. Recommendations seit 15.05.2025. | Nächster Verwandter im Mechanismus: ein selbst ausgestelltes Credential mit `did:web`-Aussteller und `eddsa-jcs-2022`-Nachweis. Es legt keine Stammdatenfelder fest und keine Regel für eine ersetzte Datei. `did:web` ist keine W3C Recommendation [9]. |

## 6. Stand und Mitwirkung

BIX 1.1 ist Draft 1 vom 12.12.2026; 1.0 vom 05.12.2026 gilt unverändert weiter. Ein Medientyp ist nicht registriert, und die Well-known-Pfade sind bei der IANA nicht registriert [9]. Das Repository enthält die Spezifikationen 1.0 und 1.1, je ein JSON Schema, Beispiele, darunter eine Baufirma mit allen Nachweisen, ein Referenzwerkzeug in TypeScript, Testvektoren, 38 Fälle zur Wohlgeformtheit und eine zweite Umsetzung in Python, die beide Versionen prüft. Eine erste Umsetzung in einem Büroprogramm für den Desktop ist in Arbeit. Die Spezifikation steht unter CC BY 4.0, das Werkzeug unter MIT. Jeder darf das Format umsetzen.

Lesen Sie die Spezifikation, lassen Sie die Testvektoren laufen und eröffnen Sie ein Issue unter https://github.com/max-hester/business-identity-exchange. Am meisten gesucht: eine Durchsicht der Abschnitte 7, 8 und 11 durch Fachleute für Zahlungskontrollen.

## Quellen (Stand 12.12.2026)

1. Europäische Bankenaufsichtsbehörde (EBA), Pressemitteilung zum gemeinsamen Bericht von EBA und EZB über Zahlungsbetrug (Zahlen für 2024). https://www.eba.europa.eu/publications-and-media/press-releases/joint-eba-ecb-report-payment-fraud-strong-authentication-remains-effective-fraudsters-are-adapting
2. IHK München, „Achtung: manipulierte E-Rechnung“. https://www.ihk-muenchen.de/magazin/betrieb-und-praxis/digitalisierung/achtung-manipulierte-e-rechnung.html
3. Europäische Zentralbank, Instant Payments Regulation. https://www.ecb.europa.eu/paym/retail/instant_payments/html/instant_payments_regulation.en.html
4. Deutsche Bank, flow briefing „Verification of Payee“. https://flow.db.com/files/documents/more/publications/flow-briefing/Deutsche-Bank-flow-briefing-Verification-of-Payee.pdf
5. Peppol-AS4-Profil. https://docs.peppol.eu/edelivery/as4/specification
6. GLEIF, Liste der Qualified vLEI Issuers. https://www.gleif.org/en/vlei/get-a-vlei-list-of-qualified-vlei-issuing-organizations
7. EUR-Lex, Verfahren 2025/0358 (European Business Wallet). https://eur-lex.europa.eu/procedure/EN/2025_358
8. W3C, „The Verifiable Credentials 2.0 family of specifications is now a W3C Recommendation“. https://www.w3.org/news/2025/the-verifiable-credentials-2-0-family-of-specifications-is-now-a-w3c-recommendation
9. IANA, Verzeichnis der Well-Known URIs. https://www.iana.org/assignments/well-known-uris/well-known-uris.xhtml
10. WE-BUILD-Konsortium, Regelwerk IBAN-OV, Version 1.3 vom 24.11.2026. https://github.com/webuild-consortium/webuild-attestation-rulebooks-catalog/blob/main/rulebooks/rb-iban-ov/README.md
11. EWC-Konsortium, RB-003 IBAN-Nachweis. https://github.com/EWC-consortium/eudi-wallet-rulebooks-and-schemas/blob/main/rulebooks/rb003_IBAN_attestation.md
12. PayString, Anleitung zu Verifiable PayString (Projekt 2024 archiviert). https://paystring-documentation.vercel.app/verifiable-paystring-tutorial
