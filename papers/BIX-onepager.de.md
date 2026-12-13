# BIX: die Stammdaten Ihres Unternehmens in einer Datei

Max Hester. Kurzübersicht. BIX 1.1, Draft 3, 14.12.2026. Lizenz: CC BY 4.0.

## Was es ist

BIX (Business Identity Exchange) ist eine kleine Datei mit allem, was ein anderes Unternehmen braucht, um Ihnen Rechnungen zu schreiben, Sie zu bezahlen und mit Ihnen zu arbeiten: rechtlicher Name, Anschrift, Steuernummern, Registereintrag, Bankverbindungen, die Adresse für E-Rechnungen, Ansprechstellen. Seit Version 1.1 auch die Nachweise, die Auftraggeber sonst jedes Quartal anfordern. Sie hängen die Datei an eine E-Mail an oder betten sie in eine PDF-Datei ein. Signiert, prüft Ihr Partner sie gegen einen Schlüssel unter Ihrer eigenen Internet-Domain.

## Warum

- **Niemand tippt Ihre Stammdaten mehr ab.** Heute werden sie von Hand aus E-Mail-Fußzeilen übertragen. Eine E-Rechnung braucht sie genau.
- **„Unsere Bankverbindung hat sich geändert“ ist der Satz des Betrügers.** Ein Programm, das Ihre frühere Datei aufbewahrt hat, erkennt, ob eine neue Datei mit anderem Konto vom selben Unterzeichner kommt. Wenn nicht, hält es an.
- **Fehlende Papiere kosten Geld.** Ohne Freistellungsbescheinigung behält ein Auftraggeber am Bau in der Regel 15 % jeder Rechnung ein (§ 48 EStG). BIX trägt sie mit, samt Ablaufdatum.

## Neu in BIX 1.1

| Bereich | Inhalt |
|---|---|
| Erreichbarkeit | Mehrere Telefonnummern und E-Mail-Adressen, je mit Bezeichnung (mobil, Büro). |
| Nachweise | Freistellungsbescheinigung (§ 48b EStG), USt 1 TG (§ 13b UStG), Unbedenklichkeitsbescheinigungen von Krankenkasse und Berufsgenossenschaft, Betriebshaftpflicht, VS-Nachhaltigkeitsbericht, Vertrag zur Auftragsverarbeitung (Art. 28 DSGVO). Je mit Aussteller, Gültigkeit und Prüfsumme der PDF. |
| Zahlung | Skonto-Staffeln und die Zahlungswege, die Sie annehmen. |
| Bestellungen | Ob eine Bestellnummer Pflicht ist und welche Angaben auf jeder Rechnung stehen müssen. |
| Orte | Lieferadressen und Baustellen mit Warenannahmezeiten. |
| Vertretung | Wer allein oder gemeinsam zeichnet, Prokura, Schlüssel für signierte Dokumente. |
| DNS und Log | Ein DNS-Eintrag: Jeder gleicht die IBAN einer Rechnung mit Ihrer Domain ab. Ein Transparenzlog zeigt, seit wann Ihre Konten gelten. |

## So funktioniert es

Sie signieren die Datei mit einem eigenen Schlüssel; seine öffentliche Hälfte liegt auf Ihrer Website. Keine Zertifizierungsstelle, keine Gebühr. Ihr Partner bewahrt die Datei auf. Eine geänderte Bankverbindung von einem anderen Unterzeichner hält sein Programm an.

## Was es nicht leistet

- Es beweist nicht, dass eine Domain dem genannten Unternehmen gehört, und nicht, dass ein Konto ihm gehört. Dafür gibt es die Empfängerüberprüfung der Banken. Nutzen Sie beides.
- Ein aufgeführter Nachweis ist Ihre eigene Angabe, keine Bestätigung der Behörde. Die Freistellungsbescheinigung lässt sich beim Bundeszentralamt für Steuern abfragen.

## Wo Sie anfangen

Das Format ist offen; jeder darf es umsetzen. Jedes Programm für BIX 1.0 liest auch 1.1. Spezifikation, Werkzeug und Leitfäden: https://github.com/max-hester/business-identity-exchange
