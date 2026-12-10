# Ada SMTP Client (SPARKTLS + AWS-ähnliche API)

Ein vollständig eigenständiger SMTP-Client in Ada 2022 mit einer API nach dem Vorbild von **Ada Web Server (`AWS.SMTP` / `AWS.SMTP.Client` / `AWS.SMTP.Authentication`)**, abgesichert durch **SPARKTLS** für TLS 1.3 und TLS 1.2 (inklusive `STARTTLS` und implizitem `TLS`/SMTPS).

Alle Abhängigkeiten – einschließlich `SPARKTLS`, `SPARKNaCl` (SPARK-Neuimplementierung von TweetNaCl), `SPARKTLSCrypto`, `SPARKx509`, `SPARKMLKEM`, `SPARKMLDSA`, `SPARKEntropy` und `libkeccak` – liegen direkt als Quellcode unter `vendor/` bei. Es wird **kein Alire**, **kein OpenSSL** und **kein C-Code** benötigt; das gesamte Projekt wird direkt mit `gprbuild` aus diesem Repository kompiliert.

## Verzeichnisstruktur

- `src/`: SMTP-Client-Bibliothek
  - `smtp.ads` / `smtp.adb`: Grundtypen (`Receiver`, `Status`, `E_Mail_Data`, `Recipients`, `Reply_Code`, `Secure_Connection`)
  - `smtp-client.ads` / `smtp-client.adb`: `Initialize`, `Send`-Überladungen, `File`, `Base64_Data`, `Message_File`, MIME-Multipart und RFC 5321 Dot-Stuffing
  - `smtp-authentication.ads`, `smtp-authentication-plain.*`, `smtp-authentication-login.*`: `AUTH PLAIN` und `AUTH LOGIN`
  - `smtp-transport.ads` / `smtp-transport.adb`: TCP- und SPARKTLS-Transport (inkl. Zertifikats-, Hostnamen- und Ablaufprüfung)
  - `smtp-base64.ads` / `smtp-base64.adb`: RFC 4648 / RFC 2045 Base64-Encoder
- `examples/send_mail.adb`: CLI-Beispielprogramm (`bin/send_mail`)
- `tests/`: Unit-Tests und End-to-End-Integrationstests (Plain, STARTTLS TLS 1.3/1.2, SMTPS, AUTH PLAIN/LOGIN, Attachments, Zertifikatsprüfung)
- `vendor/`: Eingebettete Quellen von `SPARKTLS` und allen Transitiv-Abhängigkeiten (inkl. `SPARKNaCl`/TweetNaCl, siehe `vendor/VERSIONS.txt` sowie jeweils `vendor/<paket>/UPSTREAM.txt` und `vendor/<paket>/config/*_config.gpr`)

## Eingebettete Vendor-Pakete & Versionen (Git-Hashes)

Alle eingebetteten Pakete stammen unverändert aus den unten genannten Upstream-Commits (mit minimalen lokalen GPR-Anpassungen für den Bau ohne Alire):

| Paket | Version / Tag | Upstream-Repository | Git Commit Hash | Lizenz | Lokale Anpassungen |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `sparktls` | `0.0.0` | https://github.com/docandrew/SPARKTLS.git | `d95253d38147f0c72b359d47886e21be454d1430` | BSD-3-Clause | Statische `config/sparktls_config.gpr` mit relativen `with`-Pfaden |
| `sparknacl` (TweetNaCl) | `4.0.1` (`alire-4.0.1`) | https://github.com/rod-chapman/SPARKNaCl.git | `8e3cc2e6a67826cbfb1e36559238e03cb024a706` | BSD-3-Clause | Statische `config/sparknacl_config.gpr` |
| `sparkx509` | `0.0.1` | https://github.com/docandrew/sparkx509.git | `05aafe71040c003da74ca07b794c22401e8af292` | BSD-3-Clause | Statische `config/sparkx509_config.gpr` |
| `sparktlscrypto` | `0.0.1` | https://github.com/docandrew/sparktlscrypto.git | `21dc0ba18801e2507fa37fbcf3149fedc81d617a` | BSD-3-Clause | Statische `config/sparktlscrypto_config.gpr` mit `with` auf `sparknacl` |
| `sparkmlkem` | `0.0.1` | https://github.com/docandrew/sparkmlkem.git | `d9a8f03f16ac24921fbb22d975d7ba891c39aac0` | Apache-2.0 | Statische `config/sparkmlkem_config.gpr`; relativer `libkeccak.gpr`-Pfad |
| `sparkmldsa` | `0.0.1` | https://github.com/docandrew/sparkmldsa.git | `90b56b6ff5ab5b953e2fcf501417040e0fd67e25` | BSD-3-Clause | Statische `config/sparkmldsa_config.gpr`; relativer `libkeccak.gpr`-Pfad |
| `sparkentropy` | `0.0.1` | https://github.com/docandrew/sparkentropy.git | `d92938ebf6cde3074dacc89a1da50a208f57af20` | BSD-3-Clause | Statische `config/sparkentropy_config.gpr`; `sparkentropy.gpr` als statische Library |
| `libkeccak` | `3.0.0` (`v3.0.0`) | https://github.com/damaki/libkeccak.git | `f33be1c8120196d90f600b14d669b11d16149bf9` | BSD-2-Clause / ISC | Statische `config/libkeccak_config.gpr`; `-fno-tree-vrp` im Optimize-Profil |

## Kompilieren (ohne Alire)

Voraussetzungen: `gprbuild` und GNAT 16+ (mit Ada 2022 Unterstützung).

```sh
# Bibliothek bauen
gprbuild -p -j0 -P smtp_client.gpr

# CLI-Beispiel bauen (erzeugt bin/send_mail)
gprbuild -p -j0 -P smtp_examples.gpr
```

Falls `make` installiert ist, stehen alternativ `make`, `make lib`, `make examples`, `make test` und `make clean` zur Verfügung.

## Verwendung in eigenem Ada-Code

In der eigenen `.gpr`-Datei genügt:

```ada
with "path/to/smtp_client.gpr";
```

### Beispiel: E-Mail über STARTTLS mit `AUTH PLAIN` senden

```ada
with Ada.Text_IO;
with SMTP;
with SMTP.Client;
with SMTP.Authentication.Plain;

procedure Example_Send is
   Auth : aliased constant SMTP.Authentication.Plain.Credential :=
     SMTP.Authentication.Plain.Initialize
       (Auth_Cid => "user@example.com",
        Password => "secret-password");

   Server : constant SMTP.Receiver :=
     SMTP.Client.Initialize
       (Server_Name => "smtp.example.com",
        Port        => 587,
        Security    => SMTP.STARTTLS,
        Credential  => Auth'Access);

   Status : SMTP.Status;
begin
   SMTP.Client.Send
     (Server  => Server,
      From    => SMTP.E_Mail ("Absender", "user@example.com"),
      To      => SMTP.E_Mail ("Empfänger", "dest@example.org"),
      Subject => "Hallo von Ada + SPARKTLS",
      Message => "Diese E-Mail wurde über SPARKTLS (TLS 1.3/1.2) gesendet.",
      Status  => Status);

   if SMTP.Is_Ok (Status) then
      Ada.Text_IO.Put_Line ("Gesendet: " & SMTP.Status_Message (Status));
   else
      Ada.Text_IO.Put_Line
        ("Fehler (" & SMTP.Image (SMTP.Status_Code (Status)) & "): " &
         SMTP.Status_Message (Status));
   end if;
end Example_Send;
```

### Beispiel mit Anhängen und CC/BCC

```ada
   Attachments : constant SMTP.Client.Attachment_Set :=
     [1 => SMTP.Client.File ("bericht.pdf"),
      2 => SMTP.Client.Base64_Data ("note.txt", "SGVsbG8gd29ybGQh")];
begin
   SMTP.Client.Send
     (Server      => Server,
      From        => SMTP.Parse ("Absender <user@example.com>"),
      To          => [1 => SMTP.Parse ("a@example.org")],
      CC          => [1 => SMTP.Parse ("b@example.org")],
      BCC         => [1 => SMTP.Parse ("audit@example.org")],
      Subject     => "Monatsbericht",
      Message     => "Anbei der Bericht.",
      Attachments => Attachments,
      Status      => Status);
```

## CLI-Beispiel ausführen

```sh
./bin/send_mail \
  --host smtp.example.com \
  --port 587 \
  --security starttls \
  --auth plain \
  --user "user@example.com" \
  --pass "secret-password" \
  --from "Absender <user@example.com>" \
  --to "empfaenger@example.org" \
  --subject "Test" \
  --body "Hallo Welt!"
```

## Tests ausführen

```sh
gprbuild -p -j0 -P smtp_tests.gpr
python3 tests/run_tests.py
```

Die Test-Suite prüft Unit-Funktionen (`E_Mail`, `Parse`, `Image`, `Base64`, `Status`, `Reply_Code`, Header-Injection-Schutz) sowie echte lokale SMTP/TLS-Transaktionen gegen einen Python-SMTP-Server (Plain, STARTTLS mit TLS 1.3 und TLS 1.2, implizites TLS/SMTPS, `AUTH PLAIN`, `AUTH LOGIN`, `To`/`CC`/`BCC`, Dot-Stuffing, MIME-Anhänge, `Message_File`, `Source`, und Zertifikatsablehnung bei nicht vertrauenswürdiger CA).

## Test mit Mailtrap (Sandbox)

Für einen Live-Test gegen den [Mailtrap Email Testing Sandbox](https://mailtrap.io/) SMTP-Server steht `tests/test_mailtrap.adb` bereit (Zugangsdaten werden über Umgebungsvariablen oder `.env.mailtrap` geladen und nie eingecheckt):

```sh
# 1. Konfiguration anlegen und Mailtrap-Zugangsdaten aus dem Integration-Tab eintragen
cp .env.mailtrap.example .env.mailtrap
# MAILTRAP_USER und MAILTRAP_PASS in .env.mailtrap setzen

# 2. Optional: TLS-/STARTTLS-Handshake und Zertifikatsprüfung ohne Zugangsdaten testen
./tests/run_mailtrap_test.sh --tls-check

# 3. Vollständigen Mailtrap-Test ausführen (sendet 2 Test-E-Mails: Plain+CC/BCC+Dot-Stuffing & MIME-Anhang)
./tests/run_mailtrap_test.sh
```

Standardmäßig nutzt der Mailtrap-Test `sandbox.smtp.mailtrap.io:2525` mit `STARTTLS`, `AUTH PLAIN` und der Zertifikatsprüfung über den System-CA-Store (`MAILTRAP_AUTH=login`, `MAILTRAP_PORT=587` oder `MAILTRAP_SECURITY=tls` sind ebenfalls konfigurierbar).
