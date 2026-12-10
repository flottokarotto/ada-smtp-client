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
- `vendor/`: Eingebettete Quellen von `SPARKTLS` und allen Transitiv-Abhängigkeiten (inkl. `SPARKNaCl`/TweetNaCl, siehe `vendor/VERSIONS.txt`)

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
