# Ada SMTP Client (SPARKTLS + AWS-like API)

A self-contained Ada 2022 SMTP client library modeled after **Ada Web Server (`AWS.SMTP` / `AWS.SMTP.Client` / `AWS.SMTP.Authentication`)**, secured by **SPARKTLS** for TLS 1.3 and TLS 1.2 (supporting `STARTTLS` and implicit `TLS`/SMTPS).

All dependencies — including `SPARKTLS`, `SPARKNaCl` (SPARK re-implementation of TweetNaCl), `SPARKTLSCrypto`, `SPARKx509`, `SPARKMLKEM`, `SPARKMLDSA`, `SPARKEntropy`, and `libkeccak` — are vendored directly as source code under `vendor/`. **No Alire**, **no OpenSSL**, and **no C code** are required; the entire project compiles directly from source with `gprbuild`.

## Directory Layout

- `src/`: SMTP client library
  - `smtp.ads` / `smtp.adb`: Core types (`Receiver`, `Status`, `E_Mail_Data`, `Recipients`, `Reply_Code`, `Secure_Connection`)
  - `smtp-client.ads` / `smtp-client.adb`: `Initialize`, `Send` overloads, `File`, `Base64_Data`, `Message_File`, MIME multipart composition, and RFC 5321 dot-stuffing
  - `smtp-authentication.ads`, `smtp-authentication-plain.*`, `smtp-authentication-login.*`: `AUTH PLAIN` and `AUTH LOGIN`
  - `smtp-transport.ads` / `smtp-transport.adb`: TCP and SPARKTLS transport (including certificate chain, hostname, and UTC expiration verification)
  - `smtp-base64.ads` / `smtp-base64.adb`: RFC 4648 / RFC 2045 Base64 encoder
- `examples/send_mail.adb`: CLI example tool (`bin/send_mail`)
- `tests/`: Unit tests, local end-to-end TLS 1.3/1.2 integration tests, and Mailtrap Sandbox test harness
- `vendor/`: Vendored sources of `SPARKTLS` and all transitive dependencies (including `SPARKNaCl`/TweetNaCl; see `vendor/VERSIONS.txt`, `vendor/<pkg>/UPSTREAM.txt`, and `vendor/<pkg>/config/*_config.gpr`)

## Vendored Packages & Versions (Git Hashes)

All vendored packages are taken unmodified from the upstream commits below (with minimal local GPR adjustments to build cleanly without Alire):

| Package | Version / Tag | Upstream Repository | Git Commit Hash | License | Local Adjustments |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `sparktls` | `0.0.0` | https://github.com/docandrew/SPARKTLS.git | `d95253d38147f0c72b359d47886e21be454d1430` | BSD-3-Clause | Static `config/sparktls_config.gpr`; portable optimize switches (`-O3 -gnatn -fno-tree-vrp`) |
| `sparknacl` (TweetNaCl) | `4.0.1` (`alire-4.0.1`) | https://github.com/rod-chapman/SPARKNaCl.git | `8e3cc2e6a67826cbfb1e36559238e03cb024a706` | BSD-3-Clause | Static `config/sparknacl_config.gpr` |
| `sparkx509` | `0.0.1` | https://github.com/docandrew/sparkx509.git | `05aafe71040c003da74ca07b794c22401e8af292` | BSD-3-Clause | Static `config/sparkx509_config.gpr` |
| `sparktlscrypto` | `0.0.1` | https://github.com/flottokarotto/SPARKTLSCrypto.git | `79cbc00fac8088e94f84e592d02f03eac89f0f9b` | BSD-3-Clause | Static `config/sparktlscrypto_config.gpr`; default `SPARKTLSCRYPTO_ASM=disabled` (pure-Ada portable mode, upstream PR #21) |
| `sparkmlkem` | `0.0.1` | https://github.com/docandrew/sparkmlkem.git | `d9a8f03f16ac24921fbb22d975d7ba891c39aac0` | Apache-2.0 | Static `config/sparkmlkem_config.gpr`; relative `libkeccak.gpr`; portable optimize switches |
| `sparkmldsa` | `0.0.1` | https://github.com/docandrew/sparkmldsa.git | `90b56b6ff5ab5b953e2fcf501417040e0fd67e25` | BSD-3-Clause | Static `config/sparkmldsa_config.gpr`; relative `libkeccak.gpr`; portable optimize switches |
| `sparkentropy` | `0.0.1` | https://github.com/docandrew/sparkentropy.git | `d92938ebf6cde3074dacc89a1da50a208f57af20` | BSD-3-Clause | Static library GPR; pure-Ada `src/timer/portable` (`Ada.Real_Time.Clock`) as default |
| `libkeccak` | `3.0.0` (`v3.0.0`) | https://github.com/damaki/libkeccak.git | `f33be1c8120196d90f600b14d669b11d16149bf9` | BSD-3-Clause | Static `config/libkeccak_config.gpr`; `-fno-tree-vrp` in optimize switches |

## Building (Without Alire)

Prerequisites: `gprbuild` and GNAT 16+ (with Ada 2022 support).

The default build is **100% pure Ada** (zero inline assembly, zero x86-only compiler flags) and works identically across **Linux `x86_64`**, **`aarch64`**, and **32-bit ARM (Raspberry Pi OS 32-bit / RPi 2+)**:

```sh
# Build the library
gprbuild -p -j0 -P smtp_client.gpr

# Build the CLI example (produces bin/send_mail)
gprbuild -p -j0 -P smtp_examples.gpr
```

(To cross-compile, pass `--target=...` to `gprbuild`, e.g. `--target=arm-linux-gnueabihf` or `--target=aarch64-linux-gnu`. Optional x86-64 inline-assembly acceleration in `SPARKTLSCrypto` can be enabled with `-XSPARKTLSCRYPTO_ASM=enabled`.)

If `make` is installed, you can alternatively use `make`, `make lib`, `make examples`, `make test`, `make test-mailtrap`, `make test-mailtrap-tls`, and `make clean`.

## Cross-Building & QEMU Testing (`aarch64` / 32-bit ARM `armhf`)

Cross-builds and QEMU user-mode test runs are automated in `scripts/build_arch.sh` and `Makefile` (requires `gnat-16-aarch64-linux-gnu`, `gnat-16-arm-linux-gnueabihf`, and `qemu-user`):

```sh
# 64-bit ARM (aarch64)
make build-aarch64
make test-aarch64    # runs bin/aarch64/test_smtp & test_mailtrap --tls-check under qemu-aarch64

# 32-bit ARM (armhf / Raspberry Pi OS 32-bit)
make build-armhf
make test-armhf      # runs bin/armhf/test_smtp & test_mailtrap --tls-check under qemu-arm
```

When building **natively on a 32-bit ARM system** (e.g., Raspberry Pi OS 32-bit / RPi 2+), pass `-XSPARKTLSCRYPTO_U128=emulated` so `SPARKTLSCrypto` uses pure-Ada 2×64-bit arithmetic instead of `Interfaces.Unsigned_128` (which is only 64 bits wide on 32-bit GNAT targets). On 64-bit `time_t` `armhf` toolchains (such as Ubuntu 24.04+/26.04 or Debian Trixie where `s-oscons.ads` sets `SIZEOF_tv_sec := 8`), also pass `-XSMTP_TIME64_WRAP=enabled` so GNAT runtime time calls resolve to glibc's 64-bit `__*64` symbols (`scripts/build_arch.sh armhf` detects this automatically):

```sh
gprbuild -p -j0 -XSPARKTLSCRYPTO_U128=emulated -XSMTP_TIME64_WRAP=enabled -P smtp_examples.gpr
```

## Usage in Your Ada Project

In your `.gpr` file, simply add:

```ada
with "path/to/smtp_client.gpr";
```

### Example: Sending an Email over STARTTLS with `AUTH PLAIN`

`SMTP.Client.Initialize` defaults to `Security => SMTP.STARTTLS` (auto-selecting port `587` when `Port => 0`, `465` for `TLS`, `25` for `No`) and verifies server certificates against the OS trust store. Sending credentials with `Security => SMTP.No` is rejected with `Server_Error` unless `Allow_Insecure_Auth => True` is explicitly passed.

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
        Credential  => Auth'Access);

   Status : SMTP.Status;
begin
   SMTP.Client.Send
     (Server  => Server,
      From    => SMTP.E_Mail ("Sender Name", "user@example.com"),
      To      => SMTP.E_Mail ("Recipient Name", "dest@example.org"),
      Subject => "Hello from Ada + SPARKTLS",
      Message => "This email was sent over SPARKTLS (TLS 1.3/1.2).",
      Status  => Status);

   if SMTP.Is_Ok (Status) then
      Ada.Text_IO.Put_Line ("Sent: " & SMTP.Status_Message (Status));
   else
      Ada.Text_IO.Put_Line
        ("Error (" & SMTP.Image (SMTP.Status_Code (Status)) & "): " &
         SMTP.Status_Message (Status));
   end if;
end Example_Send;
```

### Error Handling

| Failure Category | Behavior |
| :--- | :--- |
| Caller validation errors (malformed address/domain, control chars, unreadable file, invalid Base64, empty recipients) | Raises `Constraint_Error` before opening any network connection |
| Transport, DNS, connect/read timeout, TLS handshake/verification, missing `STARTTLS`/`AUTH` capability, or disallowed plaintext auth | Raises `Server_Error` |
| Server-side SMTP rejections (`4xx` / `5xx` on greeting, `AUTH`, `MAIL FROM`, `RCPT TO`, `DATA`) | Returned via `Status` (`not SMTP.Is_Ok (Status)`), or in `SMTP.Warnings (Status)` when `To_All => False` |

Non-ASCII `Subject` and display names are automatically RFC 2047 encoded (`UTF-8`), non-ASCII attachment filenames emit RFC 2231 `filename*=UTF-8''...` alongside an ASCII `filename="..."` fallback, and message bodies with non-ASCII bytes or lines exceeding 998 bytes are automatically `quoted-printable` encoded (`7bit` otherwise).

### Example with Attachments and CC/BCC

```ada
   Attachments : constant SMTP.Client.Attachment_Set :=
     [1 => SMTP.Client.File ("report.pdf"),
      2 => SMTP.Client.Base64_Data ("note.txt", "SGVsbG8gd29ybGQh")];
begin
   SMTP.Client.Send
     (Server      => Server,
      From        => SMTP.Parse ("Sender Name <user@example.com>"),
      To          => [1 => SMTP.Parse ("a@example.org")],
      CC          => [1 => SMTP.Parse ("b@example.org")],
      BCC         => [1 => SMTP.Parse ("audit@example.org")],
      Subject     => "Monthly Report",
      Message     => "Please find the report attached.",
      Attachments => Attachments,
      Status      => Status);
```

## Running the CLI Example

Set the SMTP password via `SMTP_PASS` (line breaks are stripped automatically; use `--pass-env <VAR>` for another variable name or `--pass` to override):

```sh
SMTP_PASS='secret-password' ./bin/send_mail --host smtp.example.com --port 587 --security starttls --auth plain --user "user@example.com" --from "Sender Name <user@example.com>" --to "recipient@example.org" --subject "Test with Attachments" --body "Hello World!" --attach report.pdf --attach notes.txt
```

(`--attach`, `--to`, `--cc`, and `--bcc` can each be passed multiple times.)

## Running the Local Test Suite

```sh
gprbuild -p -j0 -P smtp_tests.gpr
python3 tests/run_tests.py
```

The test suite verifies unit functions (`E_Mail`, `Parse`, `Image`, `Base64`, `Status`, `Reply_Code`, header-injection protection) as well as live local SMTP/TLS transactions against a Python SMTP server (plain SMTP, STARTTLS with TLS 1.3 and TLS 1.2, implicit TLS/SMTPS, `AUTH PLAIN`, `AUTH LOGIN`, `To`/`CC`/`BCC`, dot-stuffing, MIME attachments, `Message_File`, `Source`, and untrusted CA certificate rejection).

## Testing with Mailtrap (Sandbox)

For live testing against the [Mailtrap Email Testing Sandbox](https://mailtrap.io/) SMTP server, `tests/test_mailtrap.adb` is included (credentials are read from environment variables or `.env.mailtrap` and are never committed):

```sh
# 1. Create config and insert your Mailtrap Sandbox credentials from the Integration tab
cp .env.mailtrap.example .env.mailtrap
# Set MAILTRAP_USER and MAILTRAP_PASS in .env.mailtrap

# 2. Optional: test live STARTTLS/TLS handshake and OS CA verification without credentials
./tests/run_mailtrap_test.sh --tls-check

# 3. Run full Mailtrap send test (sends 2 emails: Plain+CC/BCC+Dot-Stuffing & MIME attachment)
./tests/run_mailtrap_test.sh
```

By default, the Mailtrap test connects to `sandbox.smtp.mailtrap.io:2525` using `STARTTLS`, `AUTH PLAIN`, and certificate verification against the system CA store (`MAILTRAP_AUTH=login`, `MAILTRAP_PORT=587`, or `MAILTRAP_SECURITY=tls` are also supported).

## License

- **SMTP Client, Examples, and Tests (`src/`, `examples/`, `tests/`, `scripts/`):** Licensed under the **BSD Zero Clause License (`0BSD`)** — see [LICENSE](LICENSE). No binary or source attribution is required for this code alone.
- **Vendored Third-Party Libraries (`vendor/`):** Remain under their respective upstream licenses (`BSD-3-Clause`, `Apache-2.0`, and `Apache-2.0 WITH LLVM-exception` for AdaCore RecordFlux generated units). Compiled binaries link against these dependencies; see [NOTICE](NOTICE) and [THIRD_PARTY_LICENSES.txt](THIRD_PARTY_LICENSES.txt) for the consolidated attribution notices and complete license texts to include with binary distributions (for example, in product documentation or accompanying materials). See also `vendor/VERSIONS.txt`.
