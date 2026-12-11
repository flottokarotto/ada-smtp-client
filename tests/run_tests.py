#!/usr/bin/env python3
"""End-to-end test runner for the Ada + SPARKTLS SMTP client."""

import argparse
import base64
import email
from email import policy
import os
import shlex
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
TEST_BIN = ROOT / "bin" / "test_smtp"
RUNNER = []


def run_openssl(args, cwd):
    subprocess.run(
        ["openssl"] + args,
        cwd=cwd,
        check=True,
        stdout=subprocess.DEVNULL,
        stderr=subprocess.PIPE,
    )


def generate_certs(tmp: Path):
    """Create a test CA, a valid localhost leaf cert, and an unrelated CA."""
    ext_cfg = tmp / "leaf.ext"
    ext_cfg.write_text(
        "basicConstraints=CA:FALSE\n"
        "keyUsage=digitalSignature,keyEncipherment\n"
        "extendedKeyUsage=serverAuth\n"
        "subjectAltName=DNS:localhost,IP:127.0.0.1\n"
    )

    ca_cfg = tmp / "ca.ext"
    ca_cfg.write_text(
        "[req]\n"
        "distinguished_name=dn\n"
        "x509_extensions=v3_ca\n"
        "prompt=no\n"
        "[dn]\n"
        "CN=Test SMTP Root CA\n"
        "[v3_ca]\n"
        "basicConstraints=critical,CA:TRUE\n"
        "keyUsage=critical,keyCertSign,cRLSign\n"
        "subjectKeyIdentifier=hash\n"
    )

    # Primary test CA + localhost server cert
    run_openssl(
        [
            "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:P-256",
            "-keyout", "ca.key", "-out", "ca.crt",
            "-days", "30", "-nodes", "-config", str(ca_cfg),
        ],
        tmp,
    )
    run_openssl(
        [
            "req", "-new", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:P-256",
            "-keyout", "server.key", "-out", "server.csr",
            "-nodes", "-subj", "/CN=localhost",
        ],
        tmp,
    )
    run_openssl(
        [
            "x509", "-req", "-in", "server.csr",
            "-CA", "ca.crt", "-CAkey", "ca.key", "-CAcreateserial",
            "-out", "server.crt", "-days", "30", "-extfile", str(ext_cfg),
        ],
        tmp,
    )

    # Unrelated CA for untrusted-cert rejection test
    run_openssl(
        [
            "req", "-x509", "-newkey", "ec",
            "-pkeyopt", "ec_paramgen_curve:P-256",
            "-keyout", "wrong_ca.key", "-out", "wrong_ca.crt",
            "-days", "30", "-nodes", "-config", str(ca_cfg),
        ],
        tmp,
    )

    return tmp / "ca.crt", tmp / "server.crt", tmp / "server.key", tmp / "wrong_ca.crt"


class MockSMTPServer:
    """Minimal RFC 5321 / 3207 / 4954 SMTP test server with TLS 1.2/1.3 support."""

    def __init__(self, ssl_ctx=None, implicit_tls=False, advertise_starttls=False,
                 expected_auth=None, auth_mechs=("PLAIN", "LOGIN")):
        self.ssl_ctx = ssl_ctx
        self.implicit_tls = implicit_tls
        self.advertise_starttls = advertise_starttls
        self.expected_auth = expected_auth  # tuple (mech, user, password)
        self.auth_mechs = auth_mechs
        self.sessions = []
        self._stop = threading.Event()
        self._sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self._sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self._sock.bind(("127.0.0.1", 0))
        self._sock.listen(16)
        self._sock.settimeout(0.2)
        self.port = self._sock.getsockname()[1]
        self._thread = threading.Thread(target=self._serve, daemon=True)

    def start(self):
        self._thread.start()

    def stop(self):
        self._stop.set()
        self._thread.join(timeout=5)
        self._sock.close()

    def _serve(self):
        while not self._stop.is_set():
            try:
                conn, _ = self._sock.accept()
            except socket.timeout:
                continue
            except OSError:
                break
            t = threading.Thread(target=self._handle_client, args=(conn,), daemon=True)
            t.start()

    @staticmethod
    def _readline(sock):
        buf = bytearray()
        while True:
            ch = sock.recv(1)
            if not ch:
                return None
            buf.extend(ch)
            if buf.endswith(b"\n"):
                return buf.decode("utf-8", errors="replace").rstrip("\r\n")

    @staticmethod
    def _sendline(sock, text):
        sock.sendall((text + "\r\n").encode("utf-8"))

    def _handle_client(self, raw_sock):
        record = {
            "tls_version": None,
            "ehlo_count": 0,
            "auth_mech": None,
            "auth_user": None,
            "auth_pass": None,
            "mail_from": None,
            "rcpt_to": [],
            "raw_data": None,
        }
        sock = raw_sock
        try:
            if self.implicit_tls:
                sock = self.ssl_ctx.wrap_socket(sock, server_side=True)
                record["tls_version"] = sock.version()

            self._sendline(sock, "220 localhost MockSMTP ready")

            while True:
                line = self._readline(sock)
                if line is None:
                    break
                upper = line.upper()

                if upper.startswith("EHLO ") or upper.startswith("HELO "):
                    record["ehlo_count"] += 1
                    if upper.startswith("EHLO "):
                        caps = ["250-localhost greets you"]
                        if self.advertise_starttls and record["tls_version"] is None:
                            caps.append("250-STARTTLS")
                        if self.auth_mechs:
                            caps.append("250-AUTH " + " ".join(self.auth_mechs))
                        caps.append("250 OK")
                        for c in caps:
                            self._sendline(sock, c)
                    else:
                        self._sendline(sock, "250 localhost")

                elif upper == "STARTTLS":
                    if self.ssl_ctx is None:
                        self._sendline(sock, "454 TLS not available")
                        continue
                    self._sendline(sock, "220 Ready to start TLS")
                    sock = self.ssl_ctx.wrap_socket(sock, server_side=True)
                    record["tls_version"] = sock.version()

                elif upper.startswith("AUTH PLAIN"):
                    parts = line.split(" ", 2)
                    if len(parts) == 3:
                        b64_payload = parts[2]
                    else:
                        self._sendline(sock, "334 ")
                        b64_payload = self._readline(sock)
                    decoded = base64.b64decode(b64_payload).split(b"\x00")
                    user = decoded[1].decode("utf-8") if len(decoded) >= 3 else ""
                    pw = decoded[2].decode("utf-8") if len(decoded) >= 3 else ""
                    record["auth_mech"] = "PLAIN"
                    record["auth_user"] = user
                    record["auth_pass"] = pw
                    if self.expected_auth and (user, pw) != (self.expected_auth[1], self.expected_auth[2]):
                        self._sendline(sock, "535 5.7.8 Authentication credentials invalid")
                    else:
                        self._sendline(sock, "235 2.7.0 Authentication successful")

                elif upper == "AUTH LOGIN":
                    self._sendline(sock, "334 " + base64.b64encode(b"Username:").decode())
                    u_b64 = self._readline(sock)
                    self._sendline(sock, "334 " + base64.b64encode(b"Password:").decode())
                    p_b64 = self._readline(sock)
                    user = base64.b64decode(u_b64).decode("utf-8")
                    pw = base64.b64decode(p_b64).decode("utf-8")
                    record["auth_mech"] = "LOGIN"
                    record["auth_user"] = user
                    record["auth_pass"] = pw
                    if self.expected_auth and (user, pw) != (self.expected_auth[1], self.expected_auth[2]):
                        self._sendline(sock, "535 5.7.8 Authentication credentials invalid")
                    else:
                        self._sendline(sock, "235 2.7.0 Authentication successful")

                elif upper.startswith("MAIL FROM:"):
                    record["mail_from"] = line[10:].strip()
                    self._sendline(sock, "250 2.1.0 Ok")

                elif upper.startswith("RCPT TO:"):
                    addr = line[8:].strip()
                    if "reject@example.com" in addr:
                        self._sendline(sock, "550 5.1.1 User unknown")
                    else:
                        record["rcpt_to"].append(addr)
                        self._sendline(sock, "250 2.1.5 Ok")

                elif upper == "DATA":
                    self._sendline(sock, "354 End data with <CR><LF>.<CR><LF>")
                    data_lines = []
                    while True:
                        dline = self._readline(sock)
                        if dline is None or dline == ".":
                            break
                        if dline.startswith(".."):
                            dline = dline[1:]
                        data_lines.append(dline)
                    record["raw_data"] = "\r\n".join(data_lines)
                    self._sendline(sock, "250 2.0.0 Ok: queued")

                elif upper == "QUIT":
                    self._sendline(sock, "221 2.0.0 Bye")
                    break

                else:
                    self._sendline(sock, "500 Command unrecognized")
        except Exception as exc:
            record["error"] = repr(exc)
        finally:
            self.sessions.append(record)
            try:
                sock.close()
            except Exception:
                pass


def run_client(*args):
    cmd = RUNNER + [str(TEST_BIN)] + list(args)
    res = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
    )
    if res.returncode != 0:
        raise AssertionError(
            f"test_smtp {args} failed (rc={res.returncode}):\n"
            f"STDOUT:\n{res.stdout}\nSTDERR:\n{res.stderr}"
        )
    return res.stdout


def make_ssl_context(cert, key, min_ver, max_ver):
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(certfile=str(cert), keyfile=str(key))
    ctx.minimum_version = min_ver
    ctx.maximum_version = max_ver
    return ctx


def main():
    global TEST_BIN, RUNNER

    parser = argparse.ArgumentParser(description="Run SMTP + SPARKTLS unit and integration tests.")
    parser.add_argument("--bin", type=Path, default=TEST_BIN, help="Path to test_smtp binary")
    parser.add_argument("--runner", default="", help="Optional runner prefix (e.g. 'qemu-aarch64 -L /usr/aarch64-linux-gnu')")
    cli_args = parser.parse_args()

    TEST_BIN = cli_args.bin if cli_args.bin.is_absolute() else (ROOT / cli_args.bin)
    RUNNER = shlex.split(cli_args.runner) if cli_args.runner else []

    if not TEST_BIN.exists():
        print(f"Missing {TEST_BIN}. Build with gprbuild -P smtp_tests.gpr", file=sys.stderr)
        return 1

    print("[1/10] Running unit tests...")
    out = run_client("--unit")
    print("  ", out.strip())

    with tempfile.TemporaryDirectory() as td:
        tmp = Path(td)
        ca_crt, srv_crt, srv_key, wrong_ca = generate_certs(tmp)

        attach_file = tmp / "hello.bin"
        attach_bytes = b"Binary\x00Attachment\xffContent!"
        attach_file.write_bytes(attach_bytes)

        msg_file = tmp / "body.txt"
        msg_file.write_text("Body from Message_File!\nSecond line.\n", encoding="utf-8")

        # 2. Plain SMTP + BCC + Dot-stuffing
        print("[2/10] Testing Plain SMTP + BCC + Dot-stuffing...")
        srv = MockSMTPServer()
        srv.start()
        try:
            run_client("plain_bcc_dot", "localhost", str(srv.port))
        finally:
            srv.stop()
        assert len(srv.sessions) == 1
        s = srv.sessions[0]
        assert s["mail_from"] == "<sender@example.com>"
        assert s["rcpt_to"] == ["<alice@example.com>", "<bob@example.com>", "<bcc@example.com>"]
        assert "bcc@example.com" not in s["raw_data"]
        assert "\r\n.dotline\r\n..twodots\r\n.\r\nLast line" in s["raw_data"], s["raw_data"]

        # 3. STARTTLS (TLS 1.3) + AUTH PLAIN
        print("[3/10] Testing STARTTLS (TLS 1.3) + AUTH PLAIN...")
        ctx13 = make_ssl_context(srv_crt, srv_key, ssl.TLSVersion.TLSv1_3, ssl.TLSVersion.TLSv1_3)
        srv = MockSMTPServer(ssl_ctx=ctx13, advertise_starttls=True, expected_auth=("PLAIN", "testuser", "s3cr3t!"))
        srv.start()
        try:
            run_client("starttls_plain", "localhost", str(srv.port), str(ca_crt))
        finally:
            srv.stop()
        s = srv.sessions[0]
        assert s["tls_version"] == "TLSv1.3", s
        assert s["ehlo_count"] == 2, f"Expected EHLO before and after STARTTLS, got {s}"
        assert s["auth_mech"] == "PLAIN" and s["auth_user"] == "testuser" and s["auth_pass"] == "s3cr3t!"
        assert "Encrypted via SPARKTLS!" in s["raw_data"]

        # 4. STARTTLS (TLS 1.2) + AUTH LOGIN
        print("[4/10] Testing STARTTLS (TLS 1.2) + AUTH LOGIN...")
        ctx12 = make_ssl_context(srv_crt, srv_key, ssl.TLSVersion.TLSv1_2, ssl.TLSVersion.TLSv1_2)
        srv = MockSMTPServer(ssl_ctx=ctx12, advertise_starttls=True, expected_auth=("LOGIN", "loginuser", "loginpass!"))
        srv.start()
        try:
            run_client("starttls_login", "localhost", str(srv.port), str(ca_crt))
        finally:
            srv.stop()
        s = srv.sessions[0]
        assert s["tls_version"] == "TLSv1.2", s
        assert s["ehlo_count"] == 2
        assert s["auth_mech"] == "LOGIN" and s["auth_user"] == "loginuser" and s["auth_pass"] == "loginpass!"

        # 5. Implicit TLS (SMTPS) + File & Base64_Data attachments
        print("[5/10] Testing implicit TLS (SMTPS, TLS 1.3) + MIME attachments...")
        srv = MockSMTPServer(ssl_ctx=ctx13, implicit_tls=True)
        srv.start()
        try:
            run_client("tls_attachments", "localhost", str(srv.port), str(ca_crt), str(attach_file))
        finally:
            srv.stop()
        s = srv.sessions[0]
        assert s["tls_version"] == "TLSv1.3", s
        parsed = email.message_from_string(s["raw_data"])
        assert parsed.is_multipart()
        parts = parsed.get_payload()
        assert len(parts) == 3, f"Expected 3 MIME parts, got {len(parts)}"
        assert parts[1].get_filename() == "hello.bin"
        assert parts[1].get_payload(decode=True) == attach_bytes
        assert parts[2].get_filename() == "inline.txt"
        assert parts[2].get_payload(decode=True) == b"Inline-Data-123"

        # 6. Message_File & Raw Source overloads over STARTTLS
        print("[6/10] Testing Message_File and Raw Source overloads...")
        srv = MockSMTPServer(ssl_ctx=ctx13, advertise_starttls=True)
        srv.start()
        try:
            run_client("source_and_file", "localhost", str(srv.port), str(ca_crt), str(msg_file))
        finally:
            srv.stop()
        assert len(srv.sessions) == 2
        assert "Body from Message_File!" in srv.sessions[0]["raw_data"]
        assert "Pre-composed body." in srv.sessions[1]["raw_data"]

        # 7. Partial recipient handling (To_All => True vs False)
        print("[7/10] Testing To_All => True / False recipient handling...")
        srv = MockSMTPServer()
        srv.start()
        try:
            run_client("partial_rcpt", "127.0.0.1", str(srv.port))
        finally:
            srv.stop()
        assert len(srv.sessions) == 2
        assert srv.sessions[0]["raw_data"] is None
        assert srv.sessions[1]["rcpt_to"] == ["<alice@example.com>"]
        assert "Partial delivery OK" in srv.sessions[1]["raw_data"]

        # 8. Certificate verification rejection & Verify_Certificate => False
        print("[8/10] Testing untrusted CA rejection and Verify_Certificate => False...")
        srv = MockSMTPServer(ssl_ctx=ctx13, implicit_tls=True)
        srv.start()
        try:
            run_client("untrusted_reject", "localhost", str(srv.port), str(wrong_ca))
            run_client("untrusted_insecure", "localhost", str(srv.port))
        finally:
            srv.stop()
        assert srv.sessions[-1]["raw_data"] is not None

        # 9. Auth policy (reject plaintext without opt-in, accept opt-in, EHLO AUTH check)
        print("[9/10] Testing AUTH plaintext policy and EHLO AUTH capability checks...")
        srv = MockSMTPServer(ssl_ctx=ctx13, advertise_starttls=True,
                             expected_auth=("PLAIN", "testuser", "s3cr3t!"),
                             auth_mechs=("LOGIN",))
        srv.start()
        try:
            run_client("auth_reject_plaintext", "localhost", str(srv.port))
            assert len(srv.sessions) == 0, "Plaintext AUTH must abort before TCP connect"
            run_client("auth_missing_cap", "localhost", str(srv.port), str(ca_crt))
            assert srv.sessions[-1]["auth_mech"] is None, "Must not send AUTH PLAIN if server lacks PLAIN"
        finally:
            srv.stop()

        srv = MockSMTPServer(expected_auth=("PLAIN", "testuser", "s3cr3t!"))
        srv.start()
        try:
            run_client("auth_allow_plaintext", "localhost", str(srv.port))
        finally:
            srv.stop()
        assert srv.sessions[-1]["auth_mech"] == "PLAIN" and srv.sessions[-1]["raw_data"] is not None

        # 10. Non-ASCII RFC 2047/2231, Quoted-Printable 998-byte wrap, and RCPT deduplication
        print("[10/10] Testing RFC 2047/2231 UTF-8, QP line wrapping, and RCPT deduplication...")
        srv = MockSMTPServer()
        srv.start()
        try:
            run_client("utf8_wrap_dedup", "localhost", str(srv.port))
        finally:
            srv.stop()
        s = srv.sessions[0]
        assert s["rcpt_to"] == ["<alice@example.com>", "<bob@example.org>", "<bcc@example.net>"], s["rcpt_to"]
        for wire_line in s["raw_data"].split("\r\n"):
            assert len(wire_line.encode("utf-8")) <= 998, f"Line exceeded 998 bytes: {len(wire_line)}"

        parsed = email.message_from_string(s["raw_data"], policy=policy.default)
        assert str(parsed["Subject"]) == "Prüfung: Umlaute äöüß und langes Betreff-Encoding über 45 Bytes", parsed["Subject"]
        assert "Jörg Grüße" in str(parsed["From"]), parsed["From"]
        assert "alice@example.com" in parsed["To"] and "alice@Example.COM" in parsed["To"]
        assert "bcc@example.net" not in parsed["To"] and "bcc@example.net" not in (parsed["Cc"] or "")

        parts = parsed.get_payload()
        assert len(parts) == 2
        assert parts[0]["Content-Transfer-Encoding"].lower() == "quoted-printable"
        expected_body = "Grüße mit Umlauten äöüß = 100% und langer Zeile:\r\n" + ("x" * 1200)
        assert parts[0].get_payload(decode=True).decode("utf-8") == expected_body
        att_fname = parts[1].get_filename()
        assert att_fname == 'Übersicht "2026".txt', repr(att_fname)
        assert parts[1].get_payload(decode=True) == b"test-data"

    print("All SMTP + SPARKTLS unit and integration tests passed!")
    return 0


if __name__ == "__main__":
    sys.exit(main())
