# -*- coding: utf-8 -*-
"""Сквозные тесты командной строки client.py и ftp_client.py (в отдельных вызовах main)."""

from __future__ import annotations

import contextlib
import io
import tempfile
import unittest
from pathlib import Path

import client
import ftp_client
from dh import DHKeyPair, load_allowlist
from ftp_server import SecureFTPServer
from server import SecureChatServer
from tests.helpers import RunningServer, free_ports, wait_until


def call(main_func, argv: list[str]) -> tuple[int, str, str]:
    out = io.StringIO()
    err = io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main_func(argv)
    return code, out.getvalue(), err.getvalue()


class ClientCliTests(unittest.TestCase):
    def test_keygen_show_trust_asym_roundtrip(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            alice_key = base / "alice_key.json"
            alice_pub = base / "alice_public.json"
            bob_key = base / "bob_key.json"
            bob_pub = base / "bob_public.json"
            allowlist = base / "allowlist.json"
            envelope = base / "message.json"
            plain = base / "plain.txt"

            code, out, err = call(
                client.main,
                ["keygen", "--name", "alice", "--key-file", str(alice_key), "--public-file", str(alice_pub)],
            )
            self.assertEqual(code, 0, err)
            self.assertIn("Ключевая пара создана", out)
            code, _out, err = call(
                client.main,
                ["keygen", "--name", "alice", "--key-file", str(alice_key), "--public-file", str(alice_pub)],
            )
            self.assertEqual(code, 2)
            self.assertIn("уже существует", err)
            code, _out, _err = call(
                client.main,
                ["keygen", "--name", "alice", "--key-file", str(alice_key), "--public-file", str(alice_pub), "--force"],
            )
            self.assertEqual(code, 0)
            code, _out, _err = call(
                client.main,
                ["keygen", "--name", "bob", "--key-file", str(bob_key), "--public-file", str(bob_pub)],
            )
            self.assertEqual(code, 0)

            code, out, _err = call(client.main, ["show", "--public-file", str(alice_pub)])
            self.assertEqual(code, 0)
            self.assertIn("Имя: alice", out)
            self.assertIn("Отпечаток: ", out)
            code, out, _err = call(
                client.main,
                ["trust", "--allowlist", str(allowlist), "--cert", str(alice_pub)],
            )
            self.assertEqual(code, 0)
            self.assertIn("добавлен в allowlist", out)
            self.assertEqual(len(load_allowlist(allowlist)), 1)

            code, out, err = call(
                client.main,
                ["asym-encrypt", "--public-file", str(bob_pub), "--text", "Секрет для Боба", "--output", str(envelope)],
            )
            self.assertEqual(code, 0, err)
            self.assertTrue(envelope.exists())
            code, out, err = call(
                client.main,
                ["asym-decrypt", "--key-file", str(bob_key), "--input", str(envelope), "--output", str(plain)],
            )
            self.assertEqual(code, 0, err)
            self.assertEqual(plain.read_text(encoding="utf-8"), "Секрет для Боба")
            code, _out, err = call(
                client.main,
                ["asym-decrypt", "--key-file", str(alice_key), "--input", str(envelope)],
            )
            self.assertEqual(code, 2)
            self.assertIn("другому получателю", err)

    def test_chat_cli_against_server(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            server_key = DHKeyPair.generate("server")
            alice = DHKeyPair.generate("alice")
            server_pub = base / "server_public.json"
            alice_key = base / "alice_key.json"
            alice_pub = base / "alice_public.json"
            server_key.certificate().save(server_pub)
            alice.save(alice_key)
            alice.certificate().save(alice_pub)
            ports = free_ports(1)
            logs: list[str] = []
            server = SecureChatServer(
                "127.0.0.1",
                0,
                ports,
                server_key,
                {alice.fingerprint: "alice"},
                data_accept_timeout=2.0,
                session_timeout=3.0,
                logger=logs.append,
            )
            with RunningServer(server):
                code, out, err = call(
                    client.main,
                    [
                        "chat", "--control-port", str(server.control_port),
                        "--key-file", str(alice_key), "--public-file", str(alice_pub),
                        "--server-public", str(server_pub), "--message", "Привет через CLI",
                    ],
                )
                self.assertEqual(code, 0, err)
                self.assertIn("Рукопожатие выполнено", out)
                self.assertIn("Выделен порт данных", out)
                self.assertIn("Сервер: Эхо: Привет через CLI", out)
                self.assertIn("Соединение закрыто", out)
                self.assertTrue(wait_until(lambda: server.pool.available == 1))

    def test_ftp_cli_commands(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "root"
            root.mkdir()
            (root / "readme.txt").write_text("inside", encoding="utf-8")
            upload = base / "upload.txt"
            upload.write_text("uploaded via CLI", encoding="utf-8")
            download = base / "download.txt"
            server = SecureFTPServer("127.0.0.1", 0, root, username="student", password="secret", data_timeout=2.0)
            with RunningServer(server):
                base_args = ["--port", str(server.port), "--user", "student", "--password", "secret"]
                code, out, err = call(ftp_client.main, base_args + ["list"])
                self.assertEqual(code, 0, err)
                self.assertIn("readme.txt", out)
                code, out, err = call(ftp_client.main, base_args + ["put", str(upload), "uploaded.txt"])
                self.assertEqual(code, 0, err)
                self.assertIn("Файл отправлен", out)
                self.assertTrue((root / "uploaded.txt").exists())
                code, out, err = call(
                    ftp_client.main, base_args + ["get", "uploaded.txt", "--output", str(download)]
                )
                self.assertEqual(code, 0, err)
                self.assertEqual(download.read_text(encoding="utf-8"), "uploaded via CLI")
                code, _out, err = call(ftp_client.main, base_args + ["get", "missing.txt"])
                self.assertEqual(code, 2)
                self.assertIn("FTP 550", err)
                code, out, err = call(ftp_client.main, base_args + ["delete", "uploaded.txt"])
                self.assertEqual(code, 0, err)
                self.assertFalse((root / "uploaded.txt").exists())


if __name__ == "__main__":
    unittest.main()
