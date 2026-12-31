# -*- coding: utf-8 -*-
"""Интеграционные тесты учебного FTP-сервера с шифрованием (задание 6)."""

from __future__ import annotations

import socket
import tempfile
import threading
import unittest
from pathlib import Path

from crypto import seal
from ftp_client import FTPClient, FTPCommandError
from ftp_common import FTP_DATA_MAX_FRAME, transfer_key
from ftp_server import SecureFTPServer
from protocol import (
    FTP_CONTROL_AAD,
    JsonConnection,
    SecureConnection,
    ftp_stor_aad,
    perform_ephemeral_client_handshake,
)
from tests.helpers import RunningServer, wait_until


class SecureFTPServerTests(unittest.TestCase):
    def _start(self, root: Path, **kwargs):
        logs: list[str] = []
        server = SecureFTPServer(
            "127.0.0.1",
            0,
            root,
            username="student",
            password="secret",
            handshake_timeout=2.0,
            idle_timeout=2.0,
            data_timeout=1.0,
            logger=logs.append,
            **kwargs,
        )
        return server, logs, RunningServer(server)

    def test_login_list_upload_download_delete(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            root.mkdir()
            (root / "readme.txt").write_text("Привет из песочницы", encoding="utf-8")
            (root / "sub").mkdir()
            (root / "sub" / "nested.txt").write_bytes(b"nested")
            server, logs, runner = self._start(root)
            with runner:
                client = FTPClient("127.0.0.1", server.port, timeout=3.0)
                with client:
                    client.login("student", "secret")
                    self.assertEqual(client.pwd(), "/")
                    top = client.list(".")
                    self.assertEqual([item["name"] for item in top], ["readme.txt", "sub"])
                    readme = next(item for item in top if item["name"] == "readme.txt")
                    self.assertFalse(readme["is_dir"])
                    self.assertEqual(readme["size"], len("Привет из песочницы".encode("utf-8")))
                    nested = client.list("sub")
                    self.assertEqual(nested[0]["path"], "sub/nested.txt")
                    self.assertEqual(client.list("/"), top)

                    payload = bytes(range(256)) * 100
                    self.assertEqual(client.store("hello.bin", payload), len(payload))
                    self.assertEqual((root / "hello.bin").read_bytes(), payload)
                    self.assertEqual(client.retrieve("hello.bin"), payload)
                    self.assertEqual(client.retrieve("/hello.bin"), payload)

                    self.assertEqual(client.store("sub/new.txt", "новый файл".encode("utf-8")), len("новый файл".encode("utf-8")))
                    self.assertEqual((root / "sub" / "new.txt").read_text(encoding="utf-8"), "новый файл")

                    client.delete("hello.bin")
                    self.assertFalse((root / "hello.bin").exists())
                    with self.assertRaises(FTPCommandError) as caught:
                        client.retrieve("hello.bin")
                    self.assertEqual(caught.exception.code, 550)
            self.assertTrue(wait_until(lambda: any("завершён" in line or "закрыто" in line for line in logs)))
            self.assertFalse(any("Traceback" in line for line in logs))

    def test_wrong_password_and_commands_before_login(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            root.mkdir()
            server, _logs, runner = self._start(root)
            with runner:
                with FTPClient("127.0.0.1", server.port, timeout=3.0) as client:
                    before = client._command("PWD")
                    self.assertEqual(before["code"], 530)
                    with self.assertRaises(FTPCommandError) as caught:
                        client.login("student", "wrong")
                    self.assertEqual(caught.exception.code, 530)
                    with self.assertRaises(FTPCommandError):
                        client.login("other", "secret")
                    client.login("student", "secret")
                    self.assertEqual(client._command("NOOP")["code"], 200)
                    self.assertEqual(client._command("MKD", "x")["code"], 502)
                    self.assertEqual(client._command("PWD")["code"], 257)

    def test_path_traversal_and_sandbox(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            root = base / "root"
            root.mkdir()
            (root / "readme.txt").write_bytes(b"inside")
            (root / "sub").mkdir()
            outside = base / "secret.txt"
            outside.write_bytes(b"outside-secret")
            server, _logs, runner = self._start(root)
            with runner:
                with FTPClient("127.0.0.1", server.port, timeout=3.0) as client:
                    client.login("student", "secret")
                    self.assertEqual(client.retrieve("readme.txt"), b"inside")
                    self.assertEqual(client.retrieve("/readme.txt"), b"inside")
                    for bad in ("../secret.txt", "/../secret.txt", "sub/../../secret.txt", "..\\secret.txt"):
                        with self.assertRaises(FTPCommandError, msg=bad) as caught:
                            client.retrieve(bad)
                        self.assertEqual(caught.exception.code, 550)
                    with self.assertRaises(FTPCommandError) as caught:
                        client.store("../evil.txt", b"evil")
                    self.assertEqual(caught.exception.code, 550)
                    with self.assertRaises(FTPCommandError) as caught:
                        client.store("missing/child.txt", b"x")
                    self.assertEqual(caught.exception.code, 550)
                    with self.assertRaises(FTPCommandError) as caught:
                        client.list("..")
                    self.assertEqual(caught.exception.code, 550)
                    self.assertFalse((base / "evil.txt").exists())
                    self.assertEqual(outside.read_bytes(), b"outside-secret")
                    # Виртуальный абсолютный путь /abs.txt остаётся внутри песочницы.
                    client.store("/abs.txt", b"abs")
                    self.assertEqual((root / "abs.txt").read_bytes(), b"abs")
                    with self.assertRaises(FTPCommandError) as caught:
                        client.store("sub", b"cannot replace dir")
                    self.assertEqual(caught.exception.code, 550)

    def test_multiple_clients_concurrently(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            root.mkdir()
            server, _logs, runner = self._start(root)
            barrier = threading.Barrier(2)
            errors: list[BaseException] = []
            results: dict[str, bytes] = {}
            lock = threading.Lock()

            def worker(name: str) -> None:
                payload = (name.encode("utf-8") + b"-data-") * 200
                try:
                    with FTPClient("127.0.0.1", server.port, timeout=5.0) as client:
                        client.login("student", "secret")
                        barrier.wait(timeout=3.0)
                        client.store(f"{name}.bin", payload)
                        downloaded = client.retrieve(f"{name}.bin")
                        with lock:
                            results[name] = downloaded
                        barrier.wait(timeout=3.0)
                except BaseException as error:  # noqa: BLE001
                    with lock:
                        errors.append(error)

            with runner:
                threads = [threading.Thread(target=worker, args=(name,), daemon=True) for name in ("first", "second")]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join(timeout=8.0)
                self.assertFalse(any(thread.is_alive() for thread in threads))
                self.assertFalse(errors, errors)
                self.assertEqual(results["first"], b"first-data-" * 200)
                self.assertEqual(results["second"], b"second-data-" * 200)
                self.assertEqual((root / "first.bin").read_bytes(), results["first"])
                self.assertEqual((root / "second.bin").read_bytes(), results["second"])

    def test_tampered_data_is_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            root.mkdir()
            server, logs, runner = self._start(root)
            with runner:
                sock = socket.create_connection(("127.0.0.1", server.port), timeout=3.0)
                sock.settimeout(3.0)
                try:
                    json_conn = JsonConnection(sock)
                    greeting = json_conn.recv()
                    self.assertEqual(greeting["code"], 220)
                    master = perform_ephemeral_client_handshake(json_conn)
                    secure = SecureConnection(json_conn, master, FTP_CONTROL_AAD)
                    for name, arg, expected in (("USER", "student", 331), ("PASS", "secret", 230)):
                        secure.send({"type": "command", "name": name, "args": [arg]})
                        self.assertEqual(secure.recv()["code"], expected)
                    secure.send({"type": "command", "name": "STOR", "args": ["bad.txt"]})
                    opened = secure.recv()
                    self.assertEqual(opened["code"], 150)
                    data_sock = socket.create_connection((opened["host"], opened["port"]), timeout=3.0)
                    data_sock.settimeout(3.0)
                    data_json = JsonConnection(data_sock, max_frame=FTP_DATA_MAX_FRAME)
                    key = transfer_key(master, opened["token"], "STOR", opened["path"])
                    envelope = seal(key, b"payload", aad=ftp_stor_aad(opened["path"]))
                    tag = bytearray.fromhex(envelope["tag"])
                    tag[0] ^= 0x01
                    envelope["tag"] = tag.hex()
                    data_json.send(envelope)
                    data_json.close()
                    final = secure.recv()
                    self.assertEqual(final["code"], 426)
                    self.assertFalse((root / "bad.txt").exists())
                    secure.send({"type": "command", "name": "QUIT", "args": []})
                    self.assertEqual(secure.recv()["code"], 221)
                finally:
                    sock.close()
                self.assertTrue(wait_until(lambda: any("приём файла прерван" in line for line in logs)))

    def test_server_rejects_oversized_file_declared_by_client(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / "root"
            root.mkdir()
            server, _logs, runner = self._start(root, max_file_size=32)
            with runner:
                with FTPClient("127.0.0.1", server.port, timeout=3.0) as client:
                    client.login("student", "secret")
                    with self.assertRaises(FTPCommandError) as caught:
                        client.store("big.bin", b"x" * 64)
                    self.assertEqual(caught.exception.code, 552)
                    self.assertFalse((root / "big.bin").exists())
                    self.assertEqual(client.store("small.bin", b"x" * 32), 32)


if __name__ == "__main__":
    unittest.main()
