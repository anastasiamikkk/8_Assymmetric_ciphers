# -*- coding: utf-8 -*-
"""Тесты кадрирования, защищённых кадров и рукопожатий Диффи-Хеллмана."""

from __future__ import annotations

import socket
import threading
import unittest
from typing import Any, Callable

from crypto import AuthenticationError
from dh import CertificateRejected, DHKeyPair
from protocol import (
    ConnectionClosed,
    HandshakeRejected,
    JsonConnection,
    LineConnection,
    ProtocolError,
    SecureConnection,
    perform_client_handshake,
    perform_ephemeral_client_handshake,
    perform_ephemeral_server_handshake,
    perform_server_handshake,
)


def _pair() -> tuple[socket.socket, socket.socket]:
    left, right = socket.socketpair()
    left.settimeout(3.0)
    right.settimeout(3.0)
    return left, right


def _run_in_thread(function: Callable[[], Any]) -> tuple[threading.Thread, dict[str, Any]]:
    box: dict[str, Any] = {}

    def target() -> None:
        try:
            box["result"] = function()
        except BaseException as error:  # noqa: BLE001 - результат проверяется в тесте
            box["error"] = error

    thread = threading.Thread(target=target, daemon=True)
    thread.start()
    return thread, box


class FramingTests(unittest.TestCase):
    def test_line_connection_roundtrip_and_unicode(self) -> None:
        left, right = _pair()
        sender = LineConnection(left)
        receiver = LineConnection(right)
        try:
            sender.send_line("first")
            sender.send_line("вторая строка")
            sender.send_line("")
            self.assertEqual(receiver.recv_line(), "first")
            self.assertEqual(receiver.recv_line(), "вторая строка")
            self.assertEqual(receiver.recv_line(), "")
        finally:
            sender.close()
            receiver.close()

    def test_line_connection_errors(self) -> None:
        left, right = _pair()
        sender = LineConnection(left)
        receiver = LineConnection(right)
        try:
            with self.assertRaises(ValueError):
                sender.send_line("bad\nline")
            sender.send_line("ok")
            self.assertEqual(receiver.recv_line(), "ok")
        finally:
            sender.close()
            receiver.close()
        left, right = _pair()
        receiver = LineConnection(left)
        right.close()
        try:
            with self.assertRaises(ConnectionClosed):
                receiver.recv_line()
        finally:
            receiver.close()

    def test_json_connection_roundtrip_and_errors(self) -> None:
        left, right = _pair()
        sender = JsonConnection(left)
        receiver = JsonConnection(right)
        try:
            sender.send({"type": "message", "text": "Привет", "n": 42})
            self.assertEqual(receiver.recv(), {"type": "message", "text": "Привет", "n": 42})
            with self.assertRaises(ValueError):
                sender.send(["not", "dict"])  # type: ignore[arg-type]
            raw = LineConnection(left)
            raw.send_line("not json")
            with self.assertRaises(ProtocolError):
                receiver.recv()
            raw.send_line("[1, 2]")
            with self.assertRaises(ProtocolError):
                receiver.recv()
        finally:
            sender.close()
            receiver.close()

    def test_json_connection_frame_limit(self) -> None:
        left, right = _pair()
        sender = JsonConnection(left, max_frame=40)
        receiver = JsonConnection(right, max_frame=40)
        try:
            with self.assertRaises(ProtocolError):
                sender.send({"text": "x" * 100})
            sender.send({"ok": 1})
            self.assertEqual(receiver.recv(), {"ok": 1})
        finally:
            sender.close()
            receiver.close()


class SecureConnectionTests(unittest.TestCase):
    def test_roundtrip_and_counter(self) -> None:
        left, right = _pair()
        key = bytes(range(32))
        first = SecureConnection(JsonConnection(left), key, b"test|")
        second = SecureConnection(JsonConnection(right), key, b"test|")
        try:
            for index in range(5):
                first.send({"n": index, "text": "Привет"})
                self.assertEqual(second.recv(), {"n": index, "text": "Привет"})
            self.assertEqual(first.send_counter, 5)
            self.assertEqual(second.recv_counter, 5)
        finally:
            first.close()
            second.close()

    def test_tampering_replay_and_reordering_rejected(self) -> None:
        left, right = _pair()
        key = bytes(range(32))
        sender = SecureConnection(JsonConnection(left), key, b"aad|")
        raw_receiver = JsonConnection(right)
        try:
            sender.send({"n": 0})
            frame = raw_receiver.recv()
            tampered = dict(frame)
            tag = bytearray.fromhex(tampered["tag"])
            tag[0] ^= 0x01
            tampered["tag"] = tag.hex()
            raw_receiver.send(tampered)
            with self.assertRaises(AuthenticationError):
                sender.recv()
        finally:
            sender.close()
            raw_receiver.close()

        left, right = _pair()
        sender = SecureConnection(JsonConnection(left), key, b"aad|")
        raw_receiver = JsonConnection(right)
        try:
            sender.send({"n": 0})
            sender.send({"n": 1})
            first_frame = raw_receiver.recv()
            second_frame = raw_receiver.recv()
            raw_receiver.send(first_frame)
            self.assertEqual(sender.recv(), {"n": 0})
            raw_receiver.send(first_frame)  # повтор кадра с неверным счётчиком
            with self.assertRaises(AuthenticationError):
                sender.recv()
        finally:
            sender.close()
            raw_receiver.close()

        left, right = _pair()
        sender = SecureConnection(JsonConnection(left), key, b"aad|")
        raw_receiver = JsonConnection(right)
        try:
            sender.send({"n": 0})
            sender.send({"n": 1})
            first_frame = raw_receiver.recv()
            second_frame = raw_receiver.recv()
            raw_receiver.send(second_frame)  # перестановка кадров
            with self.assertRaises(AuthenticationError):
                sender.recv()
        finally:
            sender.close()
            raw_receiver.close()

    def test_short_key_rejected(self) -> None:
        left, right = _pair()
        try:
            with self.assertRaises(ValueError):
                SecureConnection(JsonConnection(left), b"short")
        finally:
            left.close()
            right.close()


class HandshakeTests(unittest.TestCase):
    def test_static_handshake_success_and_pinning(self) -> None:
        server_key = DHKeyPair.generate("server")
        client_key = DHKeyPair.generate("alice")
        allow = {client_key.fingerprint: "alice"}
        server_sock, client_sock = _pair()

        def server() -> Any:
            conn = JsonConnection(server_sock)
            try:
                return perform_server_handshake(conn, server_key, allow)
            finally:
                conn.close()

        thread, box = _run_in_thread(server)
        client_conn = JsonConnection(client_sock)
        try:
            client_result = perform_client_handshake(client_conn, client_key, server_key.fingerprint)
        finally:
            client_conn.close()
        thread.join(timeout=3.0)
        self.assertFalse(thread.is_alive())
        self.assertNotIn("error", box)
        server_result = box["result"]
        self.assertEqual(client_result.peer_name, "server")
        self.assertEqual(server_result.peer_name, "alice")
        self.assertEqual(client_result.master_key, server_result.master_key)
        self.assertEqual(client_result.shared_secret, server_result.shared_secret)
        self.assertEqual(client_result.server_fingerprint, server_key.fingerprint)
        self.assertEqual(server_result.client_fingerprint, client_key.fingerprint)

    def test_static_handshake_rejects_unknown_client(self) -> None:
        server_key = DHKeyPair.generate("server")
        client_key = DHKeyPair.generate("alice")
        other = DHKeyPair.generate("bob")
        server_sock, client_sock = _pair()

        def server() -> Any:
            conn = JsonConnection(server_sock)
            try:
                return perform_server_handshake(conn, server_key, {other.fingerprint: "bob"})
            finally:
                conn.close()

        thread, box = _run_in_thread(server)
        client_conn = JsonConnection(client_sock)
        try:
            with self.assertRaises(HandshakeRejected):
                perform_client_handshake(client_conn, client_key)
        finally:
            client_conn.close()
        thread.join(timeout=3.0)
        self.assertNotIn("result", box)
        self.assertIsInstance(box.get("error"), CertificateRejected)

    def test_static_handshake_rejects_wrong_pinned_server(self) -> None:
        server_key = DHKeyPair.generate("server")
        client_key = DHKeyPair.generate("alice")
        server_sock, client_sock = _pair()

        def server() -> Any:
            conn = JsonConnection(server_sock)
            try:
                return perform_server_handshake(conn, server_key, None)
            finally:
                conn.close()

        thread, box = _run_in_thread(server)
        client_conn = JsonConnection(client_sock)
        try:
            with self.assertRaises(HandshakeRejected):
                perform_client_handshake(client_conn, client_key, "0" * 64)
        finally:
            client_conn.close()
        thread.join(timeout=3.0)
        self.assertIn("result", box)  # сервер завершил свою часть, клиент отклонил сертификат
        self.assertNotIn("error", box)

    def test_ephemeral_handshake(self) -> None:
        server_sock, client_sock = _pair()

        def server() -> Any:
            conn = JsonConnection(server_sock)
            try:
                return perform_ephemeral_server_handshake(conn)
            finally:
                conn.close()

        thread, box = _run_in_thread(server)
        client_conn = JsonConnection(client_sock)
        try:
            client_key = perform_ephemeral_client_handshake(client_conn)
        finally:
            client_conn.close()
        thread.join(timeout=3.0)
        self.assertNotIn("error", box)
        self.assertEqual(client_key, box["result"])
        self.assertGreaterEqual(len(client_key), 32)

        # Второе рукопожатие должно дать другой ключ (новые эфемерные секреты).
        server_sock, client_sock = _pair()
        thread, box = _run_in_thread(server)
        client_conn = JsonConnection(client_sock)
        try:
            second_key = perform_ephemeral_client_handshake(client_conn)
        finally:
            client_conn.close()
        thread.join(timeout=3.0)
        self.assertNotIn("error", box)
        self.assertNotEqual(client_key, second_key)

    def test_ephemeral_handshake_rejects_wrong_parameters(self) -> None:
        server_sock, client_sock = _pair()

        def server() -> Any:
            conn = JsonConnection(server_sock)
            try:
                return perform_ephemeral_server_handshake(conn, p=1009, g=11)
            finally:
                conn.close()

        thread, box = _run_in_thread(server)
        client_conn = JsonConnection(client_sock)
        try:
            with self.assertRaises(HandshakeRejected):
                perform_ephemeral_client_handshake(client_conn, p=1009, g=13)
        finally:
            client_conn.close()
        thread.join(timeout=3.0)
        self.assertIsInstance(box.get("error"), ValueError)


if __name__ == "__main__":
    unittest.main()
