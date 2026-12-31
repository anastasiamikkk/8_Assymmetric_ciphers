# -*- coding: utf-8 -*-
"""Интеграционные тесты защищённого чата: allowlist, пул портов, несколько клиентов."""

from __future__ import annotations

import tempfile
import threading
import unittest
from pathlib import Path

from client import SecureChatClient
from dh import DHKeyPair, load_allowlist
from protocol import HandshakeRejected
from server import SecureChatServer
from tests.helpers import RunningServer, free_ports, wait_until


class SecureChatServerTests(unittest.TestCase):
    def _start(
        self,
        tmp: str,
        allowlist: dict[str, str] | None,
        data_ports: list[int],
        **kwargs,
    ) -> tuple[SecureChatServer, list[str], DHKeyPair, RunningServer]:
        server_key = DHKeyPair.generate("server")
        logs: list[str] = []
        server = SecureChatServer(
            "127.0.0.1",
            0,
            data_ports,
            server_key,
            allowlist,
            port_wait_timeout=kwargs.pop("port_wait_timeout", 0.5),
            data_accept_timeout=kwargs.pop("data_accept_timeout", 2.0),
            session_timeout=kwargs.pop("session_timeout", 3.0),
            handshake_timeout=kwargs.pop("handshake_timeout", 2.0),
            logger=logs.append,
            **kwargs,
        )
        return server, logs, server_key, RunningServer(server)

    def test_allowed_client_exchange_and_pinned_server(self) -> None:
        alice = DHKeyPair.generate("alice")
        ports = free_ports(2)
        with tempfile.TemporaryDirectory() as tmp:
            server_cert = Path(tmp) / "server_public.json"
            allowlist = {alice.fingerprint: "alice"}
            server, logs, server_key, runner = self._start(tmp, allowlist, ports)
            server_key.certificate().save(server_cert)
            with runner:
                self.assertNotIn(server.control_port, ports)
                client = SecureChatClient(
                    "127.0.0.1",
                    server.control_port,
                    alice,
                    server_public=server_cert,
                    timeout=3.0,
                )
                with client:
                    self.assertIsNotNone(client.result)
                    self.assertEqual(client.result.peer_name, "server")
                    self.assertEqual(client.result.shared_secret, alice.shared_secret(server_key.public))
                    self.assertEqual(client.result.shared_secret, server_key.shared_secret(alice.public))
                    self.assertIn(client.data_port, ports)
                    self.assertEqual(client.exchange("Привет"), "Эхо: Привет")
                    self.assertEqual(client.exchange("второе сообщение"), "Эхо: второе сообщение")
                self.assertTrue(wait_until(lambda: server.pool.available == len(ports)))
                self.assertEqual(server.pool.active_count, 0)
            self.assertTrue(any("возвращён в пул" in line for line in logs))
            self.assertTrue(any("ключ сессии выведен" in line for line in logs))

    def test_unknown_client_is_rejected_and_server_keeps_working(self) -> None:
        alice = DHKeyPair.generate("alice")
        bob = DHKeyPair.generate("bob")
        ports = free_ports(1)
        with tempfile.TemporaryDirectory() as tmp:
            allowlist = {bob.fingerprint: "bob"}
            server, logs, _server_key, runner = self._start(tmp, allowlist, ports)
            with runner:
                rejected = SecureChatClient("127.0.0.1", server.control_port, alice, timeout=3.0)
                with self.assertRaises(HandshakeRejected):
                    rejected.connect()
                self.assertTrue(wait_until(lambda: any("сертификат отклонён" in line for line in logs)))
                self.assertEqual(server.pool.available, len(ports))
                with SecureChatClient("127.0.0.1", server.control_port, bob, timeout=3.0) as client:
                    self.assertEqual(client.exchange("я Боб"), "Эхо: я Боб")
                self.assertTrue(wait_until(lambda: server.pool.available == len(ports)))

    def test_multiple_clients_share_port_pool(self) -> None:
        clients = [DHKeyPair.generate(name) for name in ("alice", "bob", "carol")]
        allowlist = {key.fingerprint: key.name for key in clients}
        ports = free_ports(3)
        with tempfile.TemporaryDirectory() as tmp:
            server, _logs, _server_key, runner = self._start(tmp, allowlist, ports)
            barrier = threading.Barrier(len(clients))
            replies: dict[str, list[str]] = {}
            used_ports: list[int] = []
            errors: list[BaseException] = []
            lock = threading.Lock()

            def worker(key: DHKeyPair) -> None:
                try:
                    client = SecureChatClient("127.0.0.1", server.control_port, key, timeout=5.0)
                    with client:
                        with lock:
                            used_ports.append(int(client.data_port))
                        barrier.wait(timeout=3.0)
                        answers = [client.exchange(f"сообщение от {key.name}"), client.exchange("ещё одно")]
                        with lock:
                            replies[key.name] = answers
                        barrier.wait(timeout=3.0)
                except BaseException as error:  # noqa: BLE001
                    with lock:
                        errors.append(error)

            with runner:
                threads = [threading.Thread(target=worker, args=(key,), daemon=True) for key in clients]
                for thread in threads:
                    thread.start()
                for thread in threads:
                    thread.join(timeout=8.0)
                self.assertFalse(any(thread.is_alive() for thread in threads))
                self.assertFalse(errors, errors)
                self.assertEqual(sorted(used_ports), sorted(ports))
                for key in clients:
                    self.assertEqual(replies[key.name], [f"Эхо: сообщение от {key.name}", "Эхо: ещё одно"])
                self.assertTrue(wait_until(lambda: server.pool.available == len(ports)))
                self.assertEqual(server.pool.active_count, 0)

    def test_no_free_port_reported_and_recovered(self) -> None:
        alice = DHKeyPair.generate("alice")
        ports = free_ports(1)
        with tempfile.TemporaryDirectory() as tmp:
            server, logs, _server_key, runner = self._start(tmp, None, ports, port_wait_timeout=0.05)
            with runner:
                with SecureChatClient("127.0.0.1", server.control_port, alice, timeout=3.0) as first:
                    with self.assertRaises(ValueError) as caught:
                        SecureChatClient("127.0.0.1", server.control_port, alice, timeout=3.0).connect()
                    self.assertIn("нет свободных портов", str(caught.exception))
                    self.assertEqual(first.exchange("сеанс жив"), "Эхо: сеанс жив")
                self.assertTrue(wait_until(lambda: server.pool.available == 1))
                self.assertTrue(wait_until(lambda: any("нет свободного порта" in line for line in logs)))
                with SecureChatClient("127.0.0.1", server.control_port, alice, timeout=3.0) as third:
                    self.assertEqual(third.exchange("после освобождения"), "Эхо: после освобождения")
                self.assertTrue(wait_until(lambda: server.pool.available == 1))

    def test_wrong_pinned_server_rejected_and_port_returned(self) -> None:
        alice = DHKeyPair.generate("alice")
        wrong_server = DHKeyPair.generate("wrong-server")
        ports = free_ports(1)
        with tempfile.TemporaryDirectory() as tmp:
            wrong_cert = Path(tmp) / "wrong_public.json"
            wrong_server.certificate().save(wrong_cert)
            server, logs, _server_key, runner = self._start(tmp, None, ports, data_accept_timeout=0.15)
            with runner:
                client = SecureChatClient(
                    "127.0.0.1",
                    server.control_port,
                    alice,
                    server_public=wrong_cert,
                    timeout=3.0,
                )
                with self.assertRaises(HandshakeRejected):
                    client.connect()
                self.assertTrue(wait_until(lambda: server.pool.available == 1, timeout=3.0))
                self.assertEqual(server.pool.active_count, 0)
                self.assertTrue(any("ошибка рукопожатия" in line or "не подключился" in line for line in logs))


if __name__ == "__main__":
    unittest.main()
