#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Многоклиентский сервер асимметричного (DH + AEAD) защищённого обмена.

Реализованы основные задания 2 и дополнительные задания 1–5:
- долговременные ключи сервера хранятся в текстовых JSON-файлах и переиспользуются;
- на управляющем порту выполняется рукопожатие Диффи-Хеллмана и проверка сертификата
  клиента по allowlist (если он задан);
- сервер выдаёт клиенту свободный порт из пула (PortPool) и отправляет его номер
  первым зашифрованным сообщением;
- на выделенном порту клиент и сервер обмениваются зашифрованными сообщениями
  (эхо-ответы), после чего порт возвращается в пул.
"""

from __future__ import annotations

import argparse
import socket
import sys
import threading
from pathlib import Path
from typing import Callable, Sequence

from crypto import AuthenticationError
from dh import (
    CertificateRejected,
    DHKeyPair,
    load_allowlist,
    load_or_create_identity,
)
from port_pool import NoPortsAvailable, PortLease, PortPool, PortPoolClosed
from protocol import (
    CHAT_CONTROL_AAD,
    CHAT_DATA_AAD,
    ConnectionClosed,
    HandshakeError,
    JsonConnection,
    ProtocolError,
    SecureConnection,
    perform_server_handshake,
)


def parse_ports(spec: str) -> list[int]:
    """Разобрать диапазон портов: '9000-9005' или '9000,9002,9010'."""
    if not isinstance(spec, str) or not spec.strip():
        raise ValueError("диапазон портов пула не должен быть пустым")
    ports: list[int] = []
    for part in spec.split(","):
        part = part.strip()
        if not part:
            raise ValueError(f"пустой элемент в диапазоне портов: {spec!r}")
        if "-" in part:
            pieces = part.split("-")
            if len(pieces) != 2:
                raise ValueError(f"некорректный диапазон портов: {part!r}")
            try:
                start = int(pieces[0].strip(), 10)
                end = int(pieces[1].strip(), 10)
            except ValueError as error:
                raise ValueError(f"некорректный диапазон портов: {part!r}") from error
            if start > end:
                raise ValueError(f"начало диапазона больше конца: {part!r}")
            if end - start > 10_000:
                raise ValueError("слишком большой диапазон портов")
            ports.extend(range(start, end + 1))
        else:
            try:
                ports.append(int(part, 10))
            except ValueError as error:
                raise ValueError(f"некорректный номер порта: {part!r}") from error
    if not ports:
        raise ValueError("не указано ни одного порта")
    return ports


class SecureChatServer:
    """Сервер защищённого чата с пулом портов для дополнительного канала."""

    def __init__(
        self,
        host: str,
        control_port: int,
        data_ports: Sequence[int],
        keypair: DHKeyPair,
        allowlist: dict[str, str] | None = None,
        *,
        port_wait_timeout: float = 0.5,
        data_accept_timeout: float = 10.0,
        session_timeout: float = 60.0,
        handshake_timeout: float = 10.0,
        logger: Callable[[str], None] | None = None,
    ) -> None:
        if not isinstance(keypair, DHKeyPair):
            raise ValueError("keypair должен быть объектом DHKeyPair")
        if not 0 <= control_port <= 65535:
            raise ValueError("управляющий порт вне диапазона 0..65535")
        self.host = host
        self.keypair = keypair
        self.allowlist = allowlist
        self.port_wait_timeout = float(port_wait_timeout)
        self.data_accept_timeout = float(data_accept_timeout)
        self.session_timeout = float(session_timeout)
        self.handshake_timeout = float(handshake_timeout)
        self._logger = logger or (lambda message: print(f"[сервер] {message}", flush=True))
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._threads_lock = threading.Lock()
        self.pool = PortPool(host, data_ports)
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self.listener.bind((host, control_port))
            self.listener.listen(16)
            self.listener.settimeout(0.2)
        except OSError:
            self.listener.close()
            self.pool.close()
            raise
        self.control_port = self.listener.getsockname()[1]

    def log(self, message: str) -> None:
        self._logger(message)

    def _spawn(self, target: Callable[..., None], *args) -> threading.Thread:
        thread = threading.Thread(target=target, args=args, daemon=True)
        with self._threads_lock:
            self._threads.append(thread)
        thread.start()
        return thread

    def serve_forever(self) -> None:
        while not self._stop.is_set():
            try:
                conn, addr = self.listener.accept()
            except socket.timeout:
                continue
            except OSError:
                if self._stop.is_set():
                    break
                raise
            conn.settimeout(self.handshake_timeout)
            self._spawn(self._handle_control, conn, addr)

    def _handle_control(self, conn: socket.socket, addr: tuple[str, int]) -> None:
        json_conn = JsonConnection(conn)
        lease: PortLease | None = None
        try:
            result = perform_server_handshake(json_conn, self.keypair, self.allowlist)
            self.log(
                f"рукопожатие с {result.peer_name!r} ({addr[0]}:{addr[1]}) выполнено; "
                f"общий секрет DH подтверждён, ключ сессии выведен"
            )
            try:
                lease = self.pool.acquire(timeout=self.port_wait_timeout)
            except PortPoolClosed:
                return
            except NoPortsAvailable as error:
                secure = SecureConnection(json_conn, result.master_key, CHAT_CONTROL_AAD)
                secure.send(
                    {
                        "type": "error",
                        "code": "no_ports",
                        "message": "нет свободных портов для сеанса; повторите позже",
                    }
                )
                self.log(f"нет свободного порта для {result.peer_name!r}: {error}")
                return
            secure = SecureConnection(json_conn, result.master_key, CHAT_CONTROL_AAD)
            secure.send({"type": "port", "port": lease.port})
            self.log(
                f"клиенту {result.peer_name!r} выделен порт {lease.port}; "
                f"свободно в пуле: {self.pool.available}"
            )
            data_lease = lease
            lease = None  # владение переходит потоку обработки данных
            self._spawn(self._serve_data, data_lease, result)
        except CertificateRejected as error:
            self.log(f"сертификат отклонён ({addr[0]}:{addr[1]}): {error}")
        except (HandshakeError, ProtocolError, OSError, ValueError) as error:
            self.log(f"ошибка рукопожатия ({addr[0]}:{addr[1]}): {error}")
        finally:
            if lease is not None:
                lease.release()
            json_conn.close()

    def _serve_data(self, lease: PortLease, result) -> None:
        try:
            lease.listener.settimeout(self.data_accept_timeout)
            try:
                data_conn, data_addr = lease.listener.accept()
            except socket.timeout:
                self.log(
                    f"клиент {result.peer_name!r} не подключился к порту {lease.port} за "
                    f"{self.data_accept_timeout:g} с; порт возвращён в пул"
                )
                return
            except OSError as error:
                if not self._stop.is_set():
                    self.log(f"ошибка ожидания подключения на порту {lease.port}: {error}")
                return
            data_conn.settimeout(self.session_timeout)
            json_conn = JsonConnection(data_conn)
            secure = SecureConnection(json_conn, result.master_key, CHAT_DATA_AAD)
            try:
                first = secure.recv()
                if first.get("type") != "join":
                    raise ProtocolError("ожидалось сообщение join на канале данных")
                secure.send(
                    {
                        "type": "joined",
                        "server": self.keypair.name,
                        "peer": result.peer_name,
                        "port": lease.port,
                    }
                )
                self.log(
                    f"защищённый сеанс с {result.peer_name!r} открыт на порту {lease.port} "
                    f"({data_addr[0]}:{data_addr[1]})"
                )
                while not self._stop.is_set():
                    message = secure.recv()
                    kind = message.get("type")
                    if kind == "message":
                        text = message.get("text")
                        if not isinstance(text, str):
                            raise ProtocolError("текст сообщения должен быть строкой")
                        self.log(f"{result.peer_name}: {text}")
                        secure.send({"type": "message", "text": f"Эхо: {text}"})
                    elif kind == "bye":
                        secure.send({"type": "bye"})
                        self.log(f"сеанс с {result.peer_name!r} завершён")
                        break
                    else:
                        raise ProtocolError(f"неизвестный тип сообщения: {kind!r}")
            except (AuthenticationError, ProtocolError, ConnectionClosed, OSError, ValueError) as error:
                if not self._stop.is_set():
                    self.log(f"ошибка сеанса {result.peer_name!r} на порту {lease.port}: {error}")
            finally:
                json_conn.close()
        finally:
            lease.release()
            self.log(f"порт {lease.port} возвращён в пул; свободно: {self.pool.available}")

    def shutdown(self) -> None:
        self._stop.set()
        try:
            self.listener.close()
        except OSError:
            pass
        self.pool.close()
        current = threading.current_thread()
        with self._threads_lock:
            threads = list(self._threads)
        for thread in threads:
            if thread is not current and thread.is_alive():
                thread.join(timeout=0.3)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Сервер защищённого обмена: DH-рукопожатие, allowlist, пул портов данных"
    )
    parser.add_argument("--host", default="127.0.0.1", help="адрес прослушивания")
    parser.add_argument("--control-port", type=int, default=8080, help="порт рукопожатия (0 — свободный)")
    parser.add_argument(
        "--data-ports",
        default="9000-9005",
        help="порты пула для канала данных: '9000-9005' или '9000,9002,9010'",
    )
    parser.add_argument("--key-file", default="keys/server_key.json", help="файл приватного ключа сервера")
    parser.add_argument("--public-file", default="keys/server_public.json", help="файл публичного сертификата сервера")
    parser.add_argument("--name", default=None, help="имя сервера (по умолчанию 'server' при создании ключа)")
    parser.add_argument("--allowlist", default=None, help="JSON-файл разрешённых сертификатов клиентов")
    parser.add_argument("--port-wait", type=float, default=0.5, help="сколько ждать свободный порт из пула, секунд")
    parser.add_argument("--data-timeout", type=float, default=10.0, help="таймаут подключения к порту данных, секунд")
    parser.add_argument("--session-timeout", type=float, default=60.0, help="таймаут бездействия сеанса, секунд")
    parser.add_argument("--handshake-timeout", type=float, default=10.0, help="таймаут рукопожатия, секунд")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8")
            except (ValueError, OSError):
                pass
    args = build_parser().parse_args(argv)
    server: SecureChatServer | None = None
    try:
        data_ports = parse_ports(args.data_ports)
        name = args.name
        if not Path(args.key_file).exists() and name is None:
            name = "server"
        keypair = load_or_create_identity(args.key_file, args.public_file, name)
        allowlist: dict[str, str] | None = None
        if args.allowlist is not None:
            allowlist = load_allowlist(args.allowlist)
        server = SecureChatServer(
            args.host,
            args.control_port,
            data_ports,
            keypair,
            allowlist,
            port_wait_timeout=args.port_wait,
            data_accept_timeout=args.data_timeout,
            session_timeout=args.session_timeout,
            handshake_timeout=args.handshake_timeout,
        )
    except (OSError, ValueError) as error:
        if server is not None:
            server.shutdown()
        print(f"Ошибка: {error}", file=sys.stderr)
        return 2

    print(f"READY {args.host}:{server.control_port}", flush=True)
    print(f"[сервер] имя: {keypair.name}; отпечаток: {keypair.fingerprint}", flush=True)
    print(f"[сервер] пул портов данных: {', '.join(map(str, server.pool.ports))}", flush=True)
    if allowlist is None:
        print("[сервер] внимание: --allowlist не задан, проверка сертификатов отключена", flush=True)
    else:
        print(f"[сервер] разрешённых сертификатов: {len(allowlist)}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
