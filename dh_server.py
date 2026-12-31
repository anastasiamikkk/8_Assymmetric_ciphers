#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Учебный сервер протокола Диффи-Хеллмана (основное задание 1).

Клиент присылает p, g и A = g^a mod p. Сервер генерирует b, вычисляет B = g^b mod p
и общий секрет K = A^b mod p, отправляет клиенту только B и контрольный хеш K.
Сам K по сети не передаётся.
"""

from __future__ import annotations

import argparse
import hashlib
import socket
import sys
from typing import Sequence

from dh import generate_private_key, shared_secret, validate_parameters
from protocol import ConnectionClosed, JsonConnection, ProtocolError


def format_number(value: int) -> str:
    if value.bit_length() <= 64:
        return str(value)
    return f"{value:#x} ({value.bit_length()} бит)"


def key_check(shared: int) -> str:
    return hashlib.sha256(str(shared).encode("ascii")).hexdigest()


def _parse_hex_int(data: dict, field: str) -> int:
    raw = data.get(field)
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"в сообщении отсутствует поле {field!r}")
    try:
        return int(raw.strip(), 16)
    except ValueError as error:
        raise ValueError(f"поле {field!r} не является корректным hex-числом") from error


def handle_connection(conn: socket.socket, addr: tuple[str, int], show_private: bool) -> None:
    connection = JsonConnection(conn)
    try:
        print(f"[DH-сервер] подключение от {addr[0]}:{addr[1]}", flush=True)
        hello = connection.recv()
        if hello.get("type") != "dh_hello" or hello.get("version") != 1:
            raise ValueError("ожидалось сообщение dh_hello версии 1")
        p = _parse_hex_int(hello, "p")
        g = _parse_hex_int(hello, "g")
        client_public = _parse_hex_int(hello, "A")
        validate_parameters(p, g)
        private = generate_private_key(p)
        server_public = pow(g, private, p)
        attempts = 0
        while server_public in (0, 1, p - 1) and attempts < 100:
            private = generate_private_key(p)
            server_public = pow(g, private, p)
            attempts += 1
        if server_public in (0, 1, p - 1):
            raise ValueError("не удалось подобрать нетривиальный ключ сервера")
        shared = shared_secret(private, client_public, p)
        check = key_check(shared)
        connection.send({"type": "dh_ack", "version": 1, "B": hex(server_public), "key_check": check})
        print(f"  p = {format_number(p)}", flush=True)
        print(f"  g = {format_number(g)}", flush=True)
        print(f"  A (открытый ключ клиента) = {format_number(client_public)}", flush=True)
        if show_private:
            print(f"  b (секрет сервера, демо) = {format_number(private)}", flush=True)
        print(f"  B (открытый ключ сервера) = {format_number(server_public)}", flush=True)
        print(f"  K (общий секрет, демо) = {format_number(shared)}", flush=True)
        print(f"  key_check = {check}", flush=True)
    except (ValueError, ProtocolError, OSError) as error:
        try:
            connection.send({"type": "error", "code": "bad_request", "message": str(error)})
        except (OSError, ProtocolError, ValueError):
            pass
        print(f"[DH-сервер] ошибка: {error}", flush=True)
    finally:
        connection.close()


def serve(host: str, port: int, once: bool = False, show_private: bool = False) -> int:
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        listener.bind((host, port))
        listener.listen(5)
        actual_port = listener.getsockname()[1]
        print(f"READY {host}:{actual_port}", flush=True)
        while True:
            try:
                conn, addr = listener.accept()
            except KeyboardInterrupt:
                break
            try:
                handle_connection(conn, addr, show_private)
            finally:
                try:
                    conn.close()
                except OSError:
                    pass
            if once:
                break
    except KeyboardInterrupt:
        pass
    finally:
        listener.close()
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Учебный DH-сервер (основное задание 1)")
    parser.add_argument("--host", default="127.0.0.1", help="адрес прослушивания")
    parser.add_argument("--port", type=int, default=8081, help="TCP-порт (0 — выбрать свободный)")
    parser.add_argument("--once", action="store_true", help="обслужить одно подключение и выйти")
    parser.add_argument("--show-private", action="store_true", help="показать секрет сервера b (для демонстрации)")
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
    try:
        return serve(args.host, args.port, once=args.once, show_private=args.show_private)
    except (OSError, ValueError) as error:
        print(f"Ошибка: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
