#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Клиент учебного протокола Диффи-Хеллмана (основное задание 1)."""

from __future__ import annotations

import argparse
import socket
import sys
from typing import Sequence

from dh import (
    DEFAULT_G,
    DEFAULT_P,
    generate_private_key,
    shared_secret,
    validate_parameters,
)
from dh_server import format_number, key_check
from protocol import JsonConnection, ProtocolError


def parse_int(value: str) -> int:
    try:
        return int(value.strip(), 0)
    except ValueError as error:
        raise argparse.ArgumentTypeError(f"ожидалось целое число, получено {value!r}") from error


def run_client(host: str, port: int, p: int, g: int, show_private: bool, timeout: float) -> int:
    validate_parameters(p, g)
    private = generate_private_key(p)
    client_public = pow(g, private, p)
    attempts = 0
    while client_public in (0, 1, p - 1) and attempts < 100:
        private = generate_private_key(p)
        client_public = pow(g, private, p)
        attempts += 1
    if client_public in (0, 1, p - 1):
        raise ValueError("не удалось подобрать нетривиальный ключ клиента")

    with socket.create_connection((host, port), timeout=timeout) as sock:
        sock.settimeout(timeout)
        connection = JsonConnection(sock)
        connection.send(
            {
                "type": "dh_hello",
                "version": 1,
                "p": hex(p),
                "g": hex(g),
                "A": hex(client_public),
            }
        )
        response = connection.recv()
    if response.get("type") == "error":
        raise ValueError(str(response.get("message") or response.get("code") or "сервер отклонил запрос"))
    if response.get("type") != "dh_ack" or response.get("version") != 1:
        raise ValueError("ожидался ответ dh_ack версии 1")
    raw_b = response.get("B")
    if not isinstance(raw_b, str) or not raw_b.strip():
        raise ValueError("в ответе сервера отсутствует поле B")
    try:
        server_public = int(raw_b.strip(), 16)
    except ValueError as error:
        raise ValueError("поле B не является корректным hex-числом") from error
    shared = shared_secret(private, server_public, p)
    expected_check = key_check(shared)
    server_check = response.get("key_check")
    check_ok = isinstance(server_check, str) and server_check == expected_check
    if not check_ok:
        raise ValueError("key_check сервера не совпал с вычисленным общим секретом")

    print(f"p = {format_number(p)}")
    print(f"g = {format_number(g)}")
    if show_private:
        print(f"a (секрет клиента, демо) = {format_number(private)}")
    print(f"A (открытый ключ клиента) = {format_number(client_public)}")
    print(f"B (открытый ключ сервера) = {format_number(server_public)}")
    print(f"K (общий секрет, демо) = {format_number(shared)}")
    print(f"key_check = {expected_check}")
    print("Проверка: K клиента совпадает с K сервера: да")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Клиент учебного DH-протокола (основное задание 1)")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--p", type=parse_int, default=DEFAULT_P, help="простой модуль p (десятичное или 0x...)")
    parser.add_argument("--g", type=parse_int, default=DEFAULT_G, help="генератор g")
    parser.add_argument("--show-private", action="store_true", help="показать секрет клиента a (для демонстрации)")
    parser.add_argument("--timeout", type=float, default=10.0, help="таймаут сети, секунд")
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
        return run_client(args.host, args.port, args.p, args.g, args.show_private, args.timeout)
    except (OSError, ValueError, ProtocolError) as error:
        print(f"Ошибка: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
