#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Клиент лабораторной работы 8: ключи, allowlist, асимметричные конверты и защищённый чат.

Команды:
  keygen       — создать долговременную пару ключей DH и публичный сертификат;
  show         — показать имя и отпечаток сертификата;
  trust        — добавить сертификат в allowlist сервера;
  asym-encrypt — зашифровать сообщение открытым ключом получателя (одноразовый DH);
  asym-decrypt — расшифровать конверт своим приватным ключом;
  chat         — рукопожатие на управляющем порту, получение порта из пула и
                 защищённый обмен сообщениями на порту данных.
"""

from __future__ import annotations

import argparse
import json
import os
import socket
import sys
from pathlib import Path
from typing import Sequence

from crypto import (
    AuthenticationError,
    open_asymmetric,
    seal_asymmetric,
)
from dh import (
    Certificate,
    DHKeyPair,
    add_to_allowlist,
    load_or_create_identity,
)
from protocol import (
    CHAT_CONTROL_AAD,
    CHAT_DATA_AAD,
    HandshakeResult,
    JsonConnection,
    ProtocolError,
    SecureConnection,
    perform_client_handshake,
)


def configure_streams() -> None:
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8")
            except (ValueError, OSError):
                pass


def _read_text_source(text: str | None, input_path: str | None) -> str:
    if text is not None:
        return text
    if input_path is not None:
        return Path(input_path).read_text(encoding="utf-8")
    return sys.stdin.read()


def _write_text_result(result: str, output_path: str | None) -> None:
    if output_path is not None:
        target = Path(output_path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(result, encoding="utf-8")
        print(f"Результат записан: {target}")
    else:
        sys.stdout.write(result)


def cmd_keygen(args: argparse.Namespace) -> int:
    key_path = Path(args.key_file)
    public_path = Path(args.public_file)
    if (key_path.exists() or public_path.exists()) and not args.force:
        raise ValueError(
            "ключевой или публичный файл уже существует; используйте --force для перегенерации"
        )
    keypair = DHKeyPair.generate(args.name)
    keypair.save(key_path)
    keypair.certificate().save(public_path)
    print(f"Ключевая пара создана: имя {keypair.name!r}")
    print(f"Приватный ключ: {key_path}")
    print(f"Публичный сертификат: {public_path}")
    print(f"Отпечаток: {keypair.fingerprint}")
    return 0


def cmd_show(args: argparse.Namespace) -> int:
    certificate = Certificate.load(args.public_file)
    print(f"Имя: {certificate.name}")
    print(f"Отпечаток: {certificate.fingerprint}")
    print(f"Размер p: {certificate.p.bit_length()} бит")
    print(f"g: {certificate.g}")
    return 0


def cmd_trust(args: argparse.Namespace) -> int:
    certificate = Certificate.load(args.cert)
    added = add_to_allowlist(args.allowlist, certificate)
    if added:
        print(f"Сертификат {certificate.name!r} добавлен в allowlist: {args.allowlist}")
    else:
        print(f"Сертификат {certificate.name!r} уже присутствует в allowlist")
    print(f"Отпечаток: {certificate.fingerprint}")
    return 0


def cmd_asym_encrypt(args: argparse.Namespace) -> int:
    recipient = Certificate.load(args.public_file)
    plaintext = _read_text_source(args.text, args.input).encode("utf-8")
    envelope = seal_asymmetric(recipient, plaintext)
    text = json.dumps(envelope, ensure_ascii=False, indent=2) + "\n"
    if args.output:
        target = Path(args.output)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding="utf-8")
        print(f"Конверт записан: {target}")
    else:
        sys.stdout.write(text)
    return 0


def cmd_asym_decrypt(args: argparse.Namespace) -> int:
    keypair = DHKeyPair.load(args.key_file)
    raw = _read_text_source(None, args.input)
    try:
        envelope = json.loads(raw)
    except json.JSONDecodeError as error:
        raise ValueError(f"файл конверта не является корректным JSON: {error}") from error
    plaintext = open_asymmetric(keypair, envelope)
    try:
        text = plaintext.decode("utf-8")
    except UnicodeDecodeError as error:
        raise ValueError("расшифрованный текст не является корректным UTF-8") from error
    _write_text_result(text, args.output)
    return 0


class SecureChatClient:
    """Клиент защищённого чата: рукопожатие, порт из пула и обмен сообщениями."""

    def __init__(
        self,
        host: str,
        control_port: int,
        keypair: DHKeyPair,
        *,
        server_public: str | os.PathLike[str] | None = None,
        timeout: float = 10.0,
    ) -> None:
        if not isinstance(keypair, DHKeyPair):
            raise ValueError("keypair должен быть объектом DHKeyPair")
        self.host = host
        self.control_port = control_port
        self.keypair = keypair
        self.timeout = float(timeout)
        self.pinned_fingerprint: str | None = None
        if server_public is not None:
            self.pinned_fingerprint = Certificate.load(server_public).fingerprint
        self.result: HandshakeResult | None = None
        self.data_port: int | None = None
        self.joined: dict | None = None
        self._data_sock: socket.socket | None = None
        self._secure_data: SecureConnection | None = None

    def connect(self) -> "SecureChatClient":
        if self._secure_data is not None:
            return self
        with socket.create_connection((self.host, self.control_port), timeout=self.timeout) as control_sock:
            control_sock.settimeout(self.timeout)
            control_json = JsonConnection(control_sock)
            result = perform_client_handshake(control_json, self.keypair, self.pinned_fingerprint)
            secure_control = SecureConnection(control_json, result.master_key, CHAT_CONTROL_AAD)
            first = secure_control.recv()
            if first.get("type") == "error":
                raise ValueError(str(first.get("message") or first.get("code") or "сервер вернул ошибку"))
            if first.get("type") != "port":
                raise ProtocolError("сервер не передал номер порта данных")
            data_port = first.get("port")
            if not isinstance(data_port, int) or isinstance(data_port, bool) or not 1 <= data_port <= 65535:
                raise ProtocolError("сервер передал некорректный номер порта данных")
        self.result = result
        self.data_port = data_port
        data_sock = socket.create_connection((self.host, data_port), timeout=self.timeout)
        try:
            data_sock.settimeout(self.timeout)
            data_json = JsonConnection(data_sock)
            secure_data = SecureConnection(data_json, result.master_key, CHAT_DATA_AAD)
            secure_data.send({"type": "join", "name": self.keypair.name})
            joined = secure_data.recv()
            if joined.get("type") != "joined":
                raise ProtocolError("сервер не подтвердил открытие защищённого сеанса")
        except Exception:
            try:
                data_sock.close()
            except OSError:
                pass
            raise
        self._data_sock = data_sock
        self._secure_data = secure_data
        self.joined = joined
        return self

    def exchange(self, message: str) -> str:
        if self._secure_data is None:
            raise ProtocolError("защищённый сеанс не открыт")
        self._secure_data.send({"type": "message", "text": message})
        reply = self._secure_data.recv()
        if reply.get("type") == "error":
            raise ValueError(str(reply.get("message") or "сервер вернул ошибку"))
        if reply.get("type") != "message" or not isinstance(reply.get("text"), str):
            raise ProtocolError("ожидался ответ message")
        return str(reply["text"])

    def close(self) -> None:
        if self._secure_data is not None:
            try:
                self._secure_data.send({"type": "bye"})
                farewell = self._secure_data.recv()
                if farewell.get("type") != "bye":
                    raise ProtocolError("ожидался ответ bye")
            except (OSError, ProtocolError, ValueError):
                pass
        if self._data_sock is not None:
            try:
                self._data_sock.close()
            except OSError:
                pass
        self._data_sock = None
        self._secure_data = None

    def __enter__(self) -> "SecureChatClient":
        return self.connect()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


def cmd_chat(args: argparse.Namespace) -> int:
    keypair = load_or_create_identity(args.key_file, args.public_file, create=False)
    client = SecureChatClient(
        args.host,
        args.control_port,
        keypair,
        server_public=args.server_public,
        timeout=args.timeout,
    )
    print(f"Клиент {keypair.name!r}, отпечаток: {keypair.fingerprint}")
    print(f"Подключение к управляющему порту {args.host}:{args.control_port}...")
    client.connect()
    assert client.result is not None and client.data_port is not None and client.joined is not None
    print(
        f"Рукопожатие выполнено: сервер {client.result.peer_name!r}, "
        f"отпечаток сервера {client.result.server_fingerprint}"
    )
    print(f"Выделен порт данных: {client.data_port} (управляющий порт {args.control_port} отличается)")
    print(
        f"Защищённый сеанс открыт на порту {client.data_port}: "
        f"сервер {client.joined.get('server')!r}, клиент {client.joined.get('peer')!r}"
    )
    try:
        messages: list[str]
        if args.message:
            messages = list(args.message)
        else:
            messages = []
            for line in sys.stdin:
                text = line.rstrip("\r\n")
                if text.strip().lower() in ("exit", "quit", "выход"):
                    break
                if text:
                    messages.append(text)
        for message in messages:
            print(f"Сервер: {client.exchange(message)}")
    finally:
        client.close()
    print("Соединение закрыто.")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Клиент лабораторной работы 8 (асимметричные шифры)")
    sub = parser.add_subparsers(dest="command", required=True)

    p_keygen = sub.add_parser("keygen", help="создать пару ключей DH и публичный сертификат")
    p_keygen.add_argument("--key-file", required=True)
    p_keygen.add_argument("--public-file", required=True)
    p_keygen.add_argument("--name", required=True)
    p_keygen.add_argument("--force", action="store_true", help="перезаписать существующие файлы")
    p_keygen.set_defaults(handler=cmd_keygen)

    p_show = sub.add_parser("show", help="показать сертификат и его отпечаток")
    p_show.add_argument("--public-file", required=True)
    p_show.set_defaults(handler=cmd_show)

    p_trust = sub.add_parser("trust", help="добавить сертификат в allowlist")
    p_trust.add_argument("--allowlist", required=True)
    p_trust.add_argument("--cert", required=True)
    p_trust.set_defaults(handler=cmd_trust)

    p_enc = sub.add_parser("asym-encrypt", help="зашифровать текст открытым ключом получателя")
    p_enc.add_argument("--public-file", required=True)
    p_enc.add_argument("--text", default=None)
    p_enc.add_argument("--input", default=None)
    p_enc.add_argument("--output", default=None)
    p_enc.set_defaults(handler=cmd_asym_encrypt)

    p_dec = sub.add_parser("asym-decrypt", help="расшифровать конверт приватным ключом")
    p_dec.add_argument("--key-file", required=True)
    p_dec.add_argument("--input", default=None)
    p_dec.add_argument("--output", default=None)
    p_dec.set_defaults(handler=cmd_asym_decrypt)

    p_chat = sub.add_parser("chat", help="защищённый обмен сообщениями с сервером")
    p_chat.add_argument("--host", default="127.0.0.1")
    p_chat.add_argument("--control-port", type=int, default=8080)
    p_chat.add_argument("--key-file", required=True)
    p_chat.add_argument("--public-file", required=True)
    p_chat.add_argument("--server-public", default=None, help="сертификат сервера для проверки отпечатка")
    p_chat.add_argument("--message", action="append", default=None, help="сообщение (можно несколько раз)")
    p_chat.add_argument("--timeout", type=float, default=10.0)
    p_chat.set_defaults(handler=cmd_chat)

    return parser


def main(argv: Sequence[str] | None = None) -> int:
    configure_streams()
    args = build_parser().parse_args(argv)
    try:
        return int(args.handler(args))
    except (OSError, ValueError, ProtocolError, AuthenticationError) as error:
        print(f"Ошибка: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
