#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Транспортный слой: строки/JSON-фреймы, защищённое соединение и рукопожатия.

Протоколы:
- LineConnection / JsonConnection — кадрирование сообщений по переводу строки;
- SecureConnection — шифрование и аутентификация каждого JSON-кадра с номером кадра
  в associated data (защита от перестановки и повтора кадров);
- статическое рукопожатие Диффи-Хеллмана (долговременные ключи, allowlist сертификатов);
- эфемерное рукопожатие Диффи-Хеллмана (для FTP-сессии).
"""

from __future__ import annotations

import json
import socket
from dataclasses import dataclass
from typing import Any

from crypto import AuthenticationError, derive_session_key, open_json, seal_json
from dh import (
    DEFAULT_G,
    DEFAULT_P,
    Certificate,
    CertificateRejected,
    DHKeyPair,
    check_certificate,
    generate_private_key,
    shared_secret,
    validate_parameters,
)

MAX_FRAME = 2_000_000

# Префиксы associated data для разных каналов защищённого чата.
CHAT_CONTROL_AAD = b"chat-control-v1|"
CHAT_DATA_AAD = b"chat-data-v1|"

# Метки для защищённого учебного FTP-сервера.
FTP_CONTROL_AAD = b"ftp-control-v1|"
FTP_DATA_LABEL = b"ftp-data-v1"
FTP_LIST_AAD = b"ftp-list-v1"


def ftp_retr_aad(name: str) -> bytes:
    return b"ftp-retr-v1|" + name.encode("utf-8")


def ftp_stor_aad(name: str) -> bytes:
    return b"ftp-stor-v1|" + name.encode("utf-8")


class ProtocolError(ValueError):
    """Нарушение формата протокола."""


class ConnectionClosed(ProtocolError):
    """Соединение закрыто другой стороной до получения полного кадра."""


class HandshakeError(ValueError):
    """Ошибка рукопожатия."""


class HandshakeRejected(HandshakeError):
    """Рукопожатие отклонено другой стороной или проверкой сертификата."""


class LineConnection:
    """Обмен строками UTF-8, разделёнными переводом строки, с внутренним буфером."""

    def __init__(self, sock: socket.socket, max_line: int = MAX_FRAME, encoding: str = "utf-8") -> None:
        self.sock = sock
        self.max_line = max_line
        self.encoding = encoding
        self._buffer = bytearray()

    def send_line(self, line: str) -> None:
        if not isinstance(line, str):
            raise ValueError("строка должна быть объектом str")
        if "\n" in line or "\r" in line:
            raise ValueError("строка не должна содержать переводы строк")
        data = line.encode(self.encoding) + b"\n"
        if len(data) > self.max_line:
            raise ProtocolError("строка превышает максимально допустимый размер")
        self.sock.sendall(data)

    def recv_line(self) -> str:
        while True:
            index = self._buffer.find(b"\n")
            if index != -1:
                raw = bytes(self._buffer[:index])
                del self._buffer[:index + 1]
                if raw.endswith(b"\r"):
                    raw = raw[:-1]
                try:
                    return raw.decode(self.encoding)
                except UnicodeDecodeError as error:
                    raise ProtocolError("получена строка в неверной кодировке UTF-8") from error
            if len(self._buffer) > self.max_line:
                raise ProtocolError("полученная строка превышает максимально допустимый размер")
            chunk = self.sock.recv(4096)
            if not chunk:
                raise ConnectionClosed("соединение закрыто другой стороной")
            self._buffer.extend(chunk)

    def close(self) -> None:
        try:
            self.sock.close()
        except OSError:
            pass


class JsonConnection:
    """Обмен JSON-объектами (по одному объекту на строку)."""

    def __init__(self, sock_or_lines: socket.socket | LineConnection, max_frame: int = MAX_FRAME) -> None:
        if isinstance(sock_or_lines, LineConnection):
            self.lines = sock_or_lines
        else:
            self.lines = LineConnection(sock_or_lines, max_line=max_frame)
        self.max_frame = max_frame

    @property
    def sock(self) -> socket.socket:
        return self.lines.sock

    def send(self, obj: dict[str, Any]) -> None:
        if not isinstance(obj, dict):
            raise ValueError("JSON-кадр должен быть объектом dict")
        text = json.dumps(obj, ensure_ascii=False, separators=(",", ":"))
        if len(text.encode("utf-8")) > self.max_frame:
            raise ProtocolError("JSON-кадр превышает максимально допустимый размер")
        self.lines.send_line(text)

    def recv(self) -> dict[str, Any]:
        line = self.lines.recv_line()
        try:
            value = json.loads(line)
        except json.JSONDecodeError as error:
            raise ProtocolError(f"получен некорректный JSON: {error.msg}") from error
        if not isinstance(value, dict):
            raise ProtocolError("ожидался JSON-объект")
        return value

    def close(self) -> None:
        self.lines.close()


class SecureConnection:
    """Защищённые JSON-кадры: шифрование, MAC и счётчик кадров в AAD."""

    def __init__(self, json_conn: JsonConnection, master_key: bytes, aad_prefix: bytes = b"") -> None:
        if not isinstance(master_key, (bytes, bytearray)) or len(master_key) < 16:
            raise ValueError("мастер-ключ сессии должен содержать не менее 16 байт")
        self.json = json_conn
        self.master_key = bytes(master_key)
        self.aad_prefix = bytes(aad_prefix)
        self.send_counter = 0
        self.recv_counter = 0

    def _aad(self, counter: int) -> bytes:
        return self.aad_prefix + counter.to_bytes(8, "big")

    def send(self, obj: dict[str, Any]) -> None:
        sealed = seal_json(self.master_key, obj, self._aad(self.send_counter))
        self.json.send(sealed)
        self.send_counter += 1

    def recv(self) -> dict[str, Any]:
        frame = self.json.recv()
        value = open_json(self.master_key, frame, self._aad(self.recv_counter))
        if not isinstance(value, dict):
            raise AuthenticationError("расшифрованный кадр не является JSON-объектом")
        self.recv_counter += 1
        return value

    def close(self) -> None:
        self.json.close()


@dataclass(frozen=True)
class HandshakeResult:
    """Результат статического рукопожатия Диффи-Хеллмана."""

    peer_name: str
    peer_certificate: Certificate
    master_key: bytes
    client_fingerprint: str
    server_fingerprint: str
    shared_secret: int


def session_context(client_fingerprint: str, server_fingerprint: str) -> bytes:
    return f"static-v1|client={client_fingerprint}|server={server_fingerprint}".encode("ascii")


def _send_error(conn: JsonConnection, code: str, message: str) -> None:
    try:
        conn.send({"type": "error", "code": code, "message": message})
    except (OSError, ProtocolError, ValueError):
        pass


def perform_server_handshake(
    conn: JsonConnection,
    keypair: DHKeyPair,
    allowlist: dict[str, str] | None = None,
) -> HandshakeResult:
    """Серверная часть рукопожатия: проверить сертификат клиента и выдать ключ сессии."""
    hello = conn.recv()
    if hello.get("type") != "hello" or hello.get("version") != 1:
        _send_error(conn, "bad_hello", "ожидалось приветствие hello версии 1")
        raise HandshakeError("некорректное приветствие клиента")
    raw_certificate = hello.get("certificate")
    try:
        client_certificate = Certificate.from_dict(raw_certificate)
    except ValueError as error:
        _send_error(conn, "bad_certificate", f"некорректный сертификат клиента: {error}")
        raise HandshakeError(f"некорректный сертификат клиента: {error}") from error
    if client_certificate.p != keypair.p or client_certificate.g != keypair.g:
        _send_error(conn, "parameters_mismatch", "параметры p, g клиента не совпадают с параметрами сервера")
        raise HandshakeError("параметры p, g клиента не совпадают с параметрами сервера")

    if allowlist is not None:
        try:
            peer_name = check_certificate(client_certificate, allowlist)
        except CertificateRejected as error:
            _send_error(conn, "certificate_rejected", str(error))
            raise
    else:
        peer_name = client_certificate.name

    try:
        shared = keypair.shared_secret(client_certificate.public)
    except ValueError as error:
        _send_error(conn, "bad_public_key", f"открытый ключ клиента отклонён: {error}")
        raise HandshakeError(f"открытый ключ клиента отклонён: {error}") from error

    client_fp = client_certificate.fingerprint
    server_fp = keypair.fingerprint
    context = session_context(client_fp, server_fp)
    master = derive_session_key(shared, context)
    conn.send(
        {
            "type": "hello_ack",
            "version": 1,
            "certificate": keypair.certificate().to_dict(),
            "client_fingerprint": client_fp,
        }
    )
    return HandshakeResult(
        peer_name=peer_name,
        peer_certificate=client_certificate,
        master_key=master,
        client_fingerprint=client_fp,
        server_fingerprint=server_fp,
        shared_secret=shared,
    )


def perform_client_handshake(
    conn: JsonConnection,
    keypair: DHKeyPair,
    server_fingerprint: str | None = None,
) -> HandshakeResult:
    """Клиентская часть рукопожатия; при желании проверяет закреплённый отпечаток сервера."""
    conn.send(
        {
            "type": "hello",
            "version": 1,
            "certificate": keypair.certificate().to_dict(),
        }
    )
    response = conn.recv()
    if response.get("type") == "error":
        message = response.get("message") or response.get("code") or "сервер отклонил рукопожатие"
        raise HandshakeRejected(str(message))
    if response.get("type") != "hello_ack" or response.get("version") != 1:
        raise HandshakeError("ожидался ответ hello_ack версии 1")
    try:
        server_certificate = Certificate.from_dict(response.get("certificate"))
    except ValueError as error:
        raise HandshakeError(f"некорректный сертификат сервера: {error}") from error
    if server_certificate.p != keypair.p or server_certificate.g != keypair.g:
        raise HandshakeRejected("параметры p, g сервера не совпадают с параметрами клиента")
    if server_fingerprint is not None and server_certificate.fingerprint != server_fingerprint:
        raise HandshakeRejected(
            "отпечаток сервера не совпадает с закреплённым в --server-public сертификатом"
        )
    echoed_fp = response.get("client_fingerprint")
    if echoed_fp is not None and echoed_fp != keypair.fingerprint:
        raise HandshakeRejected("сервер подтвердил другой отпечаток клиента")
    try:
        shared = keypair.shared_secret(server_certificate.public)
    except ValueError as error:
        raise HandshakeRejected(f"открытый ключ сервера отклонён: {error}") from error
    client_fp = keypair.fingerprint
    server_fp = server_certificate.fingerprint
    context = session_context(client_fp, server_fp)
    master = derive_session_key(shared, context)
    return HandshakeResult(
        peer_name=server_certificate.name,
        peer_certificate=server_certificate,
        master_key=master,
        client_fingerprint=client_fp,
        server_fingerprint=server_fp,
        shared_secret=shared,
    )


def _parse_hex_int(data: dict[str, Any], key: str) -> int:
    raw = data.get(key)
    if not isinstance(raw, str) or not raw.strip():
        raise HandshakeError(f"в сообщении отсутствует hex-поле {key!r}")
    try:
        value = int(raw.strip(), 16)
    except ValueError as error:
        raise HandshakeError(f"поле {key!r} не является корректным hex-числом") from error
    if value < 0:
        raise HandshakeError(f"поле {key!r} не может быть отрицательным")
    return value


def ephemeral_context(p: int, g: int, client_public: int, server_public: int) -> bytes:
    return f"ephemeral-v1|p={p:x}|g={g:x}|A={client_public:x}|B={server_public:x}".encode("ascii")


def perform_ephemeral_server_handshake(
    conn: JsonConnection,
    p: int = DEFAULT_P,
    g: int = DEFAULT_G,
) -> bytes:
    """Эфемерное рукопожатие DH (без долговременных ключей) для FTP-сессии."""
    validate_parameters(p, g)
    hello = conn.recv()
    if hello.get("type") != "dh_hello" or hello.get("version") != 1:
        _send_error(conn, "bad_hello", "ожидалось dh_hello версии 1")
        raise HandshakeError("некорректное эфемерное приветствие")
    client_p = _parse_hex_int(hello, "p")
    client_g = _parse_hex_int(hello, "g")
    client_public = _parse_hex_int(hello, "public")
    if client_p != p or client_g != g:
        _send_error(conn, "parameters_mismatch", "клиент предложил другие параметры p, g")
        raise HandshakeError("клиент предложил другие параметры p, g")
    private = generate_private_key(p)
    server_public = pow(g, private, p)
    attempts = 0
    while server_public in (0, 1, p - 1) and attempts < 100:
        private = generate_private_key(p)
        server_public = pow(g, private, p)
        attempts += 1
    if server_public in (0, 1, p - 1):
        raise HandshakeError("не удалось подобрать нетривиальный эфемерный ключ сервера")
    try:
        shared = shared_secret(private, client_public, p)
    except ValueError as error:
        _send_error(conn, "bad_public_key", str(error))
        raise HandshakeError(f"открытый ключ клиента отклонён: {error}") from error
    conn.send({"type": "dh_ack", "version": 1, "public": hex(server_public)})
    context = ephemeral_context(p, g, client_public, server_public)
    return derive_session_key(shared, context)


def perform_ephemeral_client_handshake(
    conn: JsonConnection,
    p: int = DEFAULT_P,
    g: int = DEFAULT_G,
) -> bytes:
    """Клиентская часть эфемерного рукопожатия DH; возвращает мастер-ключ сессии."""
    validate_parameters(p, g)
    private = generate_private_key(p)
    client_public = pow(g, private, p)
    attempts = 0
    while client_public in (0, 1, p - 1) and attempts < 100:
        private = generate_private_key(p)
        client_public = pow(g, private, p)
        attempts += 1
    if client_public in (0, 1, p - 1):
        raise HandshakeError("не удалось подобрать нетривиальный эфемерный ключ клиента")
    conn.send(
        {
            "type": "dh_hello",
            "version": 1,
            "p": hex(p),
            "g": hex(g),
            "public": hex(client_public),
        }
    )
    response = conn.recv()
    if response.get("type") == "error":
        raise HandshakeRejected(str(response.get("message") or response.get("code") or "сервер отклонил DH"))
    if response.get("type") != "dh_ack" or response.get("version") != 1:
        raise HandshakeError("ожидался ответ dh_ack версии 1")
    server_public = _parse_hex_int(response, "public")
    try:
        shared = shared_secret(private, server_public, p)
    except ValueError as error:
        raise HandshakeRejected(f"открытый ключ сервера отклонён: {error}") from error
    context = ephemeral_context(p, g, client_public, server_public)
    return derive_session_key(shared, context)


__all__ = [
    "MAX_FRAME",
    "CHAT_CONTROL_AAD",
    "CHAT_DATA_AAD",
    "FTP_CONTROL_AAD",
    "FTP_DATA_LABEL",
    "FTP_LIST_AAD",
    "ftp_retr_aad",
    "ftp_stor_aad",
    "ProtocolError",
    "ConnectionClosed",
    "HandshakeError",
    "HandshakeRejected",
    "LineConnection",
    "JsonConnection",
    "SecureConnection",
    "HandshakeResult",
    "session_context",
    "perform_server_handshake",
    "perform_client_handshake",
    "ephemeral_context",
    "perform_ephemeral_server_handshake",
    "perform_ephemeral_client_handshake",
]
