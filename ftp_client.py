#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Клиент учебного FTP-сервера с шифрованием (дополнительное задание 6).

Клиент выполняет эфемерное рукопожатие Диффи-Хеллмана, входит по USER/PASS
внутри зашифрованного управляющего канала и передаёт файлы через отдельное
соединение данных, зашифрованное подключом transfer_key().
"""

from __future__ import annotations

import argparse
import socket
import sys
from pathlib import Path
from typing import Any, Sequence

from crypto import AuthenticationError, open_json, open_sealed, seal, seal_json
from dh import DEFAULT_G, DEFAULT_P
from ftp_common import FTP_DATA_MAX_FRAME, FTP_MAX_FILE_SIZE, transfer_key
from protocol import (
    FTP_CONTROL_AAD,
    FTP_LIST_AAD,
    ConnectionClosed,
    JsonConnection,
    ProtocolError,
    SecureConnection,
    ftp_retr_aad,
    ftp_stor_aad,
    perform_ephemeral_client_handshake,
)


class FTPCommandError(RuntimeError):
    """Сервер вернул код ошибки (4xx/5xx) или неожиданный ответ."""

    def __init__(self, code: int, message: str, reply: dict[str, Any] | None = None) -> None:
        super().__init__(f"FTP {code}: {message}")
        self.code = code
        self.message = message
        self.reply = reply or {}


class FTPClient:
    """Клиент защищённого учебного FTP."""

    def __init__(
        self,
        host: str = "127.0.0.1",
        port: int = 2121,
        *,
        timeout: float = 10.0,
        p: int = DEFAULT_P,
        g: int = DEFAULT_G,
    ) -> None:
        if not 1 <= port <= 65535:
            raise ValueError("порт сервера вне диапазона 1..65535")
        self.host = host
        self.port = port
        self.timeout = float(timeout)
        self.p = p
        self.g = g
        self._sock: socket.socket | None = None
        self._json: JsonConnection | None = None
        self._secure: SecureConnection | None = None
        self.master: bytes | None = None

    # ---------- служебные методы ----------

    def _recv_reply(self) -> dict[str, Any]:
        if self._secure is None:
            raise ProtocolError("соединение не установлено")
        frame = self._secure.recv()
        if frame.get("type") != "reply":
            raise ProtocolError("ожидался ответ reply")
        code = frame.get("code")
        message = frame.get("message")
        if not isinstance(code, int) or isinstance(code, bool) or not isinstance(message, str):
            raise ProtocolError("некорректный формат ответа сервера")
        return frame

    @staticmethod
    def _check(reply: dict[str, Any], expected: int) -> dict[str, Any]:
        if reply["code"] != expected:
            raise FTPCommandError(reply["code"], reply["message"], reply)
        return reply

    def _command(self, name: str, *args: str) -> dict[str, Any]:
        if self._secure is None:
            raise ProtocolError("соединение не установлено")
        self._secure.send({"type": "command", "name": name, "args": list(args)})
        return self._recv_reply()

    def _open_data(
        self, reply: dict[str, Any], expected_command: str
    ) -> tuple[JsonConnection, bytes]:
        host = reply.get("host")
        port = reply.get("port")
        token = reply.get("token")
        relative = reply.get("path")
        command = reply.get("command")
        if not isinstance(host, str) or not host:
            raise ProtocolError("сервер не передал адрес канала данных")
        if not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535:
            raise ProtocolError("сервер передал некорректный порт канала данных")
        if not isinstance(token, str) or not token:
            raise ProtocolError("сервер не передал токен передачи")
        if not isinstance(relative, str) or not relative:
            raise ProtocolError("сервер не передал нормализованный путь")
        if command != expected_command:
            raise ProtocolError("сервер указал неожиданную команду передачи")
        if self.master is None:
            raise ProtocolError("ключ сессии ещё не выведен")
        sock = socket.create_connection((host, port), timeout=self.timeout)
        sock.settimeout(self.timeout)
        data_json = JsonConnection(sock, max_frame=FTP_DATA_MAX_FRAME)
        key = transfer_key(self.master, token, expected_command, relative)
        return data_json, key

    # ---------- публичный API ----------

    def connect(self) -> "FTPClient":
        if self._sock is not None:
            return self
        sock = socket.create_connection((self.host, self.port), timeout=self.timeout)
        sock.settimeout(self.timeout)
        self._sock = sock
        self._json = JsonConnection(sock)
        try:
            greeting = self._json.recv()
            if greeting.get("type") != "reply" or greeting.get("code") != 220:
                raise FTPCommandError(
                    int(greeting.get("code", 0)) if isinstance(greeting.get("code"), int) else 0,
                    str(greeting.get("message") or "сервер не прислал приветствие 220"),
                    greeting,
                )
            self.master = perform_ephemeral_client_handshake(self._json, self.p, self.g)
            self._secure = SecureConnection(self._json, self.master, FTP_CONTROL_AAD)
        except Exception:
            self.close()
            raise
        return self

    def login(self, username: str, password: str) -> None:
        self._check(self._command("USER", username), 331)
        self._check(self._command("PASS", password), 230)

    def pwd(self) -> str:
        reply = self._check(self._command("PWD"), 257)
        return str(reply.get("path") or "/")

    def list(self, path: str = ".") -> list[dict[str, Any]]:
        reply = self._command("LIST", path)
        if reply["code"] != 150:
            raise FTPCommandError(reply["code"], reply["message"], reply)
        data_json, key = self._open_data(reply, "LIST")
        try:
            envelope = data_json.recv()
        finally:
            data_json.close()
        final = self._check(self._recv_reply(), 226)
        try:
            entries = open_json(key, envelope, aad=FTP_LIST_AAD)
        except AuthenticationError as error:
            raise ProtocolError(f"не удалось расшифровать список: {error}") from error
        if not isinstance(entries, list):
            raise ProtocolError("список каталога имеет неверный формат")
        _ = final
        return entries

    def retrieve(self, remote_path: str) -> bytes:
        reply = self._command("RETR", remote_path)
        if reply["code"] != 150:
            raise FTPCommandError(reply["code"], reply["message"], reply)
        relative = reply.get("path")
        if not isinstance(relative, str):
            raise ProtocolError("сервер не передал путь файла")
        data_json, key = self._open_data(reply, "RETR")
        try:
            envelope = data_json.recv()
        finally:
            data_json.close()
        self._check(self._recv_reply(), 226)
        try:
            return open_sealed(key, envelope, aad=ftp_retr_aad(relative))
        except AuthenticationError as error:
            raise ProtocolError(f"не удалось расшифровать файл: {error}") from error

    def store(self, remote_path: str, data: bytes) -> int:
        if not isinstance(data, (bytes, bytearray)):
            raise ValueError("данные для загрузки должны быть объектом bytes")
        data = bytes(data)
        if len(data) > FTP_MAX_FILE_SIZE:
            raise ValueError(f"файл больше допустимых {FTP_MAX_FILE_SIZE} байт")
        reply = self._command("STOR", remote_path)
        if reply["code"] != 150:
            raise FTPCommandError(reply["code"], reply["message"], reply)
        relative = reply.get("path")
        if not isinstance(relative, str):
            raise ProtocolError("сервер не передал путь файла")
        data_json, key = self._open_data(reply, "STOR")
        try:
            data_json.send(seal(key, data, aad=ftp_stor_aad(relative)))
        finally:
            data_json.close()
        final = self._check(self._recv_reply(), 226)
        size = final.get("size")
        return size if isinstance(size, int) and not isinstance(size, bool) else len(data)

    def delete(self, remote_path: str) -> None:
        self._check(self._command("DELE", remote_path), 250)

    def quit(self) -> None:
        if self._secure is not None:
            try:
                self._check(self._command("QUIT"), 221)
            except (OSError, ProtocolError, ConnectionClosed, FTPCommandError):
                pass
        self.close()

    def close(self) -> None:
        if self._json is not None:
            try:
                self._json.close()
            except OSError:
                pass
        elif self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
        self._json = None
        self._sock = None
        self._secure = None

    def __enter__(self) -> "FTPClient":
        return self.connect()

    def __exit__(self, exc_type, exc, tb) -> None:
        self.quit()


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Клиент учебного FTP-сервера с шифрованием")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=2121)
    parser.add_argument("--user", default="student")
    parser.add_argument("--password", default="student")
    parser.add_argument("--timeout", type=float, default=10.0)
    sub = parser.add_subparsers(dest="command", required=True)

    p_list = sub.add_parser("list", help="показать каталог")
    p_list.add_argument("--path", default=".")

    p_get = sub.add_parser("get", help="скачать файл")
    p_get.add_argument("remote")
    p_get.add_argument("--output", default=None, help="локальный файл (по умолчанию имя из remote)")

    p_put = sub.add_parser("put", help="загрузить файл")
    p_put.add_argument("local")
    p_put.add_argument("remote")

    p_del = sub.add_parser("delete", help="удалить файл")
    p_del.add_argument("remote")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    for stream in (sys.stdin, sys.stdout, sys.stderr):
        reconfigure = getattr(stream, "reconfigure", None)
        if reconfigure is not None:
            try:
                reconfigure(encoding="utf-8")
            except (ValueError, OSError):
                pass
    args = _build_parser().parse_args(argv)
    client = FTPClient(args.host, args.port, timeout=args.timeout)
    try:
        client.connect()
        print(f"Соединение с {args.host}:{args.port} установлено, DH-ключ сессии выведен")
        client.login(args.user, args.password)
        print(f"Вход выполнен: {args.user}; текущий каталог: {client.pwd()}")
        if args.command == "list":
            entries = client.list(args.path)
            if not entries:
                print("(каталог пуст)")
            for entry in entries:
                kind = "D" if entry.get("is_dir") else "F"
                size = entry.get("size", 0) if kind == "F" else 0
                print(f"{kind} {size:>8}  {entry.get('path')}")
        elif args.command == "get":
            payload = client.retrieve(args.remote)
            target = Path(args.output) if args.output else Path(args.remote).name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(payload)
            print(f"Файл получен: {args.remote} -> {target} ({len(payload)} байт)")
        elif args.command == "put":
            payload = Path(args.local).read_bytes()
            size = client.store(args.remote, payload)
            print(f"Файл отправлен: {args.local} -> {args.remote} ({size} байт)")
        elif args.command == "delete":
            client.delete(args.remote)
            print(f"Файл удалён: {args.remote}")
        client.quit()
        return 0
    except (OSError, ValueError, ProtocolError, AuthenticationError, FTPCommandError, ConnectionClosed) as error:
        client.close()
        print(f"Ошибка: {error}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
