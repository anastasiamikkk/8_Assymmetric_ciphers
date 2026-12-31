#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Учебный FTP-сервер с шифрованием (дополнительное задание 6).

Сервер вдохновлён классическим FTP (RFC 959): есть управляющее соединение с
командами USER/PASS/PWD/LIST/RETR/STOR/DELE/QUIT и отдельное соединение для
передачи данных. Отличия учебной реализации:
- управляющий канал сразу после приветствия 220 защищается эфемерным
  Диффи-Хеллманом; все команды и ответы передаются как зашифрованные JSON-кадры;
- данные (содержимое файла или список каталога) шифруются отдельным подключом,
  выведенным из ключа сессии, номера передачи и имени команды/пути;
- файлы хранятся в песочнице (--root), выход за её пределы запрещён.

Пароль по умолчанию — учебный (student/student); в реальной системе так делать
нельзя, как и использовать самодельный протокол вместо FTPS (RFC 4217) или SFTP.
"""

from __future__ import annotations

import argparse
import hmac
import json
import os
import secrets
import socket
import sys
import threading
from pathlib import Path, PurePosixPath
from typing import Any, Callable, Sequence

from crypto import AuthenticationError, open_json, open_sealed, seal, seal_json
from dh import DEFAULT_G, DEFAULT_P, validate_parameters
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
    perform_ephemeral_server_handshake,
)


class FTPPathError(ValueError):
    """Некорректный или недопустимый путь в песочнице FTP-сервера."""


def _reply(code: int, message: str, **extra: Any) -> dict[str, Any]:
    payload: dict[str, Any] = {"type": "reply", "code": code, "message": message}
    payload.update(extra)
    return payload


def _parse_args(args: Any) -> list[str]:
    if args is None:
        return []
    if not isinstance(args, list) or any(not isinstance(item, str) for item in args):
        raise ValueError("аргументы команды должны быть списком строк")
    return list(args)


class SecureFTPServer:
    """Многоклиентский учебный FTP-сервер с шифрованием каналов."""

    def __init__(
        self,
        host: str,
        port: int,
        root: str | os.PathLike[str],
        *,
        username: str = "student",
        password: str = "student",
        advertise_host: str | None = None,
        p: int = DEFAULT_P,
        g: int = DEFAULT_G,
        handshake_timeout: float = 10.0,
        idle_timeout: float = 60.0,
        data_timeout: float = 10.0,
        max_file_size: int = FTP_MAX_FILE_SIZE,
        logger: Callable[[str], None] | None = None,
    ) -> None:
        if not isinstance(host, str) or not host.strip():
            raise ValueError("адрес сервера должен быть непустой строкой")
        if not isinstance(username, str) or not username:
            raise ValueError("имя пользователя не должно быть пустым")
        if not isinstance(password, str) or not password:
            raise ValueError("пароль не должен быть пустым")
        if not 0 <= port <= 65535:
            raise ValueError("порт сервера вне диапазона 0..65535")
        if max_file_size <= 0:
            raise ValueError("максимальный размер файла должен быть положительным")
        validate_parameters(p, g)
        self.host = host
        self.username = username
        self.password = password
        self.p = p
        self.g = g
        self.handshake_timeout = float(handshake_timeout)
        self.idle_timeout = float(idle_timeout)
        self.data_timeout = float(data_timeout)
        self.max_file_size = int(max_file_size)
        self.root = Path(root).resolve()
        self.root.mkdir(parents=True, exist_ok=True)
        if not self.root.is_dir():
            raise ValueError(f"корень FTP-сервера не является каталогом: {self.root}")
        if advertise_host:
            self.advertise_host = advertise_host
        elif host in ("0.0.0.0", "::", ""):
            self.advertise_host = "127.0.0.1"
        else:
            self.advertise_host = host
        self._logger = logger or (lambda message: print(f"[ftp] {message}", flush=True))
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []
        self._threads_lock = threading.Lock()
        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            self.listener.bind((host, port))
            self.listener.listen(16)
            self.listener.settimeout(0.2)
        except OSError:
            self.listener.close()
            raise
        self.port = self.listener.getsockname()[1]

    def log(self, message: str) -> None:
        self._logger(message)

    def _spawn(self, target: Callable[..., None], *args: Any) -> threading.Thread:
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
            self._spawn(self._handle_client, conn, addr)

    # ---------- работа с песочницей ----------

    def _resolve(self, raw_path: str) -> tuple[Path, str]:
        """Преобразовать виртуальный путь FTP в реальный путь внутри root.

        Возвращает (абсолютный путь, нормализованный относительный POSIX-путь).
        """
        if not isinstance(raw_path, str):
            raise FTPPathError("путь должен быть строкой")
        text = raw_path.strip()
        if not text:
            text = "."
        if "\x00" in text or any(ord(ch) < 32 for ch in text):
            raise FTPPathError("путь содержит управляющие символы")
        text = text.replace("\\", "/")
        while text.startswith("/"):
            text = text[1:]
        if not text:
            text = "."
        pure = PurePosixPath(text)
        parts: list[str] = []
        for part in pure.parts:
            if part in ("", "."):
                continue
            if part == "..":
                raise FTPPathError("выход за пределы корневого каталога запрещён")
            if ":" in part:
                raise FTPPathError("двоеточие в имени файла запрещено")
            parts.append(part)
        relative = "/".join(parts) if parts else "."
        candidate = (self.root.joinpath(*parts)).resolve(strict=False)
        if candidate != self.root and self.root not in candidate.parents:
            raise FTPPathError("выход за пределы корневого каталога запрещён")
        return candidate, relative

    def _list_directory(self, raw_path: str) -> tuple[str, list[dict[str, Any]]]:
        directory, relative = self._resolve(raw_path)
        if not directory.exists():
            raise FileNotFoundError("каталог не найден")
        if not directory.is_dir():
            raise NotADirectoryError("указанный путь не является каталогом")
        entries: list[dict[str, Any]] = []
        for item in sorted(directory.iterdir(), key=lambda entry: entry.name.lower()):
            try:
                resolved = item.resolve()
            except OSError:
                continue
            if resolved != self.root and self.root not in resolved.parents:
                continue
            try:
                stat = item.stat()
            except OSError:
                continue
            entries.append(
                {
                    "name": item.name,
                    "path": item.relative_to(self.root).as_posix(),
                    "is_dir": item.is_dir(),
                    "size": stat.st_size if item.is_file() else 0,
                }
            )
        return relative, entries

    # ---------- передача данных ----------

    def _open_data_listener(self) -> tuple[socket.socket, int]:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            listener.bind((self.host, 0))
            listener.listen(1)
            listener.settimeout(self.data_timeout)
        except OSError:
            listener.close()
            raise
        return listener, listener.getsockname()[1]

    def _accept_data(self, listener: socket.socket) -> tuple[socket.socket, JsonConnection]:
        conn, _addr = listener.accept()
        conn.settimeout(self.data_timeout)
        return conn, JsonConnection(conn, max_frame=FTP_DATA_MAX_FRAME)

    def _handle_list(self, secure: SecureConnection, master: bytes, raw_path: str) -> None:
        try:
            relative, entries = self._list_directory(raw_path)
        except (FTPPathError, FileNotFoundError, NotADirectoryError, OSError) as error:
            secure.send(_reply(550, f"LIST не выполнен: {error}"))
            return
        listener, port = self._open_data_listener()
        token = secrets.token_hex(16)
        secure.send(
            _reply(
                150,
                "Открываю канал данных для списка",
                host=self.advertise_host,
                port=port,
                token=token,
                command="LIST",
                path=relative,
            )
        )
        try:
            data_conn, data_json = self._accept_data(listener)
        except (socket.timeout, OSError) as error:
            secure.send(_reply(425, f"не удалось открыть канал данных: {error}"))
            return
        finally:
            listener.close()
        try:
            key = transfer_key(master, token, "LIST", relative)
            data_json.send(seal_json(key, entries, aad=FTP_LIST_AAD))
            secure.send(_reply(226, "Список передан", count=len(entries)))
        except (OSError, ProtocolError, ValueError) as error:
            secure.send(_reply(426, f"передача списка прервана: {error}"))
        finally:
            data_json.close()

    def _handle_retr(self, secure: SecureConnection, master: bytes, raw_path: str) -> None:
        try:
            path, relative = self._resolve(raw_path)
        except FTPPathError as error:
            secure.send(_reply(550, f"RETR не выполнен: {error}"))
            return
        if not path.exists() or not path.is_file():
            secure.send(_reply(550, "файл не найден"))
            return
        try:
            size = path.stat().st_size
        except OSError as error:
            secure.send(_reply(550, f"не удалось прочитать файл: {error}"))
            return
        if size > self.max_file_size:
            secure.send(_reply(552, "файл превышает допустимый размер"))
            return
        listener, port = self._open_data_listener()
        token = secrets.token_hex(16)
        secure.send(
            _reply(
                150,
                "Открываю канал данных для файла",
                host=self.advertise_host,
                port=port,
                token=token,
                command="RETR",
                path=relative,
                size=size,
            )
        )
        try:
            data_conn, data_json = self._accept_data(listener)
        except (socket.timeout, OSError) as error:
            secure.send(_reply(425, f"не удалось открыть канал данных: {error}"))
            return
        finally:
            listener.close()
        try:
            payload = path.read_bytes()
            key = transfer_key(master, token, "RETR", relative)
            envelope = seal(key, payload, aad=ftp_retr_aad(relative))
            data_json.send(envelope)
            secure.send(_reply(226, "Файл передан", size=len(payload)))
        except (OSError, ProtocolError, ValueError) as error:
            secure.send(_reply(426, f"передача файла прервана: {error}"))
        finally:
            data_json.close()

    def _handle_stor(self, secure: SecureConnection, master: bytes, raw_path: str) -> None:
        try:
            path, relative = self._resolve(raw_path)
        except FTPPathError as error:
            secure.send(_reply(550, f"STOR не выполнен: {error}"))
            return
        if relative == ".":
            secure.send(_reply(550, "нельзя записать файл поверх корневого каталога"))
            return
        if path.exists() and path.is_dir():
            secure.send(_reply(550, "указанный путь является каталогом"))
            return
        parent = path.parent
        if not parent.exists() or not parent.is_dir():
            secure.send(_reply(550, "родительский каталог не существует"))
            return
        if parent.resolve() != self.root and self.root not in parent.resolve().parents:
            secure.send(_reply(550, "выход за пределы корневого каталога запрещён"))
            return
        listener, port = self._open_data_listener()
        token = secrets.token_hex(16)
        secure.send(
            _reply(
                150,
                "Открываю канал данных для приёма файла",
                host=self.advertise_host,
                port=port,
                token=token,
                command="STOR",
                path=relative,
            )
        )
        try:
            data_conn, data_json = self._accept_data(listener)
        except (socket.timeout, OSError) as error:
            secure.send(_reply(425, f"не удалось открыть канал данных: {error}"))
            return
        finally:
            listener.close()
        temp_path: Path | None = None
        try:
            envelope = data_json.recv()
            key = transfer_key(master, token, "STOR", relative)
            payload = open_sealed(key, envelope, aad=ftp_stor_aad(relative))
            if len(payload) > self.max_file_size:
                secure.send(_reply(552, "файл превышает допустимый размер"))
                return
            temp_path = parent / f".upload-{token}.tmp"
            temp_path.write_bytes(payload)
            os.replace(temp_path, path)
            temp_path = None
            secure.send(_reply(226, "Файл сохранён", size=len(payload)))
        except (AuthenticationError, OSError, ProtocolError, ValueError) as error:
            self.log(f"STOR {relative}: приём файла прерван: {error}")
            secure.send(_reply(426, f"приём файла прерван: {error}"))
        finally:
            if temp_path is not None:
                try:
                    temp_path.unlink()
                except OSError:
                    pass
            data_json.close()

    def _handle_dele(self, secure: SecureConnection, raw_path: str) -> None:
        try:
            path, relative = self._resolve(raw_path)
        except FTPPathError as error:
            secure.send(_reply(550, f"DELE не выполнен: {error}"))
            return
        if relative == "." or not path.exists() or not path.is_file():
            secure.send(_reply(550, "файл не найден"))
            return
        try:
            path.unlink()
        except OSError as error:
            secure.send(_reply(550, f"не удалось удалить файл: {error}"))
            return
        secure.send(_reply(250, "Файл удалён"))

    # ---------- управляющий канал ----------

    def _dispatch(
        self,
        secure: SecureConnection,
        master: bytes,
        state: dict[str, Any],
        name: str,
        args: list[str],
    ) -> bool:
        """Обработать команду; вернуть False, если клиент завершил сеанс."""
        upper = name.upper()
        if upper == "USER":
            if len(args) != 1 or not args[0]:
                secure.send(_reply(501, "синтаксис: USER имя"))
                return True
            state["username"] = args[0]
            state["authenticated"] = False
            secure.send(_reply(331, "Пользователь принят, требуется пароль"))
            return True
        if upper == "PASS":
            if state.get("username") is None:
                secure.send(_reply(503, "сначала выполните USER"))
                return True
            password = args[0] if len(args) == 1 else ""
            user_ok = hmac.compare_digest(str(state["username"]), self.username)
            pass_ok = hmac.compare_digest(password, self.password)
            if user_ok and pass_ok:
                state["authenticated"] = True
                secure.send(_reply(230, "Вход выполнен"))
            else:
                state["authenticated"] = False
                secure.send(_reply(530, "Неверное имя пользователя или пароль"))
            return True
        if upper == "QUIT":
            secure.send(_reply(221, "До свидания"))
            return False
        if upper == "NOOP":
            secure.send(_reply(200, "OK"))
            return True
        if not state.get("authenticated"):
            secure.send(_reply(530, "Требуется аутентификация"))
            return True
        if upper == "PWD":
            secure.send(_reply(257, "Текущий каталог", path="/"))
            return True
        if upper == "LIST":
            if len(args) > 1:
                secure.send(_reply(501, "синтаксис: LIST [путь]"))
                return True
            self._handle_list(secure, master, args[0] if args else ".")
            return True
        if upper == "RETR":
            if len(args) != 1:
                secure.send(_reply(501, "синтаксис: RETR файл"))
                return True
            self._handle_retr(secure, master, args[0])
            return True
        if upper == "STOR":
            if len(args) != 1:
                secure.send(_reply(501, "синтаксис: STOR файл"))
                return True
            self._handle_stor(secure, master, args[0])
            return True
        if upper == "DELE":
            if len(args) != 1:
                secure.send(_reply(501, "синтаксис: DELE файл"))
                return True
            self._handle_dele(secure, args[0])
            return True
        secure.send(_reply(502, f"Команда не реализована: {upper}"))
        return True

    def _handle_client(self, conn: socket.socket, addr: tuple[str, int]) -> None:
        json_conn = JsonConnection(conn)
        peer = f"{addr[0]}:{addr[1]}"
        try:
            json_conn.send(_reply(220, "Учебный защищённый FTP-сервер готов"))
            master = perform_ephemeral_server_handshake(json_conn, self.p, self.g)
            self.log(f"DH-рукопожатие с {peer} выполнено, ключ сессии выведен")
            conn.settimeout(self.idle_timeout)
            secure = SecureConnection(json_conn, master, FTP_CONTROL_AAD)
            state: dict[str, Any] = {"username": None, "authenticated": False}
            while not self._stop.is_set():
                frame = secure.recv()
                if frame.get("type") != "command":
                    secure.send(_reply(500, "ожидался кадр command"))
                    continue
                name = frame.get("name")
                if not isinstance(name, str) or not name:
                    secure.send(_reply(500, "не указано имя команды"))
                    continue
                try:
                    args = _parse_args(frame.get("args"))
                except ValueError as error:
                    secure.send(_reply(501, str(error)))
                    continue
                if not self._dispatch(secure, master, state, name, args):
                    break
        except (AuthenticationError, ConnectionClosed, ProtocolError, OSError, ValueError) as error:
            if not self._stop.is_set():
                self.log(f"сеанс {peer} завершён: {error}")
        finally:
            json_conn.close()
            self.log(f"соединение с {peer} закрыто")

    def shutdown(self) -> None:
        self._stop.set()
        try:
            self.listener.close()
        except OSError:
            pass
        current = threading.current_thread()
        with self._threads_lock:
            threads = list(self._threads)
        for thread in threads:
            if thread is not current and thread.is_alive():
                thread.join(timeout=0.3)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Учебный FTP-сервер с шифрованием (задание 6)")
    parser.add_argument("--host", default="127.0.0.1", help="адрес прослушивания")
    parser.add_argument("--port", type=int, default=2121, help="TCP-порт (0 — выбрать свободный)")
    parser.add_argument("--root", default="ftp_root", help="корневой каталог файлов (песочница)")
    parser.add_argument("--user", default="student", help="имя пользователя")
    parser.add_argument("--password", default="student", help="пароль (учебный)")
    parser.add_argument("--advertise-host", default=None, help="адрес, который сервер сообщает для канала данных")
    parser.add_argument("--max-file-size", type=int, default=FTP_MAX_FILE_SIZE, help="максимальный размер файла, байт")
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
    server: SecureFTPServer | None = None
    try:
        server = SecureFTPServer(
            args.host,
            args.port,
            args.root,
            username=args.user,
            password=args.password,
            advertise_host=args.advertise_host,
            max_file_size=args.max_file_size,
        )
    except (OSError, ValueError) as error:
        print(f"Ошибка: {error}", file=sys.stderr)
        return 2
    print(f"READY {args.host}:{server.port}", flush=True)
    print(f"[ftp] корень: {server.root}", flush=True)
    print(f"[ftp] пользователь: {args.user}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
