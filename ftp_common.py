#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Общие константы и вывод подключей для учебного защищённого FTP."""

from __future__ import annotations

from crypto import derive_subkey
from protocol import FTP_DATA_LABEL

FTP_MAX_FILE_SIZE = 4 * 1024 * 1024
FTP_DATA_MAX_FRAME = 16 * 1024 * 1024


def transfer_key(master: bytes, token: str, command: str, relative_path: str) -> bytes:
    """Вывести отдельный подключ для одной передачи данных.

    Подключ зависит от ключа управляющей сессии, случайного токена передачи,
    имени команды (LIST/RETR/STOR) и нормализованного пути. Поэтому переданный
    конверт нельзя переставить в другую команду или использовать с другим токеном.
    """
    label = (
        FTP_DATA_LABEL
        + b"|"
        + token.encode("ascii")
        + b"|"
        + command.encode("ascii")
        + b"|"
        + relative_path.encode("utf-8")
    )
    return derive_subkey(master, label)


__all__ = ["FTP_MAX_FILE_SIZE", "FTP_DATA_MAX_FRAME", "transfer_key"]
