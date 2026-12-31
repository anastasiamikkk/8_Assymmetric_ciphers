# -*- coding: utf-8 -*-
"""Вспомогательные функции тестов: свободные порты, серверный поток, ожидание."""

from __future__ import annotations

import socket
import threading
import time
from typing import Any, Callable


def free_ports(count: int) -> list[int]:
    """Вернуть count различных свободных TCP-портов на 127.0.0.1."""
    sockets: list[socket.socket] = []
    ports: list[int] = []
    try:
        for _ in range(count):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.bind(("127.0.0.1", 0))
            ports.append(sock.getsockname()[1])
            sockets.append(sock)
    finally:
        for sock in sockets:
            sock.close()
    return ports


class RunningServer:
    """Запустить сервер с serve_forever() в фоновом потоке и корректно остановить."""

    def __init__(self, server: Any) -> None:
        self.server = server
        self.thread = threading.Thread(target=server.serve_forever, daemon=True)
        self.error: BaseException | None = None

    def _run(self) -> None:
        try:
            self.server.serve_forever()
        except BaseException as error:  # noqa: BLE001 - сохраняем для теста
            self.error = error

    def __enter__(self) -> "RunningServer":
        self.thread = threading.Thread(target=self._run, daemon=True)
        self.thread.start()
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.server.shutdown()
        self.thread.join(timeout=5.0)
        if self.error is not None and exc_type is None:
            raise AssertionError(f"сервер завершился с ошибкой: {self.error!r}") from self.error


def wait_until(predicate: Callable[[], bool], timeout: float = 3.0, interval: float = 0.01) -> bool:
    """Ждать выполнения условия, но не дольше timeout секунд."""
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(interval)
    return predicate()
