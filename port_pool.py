#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""Пул TCP-портов для дополнительного задания 5.

Пул заранее знает диапазон портов, потокобезопасно выдаёт свободный порт вместе с
уже привязанным и прослушиваемым сокетом (lease) и возвращает порт обратно после
освобождения. Если свободных портов нет, acquire() может подождать заданный timeout
или выбросить NoPortsAvailable.
"""

from __future__ import annotations

import socket
import threading
import time
from collections import deque
from typing import Iterable


class PortPoolError(RuntimeError):
    """Базовая ошибка пула портов."""


class NoPortsAvailable(PortPoolError):
    """В пуле нет свободных (или доступных для привязки) портов."""


class PortPoolClosed(PortPoolError):
    """Пул портов уже закрыт."""


class PortLease:
    """Выданный пулом порт с прослушиваемым сокетом; освобождается через release()."""

    def __init__(self, pool: "PortPool", port: int, listener: socket.socket) -> None:
        self._pool = pool
        self._port = port
        self._listener = listener
        self._released = False
        self._lock = threading.Lock()

    @property
    def port(self) -> int:
        return self._port

    @property
    def listener(self) -> socket.socket:
        if self._released:
            raise PortPoolError("порт уже освобождён")
        return self._listener

    @property
    def released(self) -> bool:
        return self._released

    def _invalidate(self) -> None:
        """Закрыть сокет (вызывается пулом при shutdown или из release)."""
        with self._lock:
            if self._released:
                return
            self._released = True
            try:
                self._listener.close()
            except OSError:
                pass

    def release(self) -> None:
        """Закрыть прослушиваемый сокет и вернуть порт в пул (идемпотентно)."""
        with self._lock:
            if self._released:
                return
            self._released = True
            try:
                self._listener.close()
            except OSError:
                pass
        self._pool._release(self._port, self)

    def __enter__(self) -> "PortLease":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.release()


class PortPool:
    """Потокобезопасный пул TCP-портов на заданном адресе."""

    def __init__(self, host: str, ports: Iterable[int]) -> None:
        if not isinstance(host, str) or not host.strip():
            raise ValueError("адрес пула должен быть непустой строкой")
        values = list(ports)
        if not values:
            raise ValueError("список портов пула не должен быть пустым")
        seen: set[int] = set()
        for port in values:
            if isinstance(port, bool) or not isinstance(port, int):
                raise ValueError("номер порта должен быть целым числом")
            if not 1 <= port <= 65535:
                raise ValueError(f"номер порта {port} вне диапазона 1..65535")
            if port in seen:
                raise ValueError(f"порт {port} указан в пуле повторно")
            seen.add(port)
        self.host = host
        self._ports = tuple(sorted(seen))
        self._free: deque[int] = deque(self._ports)
        self._failed: set[int] = set()
        self._active: dict[int, PortLease] = {}
        self._closed = False
        self._condition = threading.Condition()

    @property
    def ports(self) -> tuple[int, ...]:
        return self._ports

    @property
    def available(self) -> int:
        with self._condition:
            return len(self._free)

    @property
    def active_count(self) -> int:
        with self._condition:
            return len(self._active)

    @property
    def closed(self) -> bool:
        with self._condition:
            return self._closed

    def _bind_listener(self, port: int) -> socket.socket:
        listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            listener.bind((self.host, port))
            listener.listen(8)
        except OSError:
            try:
                listener.close()
            except OSError:
                pass
            raise
        return listener

    def acquire(self, timeout: float | None = None) -> PortLease:
        """Выдать свободный порт; при отсутствии свободных ждать до timeout секунд."""
        if timeout is not None:
            if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
                raise ValueError("timeout должен быть числом или None")
            if timeout < 0:
                raise ValueError("timeout не может быть отрицательным")
        deadline = None if timeout is None else time.monotonic() + timeout
        while True:
            with self._condition:
                if self._closed:
                    raise PortPoolClosed("пул портов закрыт")
                if not self._free:
                    if len(self._failed) >= len(self._ports):
                        raise NoPortsAvailable("все порты пула недоступны для привязки")
                    if deadline is not None:
                        remaining = deadline - time.monotonic()
                        if remaining <= 0:
                            raise NoPortsAvailable(
                                f"нет свободных портов в пуле (всего {len(self._ports)}, "
                                f"занято {len(self._active)}, недоступно {len(self._failed)})"
                            )
                        self._condition.wait(remaining)
                    else:
                        self._condition.wait()
                    continue
                port = self._free.popleft()
            try:
                listener = self._bind_listener(port)
            except OSError:
                with self._condition:
                    self._failed.add(port)
                    self._condition.notify_all()
                continue
            lease = PortLease(self, port, listener)
            with self._condition:
                if self._closed:
                    lease._invalidate()
                    raise PortPoolClosed("пул портов закрыт")
                self._active[port] = lease
            return lease

    def _release(self, port: int, lease: PortLease) -> None:
        with self._condition:
            if self._active.get(port) is lease:
                del self._active[port]
                if not self._closed:
                    self._free.append(port)
                self._condition.notify_all()

    def close(self) -> None:
        """Закрыть пул: запретить выдачу и закрыть сокеты всех активных lease."""
        with self._condition:
            if self._closed:
                return
            self._closed = True
            leases = list(self._active.values())
            self._active.clear()
            self._free.clear()
            self._condition.notify_all()
        for lease in leases:
            lease._invalidate()

    def __enter__(self) -> "PortPool":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.close()


__all__ = [
    "PortPoolError",
    "NoPortsAvailable",
    "PortPoolClosed",
    "PortLease",
    "PortPool",
]
