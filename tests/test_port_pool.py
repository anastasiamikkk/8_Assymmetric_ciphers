# -*- coding: utf-8 -*-
"""Тесты пула TCP-портов (дополнительное задание 5)."""

from __future__ import annotations

import socket
import threading
import unittest

from port_pool import NoPortsAvailable, PortPool, PortPoolClosed, PortPoolError
from tests.helpers import free_ports


class PortPoolTests(unittest.TestCase):
    def test_acquire_release_and_reuse(self) -> None:
        ports = free_ports(3)
        pool = PortPool("127.0.0.1", ports)
        try:
            self.assertEqual(pool.ports, tuple(sorted(ports)))
            self.assertEqual(pool.available, 3)
            leases = [pool.acquire(timeout=0.5) for _ in range(3)]
            self.assertEqual({lease.port for lease in leases}, set(ports))
            self.assertEqual(pool.active_count, 3)
            self.assertEqual(pool.available, 0)
            for lease in leases:
                self.assertEqual(lease.listener.getsockname()[1], lease.port)
                self.assertTrue(lease.listener.getsockname()[1] in ports)
            with self.assertRaises(NoPortsAvailable):
                pool.acquire(timeout=0.05)
            first = leases[0]
            first_port = first.port
            first.release()
            first.release()  # повторное освобождение безопасно
            self.assertEqual(pool.available, 1)
            reused = pool.acquire(timeout=0.5)
            self.assertEqual(reused.port, first_port)
            reused.release()
            for lease in leases[1:]:
                lease.release()
            self.assertEqual(pool.active_count, 0)
            self.assertEqual(pool.available, 3)
        finally:
            pool.close()

    def test_context_manager_and_close(self) -> None:
        ports = free_ports(1)
        with PortPool("127.0.0.1", ports) as pool:
            with pool.acquire(timeout=0.5) as lease:
                self.assertEqual(lease.port, ports[0])
                self.assertFalse(lease.released)
            self.assertTrue(lease.released)
            self.assertEqual(pool.available, 1)
            held = pool.acquire(timeout=0.5)
            self.assertEqual(pool.available, 0)
        self.assertTrue(pool.closed)
        with self.assertRaises(PortPoolClosed):
            pool.acquire(timeout=0.1)
        with self.assertRaises(PortPoolError):
            _ = held.listener
        held.release()  # после close безопасно

    def test_unavailable_port_is_skipped(self) -> None:
        occupied, free = free_ports(2)
        blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        blocker.bind(("127.0.0.1", occupied))
        blocker.listen(1)
        pool = PortPool("127.0.0.1", [occupied, free])
        try:
            lease = pool.acquire(timeout=0.5)
            self.assertEqual(lease.port, free)
            with self.assertRaises(NoPortsAvailable):
                pool.acquire(timeout=0.05)
            lease.release()
            second = pool.acquire(timeout=0.5)
            self.assertEqual(second.port, free)
            second.release()
        finally:
            pool.close()
            blocker.close()

    def test_invalid_configuration(self) -> None:
        with self.assertRaises(ValueError):
            PortPool("", [9000])
        with self.assertRaises(ValueError):
            PortPool("127.0.0.1", [])
        with self.assertRaises(ValueError):
            PortPool("127.0.0.1", [9000, 9000])
        with self.assertRaises(ValueError):
            PortPool("127.0.0.1", [0])
        with self.assertRaises(ValueError):
            PortPool("127.0.0.1", [70000])
        with self.assertRaises(ValueError):
            PortPool("127.0.0.1", [True])  # type: ignore[list-item]
        pool = PortPool("127.0.0.1", free_ports(1))
        try:
            with self.assertRaises(ValueError):
                pool.acquire(timeout=-1)
            with self.assertRaises(ValueError):
                pool.acquire(timeout=True)  # type: ignore[arg-type]
        finally:
            pool.close()

    def test_concurrent_acquire_gives_unique_ports(self) -> None:
        ports = free_ports(4)
        pool = PortPool("127.0.0.1", ports)
        barrier = threading.Barrier(4)
        results: list[int] = []
        errors: list[BaseException] = []
        lock = threading.Lock()

        def worker() -> None:
            try:
                barrier.wait(timeout=2.0)
                with pool.acquire(timeout=1.0) as lease:
                    with lock:
                        results.append(lease.port)
                    barrier.wait(timeout=2.0)
            except BaseException as error:  # noqa: BLE001
                with lock:
                    errors.append(error)

        try:
            threads = [threading.Thread(target=worker, daemon=True) for _ in range(4)]
            for thread in threads:
                thread.start()
            for thread in threads:
                thread.join(timeout=5.0)
            self.assertFalse(errors, errors)
            self.assertEqual(sorted(results), sorted(ports))
            self.assertEqual(pool.available, 4)
        finally:
            pool.close()


if __name__ == "__main__":
    unittest.main()
