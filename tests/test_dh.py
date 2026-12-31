# -*- coding: utf-8 -*-
"""Тесты математики Диффи-Хеллмана, ключевых файлов и allowlist."""

from __future__ import annotations

import json
import tempfile
import unittest
from pathlib import Path

from dh import (
    DEFAULT_G,
    DEFAULT_P,
    Certificate,
    CertificateRejected,
    DHKeyPair,
    add_to_allowlist,
    check_certificate,
    generate_private_key,
    is_probable_prime,
    load_allowlist,
    load_allowlist_certificates,
    load_or_create_identity,
    public_key,
    save_allowlist,
    shared_secret,
    validate_parameters,
)


class DiffieHellmanMathTests(unittest.TestCase):
    def test_primality(self) -> None:
        for prime in (2, 3, 5, 7, 23, 1009, DEFAULT_P):
            self.assertTrue(is_probable_prime(prime), prime)
        for composite in (0, 1, 4, 6, 9, 15, 21, 25, 341, 561, 1105, DEFAULT_P - 2):
            self.assertFalse(is_probable_prime(composite), composite)

    def test_parameters_validation(self) -> None:
        validate_parameters(23, 5)
        validate_parameters(DEFAULT_P, DEFAULT_G)
        for p, g in ((4, 5), (21, 5), (23, 1), (23, 22), (23, 23), (True, 5), (23, False)):
            with self.assertRaises(ValueError):
                validate_parameters(p, g)

    def test_known_vector(self) -> None:
        # Учебный пример: p = 23, g = 5, a = 6, b = 15.
        a, b, p, g = 6, 15, 23, 5
        A = public_key(a, g, p)
        B = public_key(b, g, p)
        self.assertEqual(A, 8)
        self.assertEqual(B, 19)
        self.assertEqual(shared_secret(a, B, p), 2)
        self.assertEqual(shared_secret(b, A, p), 2)
        self.assertEqual(shared_secret(a, B, p), shared_secret(b, A, p))

    def test_generated_pair_shared_secret(self) -> None:
        alice = DHKeyPair.generate("alice")
        bob = DHKeyPair.generate("bob")
        self.assertEqual(alice.p, DEFAULT_P)
        self.assertEqual(alice.g, DEFAULT_G)
        self.assertEqual(alice.public, pow(alice.g, alice.private, alice.p))
        self.assertEqual(alice.shared_secret(bob.public), bob.shared_secret(alice.public))
        self.assertNotEqual(alice.private, bob.private)

    def test_private_key_range(self) -> None:
        values = {generate_private_key(23) for _ in range(30)}
        self.assertTrue(values)
        self.assertTrue(all(2 <= value <= 21 for value in values))
        self.assertGreater(len(values), 1)

    def test_trivial_and_invalid_values_rejected(self) -> None:
        with self.assertRaises(ValueError):
            shared_secret(6, 1, 23)
        with self.assertRaises(ValueError):
            shared_secret(6, 22, 23)
        with self.assertRaises(ValueError):
            shared_secret(1, 8, 23)
        with self.assertRaises(ValueError):
            public_key(1, 5, 23)
        with self.assertRaises(ValueError):
            public_key(6, 5, 21)

    def test_invalid_keypair_detected(self) -> None:
        with self.assertRaises(ValueError):
            DHKeyPair(name="bad", p=23, g=5, private=6, public=9)
        with self.assertRaises(ValueError):
            DHKeyPair(name="", p=23, g=5, private=6, public=8)


class KeyFileTests(unittest.TestCase):
    def test_certificate_roundtrip_and_fingerprint(self) -> None:
        alice = DHKeyPair.generate("alice")
        cert = alice.certificate()
        self.assertEqual(cert.fingerprint, alice.fingerprint)
        self.assertEqual(len(cert.fingerprint), 64)
        restored = Certificate.from_dict(cert.to_dict())
        self.assertEqual(restored, cert)
        self.assertEqual(restored.fingerprint, cert.fingerprint)
        other_public = 2 if cert.public != 2 else 3
        changed = Certificate(name="alice", p=cert.p, g=cert.g, public=other_public)
        self.assertNotEqual(changed.fingerprint, cert.fingerprint)

    def test_keypair_and_certificate_files_are_text_json(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            key_path = base / "keys" / "alice_key.json"
            public_path = base / "keys" / "alice_public.json"
            alice = DHKeyPair.generate("alice", p=23, g=5)
            alice.save(key_path)
            alice.certificate().save(public_path)
            self.assertIsInstance(key_path.read_text(encoding="utf-8"), str)
            private_data = json.loads(key_path.read_text(encoding="utf-8"))
            public_data = json.loads(public_path.read_text(encoding="utf-8"))
            self.assertEqual(private_data["type"], "dh-private-key")
            self.assertIn("private", private_data)
            self.assertIn("public", private_data)
            self.assertEqual(public_data["type"], "dh-public-key")
            self.assertNotIn("private", public_data)
            self.assertEqual(DHKeyPair.load(key_path), alice)
            self.assertEqual(Certificate.load(public_path), alice.certificate())

    def test_load_or_create_reuses_existing_key(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            key_path = Path(tmp) / "alice_key.json"
            public_path = Path(tmp) / "alice_public.json"
            first = load_or_create_identity(key_path, public_path, "alice", p=23, g=5)
            before_key = key_path.read_text(encoding="utf-8")
            before_public = public_path.read_text(encoding="utf-8")
            second = load_or_create_identity(key_path, public_path, None)
            self.assertEqual(first, second)
            self.assertEqual(key_path.read_text(encoding="utf-8"), before_key)
            self.assertEqual(public_path.read_text(encoding="utf-8"), before_public)
            # Если публичный файл удалён, он восстанавливается из ключевой пары.
            public_path.unlink()
            third = load_or_create_identity(key_path, public_path, "alice")
            self.assertEqual(third, first)
            self.assertEqual(Certificate.load(public_path), first.certificate())
            # Чужое имя для существующего ключа — ошибка.
            with self.assertRaises(ValueError):
                load_or_create_identity(key_path, public_path, "bob")

    def test_load_or_create_detects_public_file_substitution(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            key_path = Path(tmp) / "alice_key.json"
            public_path = Path(tmp) / "alice_public.json"
            alice = load_or_create_identity(key_path, public_path, "alice", p=23, g=5)
            bob = DHKeyPair.generate("alice")
            bob.certificate().save(public_path)
            with self.assertRaises(ValueError):
                load_or_create_identity(key_path, public_path, None)
            with self.assertRaises(ValueError):
                load_or_create_identity(key_path, public_path, None, create=False)
            self.assertEqual(DHKeyPair.load(key_path), alice)

    def test_missing_and_orphan_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            key_path = Path(tmp) / "missing_key.json"
            public_path = Path(tmp) / "missing_public.json"
            with self.assertRaises(ValueError):
                load_or_create_identity(key_path, public_path, "alice", create=False)
            # Публичный файл без приватного ключа — подозрительная ситуация.
            DHKeyPair.generate("alice", p=23, g=5).certificate().save(public_path)
            with self.assertRaises(ValueError):
                load_or_create_identity(key_path, public_path, "alice")
            with self.assertRaises(ValueError):
                load_or_create_identity(key_path, public_path, None, create=True)

    def test_bad_files_rejected(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            broken = base / "broken.json"
            broken.write_text("{not json", encoding="utf-8")
            with self.assertRaises(ValueError):
                DHKeyPair.load(broken)
            with self.assertRaises(ValueError):
                Certificate.load(broken)
            wrong_type = base / "wrong.json"
            wrong_type.write_text(json.dumps({"type": "other"}), encoding="utf-8")
            with self.assertRaises(ValueError):
                DHKeyPair.load(wrong_type)
            with self.assertRaises(ValueError):
                Certificate.load(wrong_type)
            with self.assertRaises(ValueError):
                Certificate.from_dict({"name": "x", "p": "0x17", "g": "0x5", "public": "0x1"})
            with self.assertRaises(ValueError):
                Certificate.from_dict({"name": "", "p": "0x17", "g": "0x5", "public": "0x8"})


class AllowlistTests(unittest.TestCase):
    def test_allowlist_roundtrip_and_checks(self) -> None:
        alice = DHKeyPair.generate("alice").certificate()
        bob = DHKeyPair.generate("bob").certificate()
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "allowlist.json"
            save_allowlist(path, [alice, bob])
            loaded = load_allowlist_certificates(path)
            self.assertEqual(loaded, [alice, bob])
            allow = load_allowlist(path)
            self.assertEqual(allow[alice.fingerprint], "alice")
            self.assertEqual(check_certificate(alice, allow), "alice")
            self.assertFalse(add_to_allowlist(path, alice))
            carol = DHKeyPair.generate("carol").certificate()
            self.assertTrue(add_to_allowlist(path, carol))
            self.assertEqual(len(load_allowlist(path)), 3)
            self.assertFalse(add_to_allowlist(path, carol))
            with self.assertRaises(ValueError):
                add_to_allowlist(path, Certificate(name="other", p=carol.p, g=carol.g, public=carol.public))

    def test_unknown_and_renamed_certificates_rejected(self) -> None:
        alice = DHKeyPair.generate("alice", p=23, g=5).certificate()
        bob = DHKeyPair.generate("bob", p=23, g=5).certificate()
        allow = {alice.fingerprint: "alice"}
        self.assertEqual(check_certificate(alice, allow), "alice")
        with self.assertRaises(CertificateRejected):
            check_certificate(bob, allow)
        renamed = Certificate(name="mallory", p=alice.p, g=alice.g, public=alice.public)
        with self.assertRaises(CertificateRejected):
            check_certificate(renamed, allow)

    def test_invalid_allowlist_files(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / "allowlist.json"
            path.write_text("[]", encoding="utf-8")
            with self.assertRaises(ValueError):
                load_allowlist_certificates(path)
            path.write_text(json.dumps({"type": "dh-allowlist", "version": 1, "certificates": "bad"}), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_allowlist_certificates(path)
            alice = DHKeyPair.generate("alice", p=23, g=5).certificate()
            payload = {
                "type": "dh-allowlist",
                "version": 1,
                "certificates": [alice.to_dict(), alice.to_dict()],
            }
            path.write_text(json.dumps(payload), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_allowlist_certificates(path)


if __name__ == "__main__":
    unittest.main()
