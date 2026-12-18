"""Testy unikalnosci par (SHA-256(klucz), nonce) w AES-256-GCM dla skroconych M2 i M4 (w tym po reset() pul)."""

from __future__ import annotations

import hashlib
import inspect
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM as _RealAESGCM

import hybrid2.benchmarks as bench_mod
import hybrid2.h1_common as h1_mod
import hybrid2.session as session_mod
from hybrid2.benchmarks import BenchConfig, bench_dataplane, bench_smart_grid
from hybrid2.h1_common import KB, NonceAuditLog
from hybrid2.pqc_kem import EQRNGPool
from hybrid2.qkd_kms import KEY_SIZE_B, QKDBytePool, QKDLink, load_key_material
from hybrid2.session import rekey_from_qkd

DATA_DIR = Path(__file__).resolve().parents[1] / "Data"


class _AESGCMRecorder:
    """Przechwytuje kazde fizyczne wywolanie AESGCM.encrypt i AESGCM.encrypt_into."""

    def __init__(self) -> None:
        self.seen: set[tuple[bytes, bytes]] = set()
        self.records = 0
        self.duplicates = 0

    def observe(self, key: bytes, nonce: bytes) -> None:
        token = (hashlib.sha256(key).digest(), bytes(nonce))
        self.records += 1
        if token in self.seen:
            self.duplicates += 1
        else:
            self.seen.add(token)

    def wrap_cls(self):
        recorder = self

        class TrackedAESGCM:
            def __init__(self, key: bytes):
                self._key = bytes(key)
                self._inner = _RealAESGCM(self._key)

            def encrypt(self, nonce: bytes, data: bytes, associated_data: bytes | None) -> bytes:
                recorder.observe(self._key, nonce)
                return self._inner.encrypt(nonce, data, associated_data)

            def encrypt_into(self, nonce: bytes, data: bytes, associated_data: bytes | None, buf) -> int:
                recorder.observe(self._key, nonce)
                return self._inner.encrypt_into(nonce, data, associated_data, buf)

            def decrypt(self, nonce: bytes, data: bytes, associated_data: bytes | None) -> bytes:
                return self._inner.decrypt(nonce, data, associated_data)

            def decrypt_into(self, nonce: bytes, data: bytes, associated_data: bytes | None, buf) -> int:
                return self._inner.decrypt_into(nonce, data, associated_data, buf)

        return TrackedAESGCM


def _install_recorder(monkeypatch: pytest.MonkeyPatch) -> _AESGCMRecorder:
    rec = _AESGCMRecorder()
    tracked = rec.wrap_cls()
    monkeypatch.setattr(bench_mod, "AESGCM", tracked)
    monkeypatch.setattr(h1_mod, "AESGCM", tracked)
    monkeypatch.setattr(session_mod, "AESGCM", tracked)
    return rec


def _small_pools(n_qkd_keys: int = 16, n_eqrng_epochs: int = 12) -> tuple[QKDLink, QKDBytePool, EQRNGPool]:
    """Male wycinki rzeczywistych pul, aby wymusic wielokrotne reset() w krotkim tescie."""
    raw, ids = load_key_material(DATA_DIR)
    short_raw = raw[:n_qkd_keys * KEY_SIZE_B]
    short_ids = ids[:n_qkd_keys]
    link = QKDLink(short_raw, short_ids, "pytest-short-kms")
    otp_pool = QKDBytePool(raw[:160 * 8], "pytest-short-otp")
    eq_raw = (DATA_DIR / "pool_5q.bin").read_bytes()[:96 * n_eqrng_epochs]
    eq_pool = EQRNGPool.from_bytes(eq_raw, "pytest-short-eqrng")
    return link, otp_pool, eq_pool


def test_rekey_from_qkd_after_kms_reset_never_reuses_key_nonce(monkeypatch: pytest.MonkeyPatch) -> None:
    rec = _install_recorder(monkeypatch)
    link, _, _ = _small_pools(n_qkd_keys=4, n_eqrng_epochs=4)
    for cycle in range(3):
        if cycle > 0:
            link.reset("pytest-rekey-reset")
        for _ in range(4):
            aead_a, iv_a, aead_b, iv_b, _ = rekey_from_qkd(link, b"same-ctx")
            nonce = (iv_a ^ 0).to_bytes(12, "big")
            ct = aead_a.encrypt(nonce, b"payload", b"aad")
            assert aead_b.decrypt((iv_b ^ 0).to_bytes(12, "big"), ct, b"aad") == b"payload"
    assert link.reset_count == 2
    assert rec.records == 12
    assert rec.duplicates == 0, f"wykryto {rec.duplicates} powtorzen par (klucz, nonce) po reset() KMS"


def test_short_m2_dataplane_no_nonce_reuse(monkeypatch: pytest.MonkeyPatch) -> None:
    rec = _install_recorder(monkeypatch)
    link, _, eq_pool = _small_pools(n_qkd_keys=6, n_eqrng_epochs=6)
    cfg = BenchConfig(
        n=10, warmup=3, n_frames=10, n_frames_pqc=10,
        dataplane_bytes=128 * KB, dataplane_reps=2, rekey_periods=(None, 32 * KB),
    )
    audit = NonceAuditLog()
    dp_kwargs = {"audit": audit} if "audit" in inspect.signature(bench_dataplane).parameters else {}
    rows = bench_dataplane(link, eq_pool, cfg, **dp_kwargs)
    assert len(rows) == 5
    assert link.reset_count >= 1
    assert eq_pool.reset_count >= 1
    assert rec.duplicates == 0, (
        f"M2 dataplane powtorzyl pare (klucz, nonce) {rec.duplicates} razy na {rec.records} szyfrowan"
    )
    if dp_kwargs:
        assert audit.duplicates == 0
        assert audit.records == rec.records


def test_short_m4_smart_grid_no_nonce_reuse(monkeypatch: pytest.MonkeyPatch) -> None:
    rec = _install_recorder(monkeypatch)
    link, otp_pool, eq_pool = _small_pools(n_qkd_keys=16, n_eqrng_epochs=12)
    cfg = BenchConfig(
        n=10, warmup=3, n_frames=25, n_frames_pqc=30,
        dataplane_bytes=64 * KB, dataplane_reps=2, rekey_periods=(None, 32 * KB),
    )
    audit = NonceAuditLog()
    kwargs = {"audit": audit} if "audit" in inspect.signature(bench_smart_grid).parameters else {}
    rows = bench_smart_grid(link, otp_pool, eq_pool, cfg, 423.11, **kwargs)
    assert len(rows) == 6
    assert link.reset_count >= 1, "test powinien wymusic co najmniej 1 reset KMS w M4"
    assert eq_pool.reset_count >= 1, "test powinien wymusic co najmniej 1 reset EQRNG w M4"
    assert rec.duplicates == 0, (
        f"M4 Smart Grid powtorzyl pare (klucz, nonce) {rec.duplicates} razy na {rec.records} szyfrowan"
    )
    if kwargs:
        assert audit.duplicates == 0
        assert audit.records == rec.records


def test_short_m2_and_m4_combined_no_nonce_reuse(monkeypatch: pytest.MonkeyPatch) -> None:
    rec = _install_recorder(monkeypatch)
    link, otp_pool, eq_pool = _small_pools(n_qkd_keys=16, n_eqrng_epochs=12)
    cfg = BenchConfig(
        n=10, warmup=3, n_frames=20, n_frames_pqc=25,
        dataplane_bytes=128 * KB, dataplane_reps=2, rekey_periods=(None, 64 * KB, 32 * KB),
    )
    audit = NonceAuditLog()
    dp_kwargs = {"audit": audit} if "audit" in inspect.signature(bench_dataplane).parameters else {}
    sg_kwargs = {"audit": audit} if "audit" in inspect.signature(bench_smart_grid).parameters else {}

    dp_rows = bench_dataplane(link, eq_pool, cfg, **dp_kwargs)
    sg_rows = bench_smart_grid(link, otp_pool, eq_pool, cfg, 423.11, **sg_kwargs)

    assert len(dp_rows) == 9
    assert len(sg_rows) == 6
    assert link.reset_count >= 2, "test powinien wymusic wielokrotne odtworzenia KMS"
    assert eq_pool.reset_count >= 2, "test powinien wymusic wielokrotne odtworzenia EQRNG"
    assert rec.duplicates == 0, (
        f"M2+M4 powtorzyly pare (klucz, nonce) {rec.duplicates} razy na {rec.records} szyfrowan"
    )
    if dp_kwargs and sg_kwargs:
        assert audit.duplicates == 0
        assert audit.records == rec.records
