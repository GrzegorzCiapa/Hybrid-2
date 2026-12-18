"""Pomiary M1-M4. Statystyki sesji i rotacji biora sie z rozkladu total_ns pojedynczej proby.

M3 trzyma jeden klucz AES-256-GCM na caly pomiar danego bufora i tylko zwieksza seq.
M2 i M4 separuja klucze oraz IV miedzy seriami, wariantami i powtorzeniami (HKDF z etykieta serii
oraz licznikiem odtworzen puli KMS/EQRNG). Resety pul i audyt par (klucz, nonce) sa poza stoperem.
"""

from __future__ import annotations

import gc
import logging
import os
import sys
import time
from dataclasses import dataclass
from typing import Callable

import numpy as np
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .h1_common import (KB, MB, RECORD_16K, SMART_GRID_FRAME, SMART_GRID_LIMIT_US, SMART_GRID_RATE_HZ, NonceAuditLog,
                        OTPCipher, RecordProtector, TrafficKeys, _size_short, hkdf_expand_label, measure_ns,
                        quiet_measurement_window, summarize, tls13_traffic_keys, tls_record_aad)
from .pqc_kem import POOL_BYTES, ClassicalA2, EQRNGPool, PQC_KEM, PQC_SIG
from .qkd_kms import KEY_SIZE_B, QKDBytePool, QKDLink
from .session import (classical_a2_handshake, hybrid_qkd_pqc_handshake, pqc_only_handshake, qkd_psk_handshake,
                      rekey_from_qkd, rekey_hybrid_qkd_pqc, rekey_mlkem_only)

log = logging.getLogger("hybrid2.bench")

EQRNG_EPOCH_B = 96
SESSION = b"H2-m1"


@dataclass
class BenchConfig:
    n: int = 1000
    warmup: int = 50
    n_frames: int = 10000
    n_frames_pqc: int = 3000
    dataplane_bytes: int = 256 * MB
    dataplane_reps: int = 5
    rekey_periods: tuple = (None, 64 * MB, 16 * MB, MB, 256 * KB)
    hash_alg: str = "sha384"
    kems: tuple = ("ML-KEM-768", "ML-KEM-1024")


def ensure_keys(link: QKDLink, need: int, reason: str) -> Callable[[], None]:
    """Hak `before` (poza oknem pomiaru): gdy w buforze KMS brakuje `need` kluczy, jawny reset (tylko benchmark)."""
    def before() -> None:
        if link.keys_remaining < need:
            link.reset(reason)
    return before


def ensure_bytes(pool: QKDBytePool, need: int, reason: str) -> Callable[[], None]:
    def before() -> None:
        if pool.bytes_remaining < need:
            pool.reset(0, reason=reason)
    return before


def ensure_eqrng(pool: EQRNGPool, need: int, reason: str) -> Callable[[], None]:
    def before() -> None:
        if pool.bytes_remaining < need:
            pool.reset(reason)
    return before


def _row(ns: np.ndarray, **fields) -> dict:
    st = summarize(ns)
    out = {**fields, "zrodlo": "zmierzone", **st}
    if "handshakes_per_s" not in out and "ops_per_s" not in out:
        out["ops_per_s"] = 1e6 / st["mean_us"]
    return out


def _total_ns(fn: Callable[[], object], n: int, warmup: int, before: Callable[[], None] | None = None) -> np.ndarray:
    """Rozklad total_ns. `before` (reset puli) jest poza t_wall_ns zapisanym w wyniku."""
    for _ in range(warmup):
        if before:
            before()
        with quiet_measurement_window():
            fn()
    out = np.empty(n, dtype=np.int64)
    gc.collect()
    gc.disable()
    try:
        for i in range(n):
            if before:
                before()
            with quiet_measurement_window():
                out[i] = fn().total_ns
    finally:
        gc.enable()
    return out


def _log_dist(kind: str, name: str, st: dict, per_s: float) -> None:
    log.info("  %-16s %-18s mediana %8.1f us  p95 %8.1f  p99 %8.1f  max %8.1f  %8.0f /s",
             kind, name, st["median_us"], st["p95_us"], st["p99_us"], st["max_us"], per_s)


# M1

def bench_session(link: QKDLink, eq: EQRNGPool,
                  cfg: BenchConfig) -> tuple[dict, list[dict], list[dict], np.ndarray, list[dict], dict[str, float]]:
    alg = cfg.hash_alg
    kem768, kem1024 = PQC_KEM("ML-KEM-768", eq), PQC_KEM("ML-KEM-1024", eq)
    dsa65, dsa87 = PQC_SIG("ML-DSA-65", eq), PQC_SIG("ML-DSA-87", eq)
    pk65, _ = dsa65.keygen()
    pk87, _ = dsa87.keygen()
    a2 = ClassicalA2()
    a2_sign_sk = ec.generate_private_key(a2.curve)
    kem = {"ML-KEM-768": kem768, "ML-KEM-1024": kem1024}
    dsa = {"ML-DSA-65": (dsa65, pk65), "ML-DSA-87": (dsa87, pk87)}

    def take(fn, keys: int, entropy: int, reason: str) -> np.ndarray:
        before = ensure_keys(link, keys, reason) if keys else None
        eq_before = ensure_eqrng(eq, entropy, reason) if entropy else None

        def ready() -> None:
            if before:
                before()
            if eq_before:
                eq_before()

        return _total_ns(fn, cfg.n, cfg.warmup, ready if (before or eq_before) else None)

    handshakes = []

    def add_hs(suite: str, label: str, fn, qkd: int, entropy: int, phases: dict | None = None) -> None:
        ns = take(fn, 1 if qkd else 0, entropy, f"benchmark M1 {suite}")
        per_s = 1e6 / float(ns.mean() / 1e3)
        row = _row(ns, suite=suite, label=label, hash_alg=alg, qkd_key_B_per_session=qkd,
                   eqrng_B_per_session=entropy, handshakes_per_s=per_s, sessions_per_s=per_s)
        if phases:
            row.update(phases)
        handshakes.append(row)
        _log_dist("M1", suite, row, per_s)

    before_q = ensure_keys(link, 1, "benchmark M1 handshake PSK")
    for _ in range(cfg.warmup):
        before_q()
        with quiet_measurement_window():
            qkd_psk_handshake(link, hash_alg=alg)
    kme_ns = np.empty(cfg.n, np.int64)
    ks_ns = np.empty(cfg.n, np.int64)
    bf_ns = np.empty(cfg.n, np.int64)
    tot_ns = np.empty(cfg.n, np.int64)
    gc.collect()
    gc.disable()
    try:
        for i in range(cfg.n):
            before_q()
            with quiet_measurement_window():
                result = qkd_psk_handshake(link, hash_alg=alg)
            tot_ns[i] = result.total_ns
            kme_ns[i], ks_ns[i], bf_ns[i] = result.t_kme_ns, result.t_keyschedule_ns, result.t_binder_finished_ns
    finally:
        gc.enable()
    phases = {
        "kme_median_us": float(np.median(kme_ns) / 1e3), "kme_mean_us": float(kme_ns.mean() / 1e3),
        "keyschedule_median_us": float(np.median(ks_ns) / 1e3), "keyschedule_mean_us": float(ks_ns.mean() / 1e3),
        "binder_finished_median_us": float(np.median(bf_ns) / 1e3),
        "binder_finished_mean_us": float(bf_ns.mean() / 1e3),
        "kme_p95_us": float(np.percentile(kme_ns, 95) / 1e3),
        "keyschedule_p95_us": float(np.percentile(ks_ns, 95) / 1e3),
        "binder_finished_p95_us": float(np.percentile(bf_ns, 95) / 1e3),
        "mode": "psk_ke", "note": "Mediana, p95, p99 i max pochodza z total_ns, nie z sumy median faz.",
    }
    add_ns = _row(tot_ns, suite="H2-QKD", label="TLS 1.3 PSK (psk_ke) z kluczem QKD Clavis II",
                  hash_alg=alg, qkd_key_B_per_session=KEY_SIZE_B, eqrng_B_per_session=0,
                  handshakes_per_s=1e6 / float(tot_ns.mean() / 1e3),
                  sessions_per_s=1e6 / float(tot_ns.mean() / 1e3), **phases)
    # add_hs loguje; ten wiersz jest juz policzony, wiec dopisujemy go i logujemy recznie na poczatku listy.
    handshakes.insert(0, add_ns)
    _log_dist("M1", "H2-QKD", add_ns, add_ns["handshakes_per_s"])

    add_hs("A2", "ECDH P-256 + ECDSA P-256",
           lambda: classical_a2_handshake(a2, hash_alg=alg, sign_sk=a2_sign_sk), 0, 0)
    add_hs("H1-MLKEM-L3", "ML-KEM-768 + ML-DSA-65",
           lambda: pqc_only_handshake(kem768, dsa65, alg, cert_pk=pk65, session_id=SESSION), 0, 128)
    add_hs("H1-MLKEM-L5", "ML-KEM-1024 + ML-DSA-87",
           lambda: pqc_only_handshake(kem1024, dsa87, alg, cert_pk=pk87, session_id=SESSION), 0, 128)
    add_hs("H2-HYB-L3", "psk_dhe_ke ML-KEM-768",
           lambda: hybrid_qkd_pqc_handshake(link, kem768, hash_alg=alg, session_id=SESSION), 32, 96)
    add_hs("H2-HYB-L5", "psk_dhe_ke ML-KEM-1024",
           lambda: hybrid_qkd_pqc_handshake(link, kem1024, hash_alg=alg, session_id=SESSION), 32, 96)
    add_hs("H2-HYB-L3+DSA", "psk_dhe_ke ML-KEM-768 + ML-DSA-65",
           lambda: hybrid_qkd_pqc_handshake(link, kem768, dsa65, alg, with_cert=True, cert_pk=pk65, session_id=SESSION),
           32, 128)
    add_hs("H2-HYB-L5+DSA", "psk_dhe_ke ML-KEM-1024 + ML-DSA-87",
           lambda: hybrid_qkd_pqc_handshake(link, kem1024, dsa87, alg, with_cert=True, cert_pk=pk87, session_id=SESSION),
           32, 128)

    elementary = []
    rk = measure_ns(lambda: rekey_from_qkd(link, b"rekey", alg), cfg.n, cfg.warmup,
                    ensure_keys(link, 1, "benchmark M1 rekey_from_qkd"))
    elementary.append(_row(rk, suite="rekey_from_qkd", operation="rekey_from_qkd (KME A+B, HKDF obie strony, AESGCM x2)",
                           kem="QKD", qkd_key_B=KEY_SIZE_B, eqrng_B=0, ops_per_s=1e6 / float(rk.mean() / 1e3)))
    _log_dist("M1", "rekey_from_qkd", elementary[-1], elementary[-1]["ops_per_s"])

    for level, kname in (("L3", "ML-KEM-768"), ("L5", "ML-KEM-1024")):
        chain = os.urandom(48)
        ns = take(lambda kname=kname, chain=chain: rekey_mlkem_only(kem[kname], chain, SESSION, 1, alg),
                  0, EQRNG_EPOCH_B, f"benchmark M1 rekey_mlkem {level}")
        elementary.append(_row(ns, suite=f"rekey_mlkem_{level}", operation=f"rekey_mlkem_only {kname}",
                               kem=kname, qkd_key_B=0, eqrng_B=EQRNG_EPOCH_B,
                               ops_per_s=1e6 / float(ns.mean() / 1e3)))
        _log_dist("M1", f"rekey_mlkem_{level}", elementary[-1], elementary[-1]["ops_per_s"])
        hs = hybrid_qkd_pqc_handshake(link, kem[kname], hash_alg=alg, session_id=SESSION)
        ns = take(lambda kname=kname, chain=hs.chain_secret: rekey_hybrid_qkd_pqc(
            link, kem[kname], chain, SESSION, 1, alg), 1, EQRNG_EPOCH_B, f"benchmark M1 rekey_hybrid {level}")
        elementary.append(_row(ns, suite=f"rekey_hybrid_{level}", operation=f"rekey_hybrid_qkd_pqc {kname}",
                               kem=kname, qkd_key_B=KEY_SIZE_B, eqrng_B=EQRNG_EPOCH_B,
                               ops_per_s=1e6 / float(ns.mean() / 1e3)))
        _log_dist("M1", f"rekey_hybrid_{level}", elementary[-1], elementary[-1]["ops_per_s"])

    tbs1, tbs2 = os.urandom(584), os.urandom(484)
    ec_sk1, ec_sk2 = ec.generate_private_key(a2.curve), ec.generate_private_key(a2.curve)
    ec_pk1 = ec_sk1.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    ec_pk2 = ec_sk2.public_key().public_bytes(
        serialization.Encoding.X962, serialization.PublicFormat.UncompressedPoint)
    ec_sig1 = ec_sk1.sign(tbs1, ec.ECDSA(hashes.SHA256()))
    ec_sig2 = ec_sk2.sign(tbs2, ec.ECDSA(hashes.SHA256()))

    def _verify_ecdsa_2x() -> None:
        ec.EllipticCurvePublicKey.from_encoded_point(a2.curve, ec_pk1).verify(
            ec_sig1, tbs1, ec.ECDSA(hashes.SHA256()))
        ec.EllipticCurvePublicKey.from_encoded_point(a2.curve, ec_pk2).verify(
            ec_sig2, tbs2, ec.ECDSA(hashes.SHA256()))

    chain_verify: list[dict] = []
    chain_verify_us: dict[str, float] = {}
    ns_ec = measure_ns(_verify_ecdsa_2x, cfg.n, cfg.warmup)
    row_ec = _row(ns_ec, suite="chain_verify_ECDSA_P256", sig_alg="ECDSA P-256",
                  operation="2x verify ECDSA P-256 (leaf + intermediate)", signatures=2)
    chain_verify.append(row_ec)
    chain_verify_us["ECDSA P-256"] = row_ec["median_us"]
    _log_dist("M1 2xVerify", "ECDSA P-256", row_ec, row_ec["ops_per_s"])

    for sname, signer in (("ML-DSA-65", dsa65), ("ML-DSA-87", dsa87)):
        ensure_eqrng(eq, 128, f"benchmark M1 chain_verify {sname}")()
        p1, _ = signer.keygen()
        s1, _ = signer.sign(tbs1)
        p2, _ = signer.keygen()
        s2, _ = signer.sign(tbs2)
        if not (signer.verify(tbs1, s1, p1)[0] and signer.verify(tbs2, s2, p2)[0]):
            raise RuntimeError(f"chain_verify {sname}: weryfikacja wstepna nie powiodla sie")

        def _v2(signer=signer, s1=s1, p1=p1, s2=s2, p2=p2) -> None:
            if not (signer.verify(tbs1, s1, p1)[0] and signer.verify(tbs2, s2, p2)[0]):
                raise RuntimeError(f"chain_verify {signer.alg}")

        ns_pq = measure_ns(_v2, cfg.n, cfg.warmup)
        tag = sname.replace("-", "_")
        row_pq = _row(ns_pq, suite=f"chain_verify_{tag}", sig_alg=sname,
                      operation=f"2x verify {sname} (leaf + intermediate)", signatures=2)
        chain_verify.append(row_pq)
        chain_verify_us[sname] = row_pq["median_us"]
        _log_dist("M1 2xVerify", sname, row_pq, row_pq["ops_per_s"])

    session = dict(handshakes[0])
    session["suite"] = "H2"
    return session, elementary, handshakes, tot_ns, chain_verify, chain_verify_us


# M2

def _stream(aead: AESGCM, iv: int, n_records: int, recs_per_key: int, payload: bytes, aad: bytes,
            out: bytearray, rekey: Callable[[], tuple] | None) -> tuple[int, int, int, int]:
    rekeys = qkd_b = eq_b = 0
    seq = 0
    pc = time.perf_counter_ns
    with quiet_measurement_window():
        t0 = pc()
        for i in range(n_records):
            if rekey is not None and recs_per_key and i and i % recs_per_key == 0:
                aead, iv, qb, eb = rekey()
                seq = 0
                rekeys += 1
                qkd_b += qb
                eq_b += eb
            aead.encrypt_into((iv ^ seq).to_bytes(12, "big"), payload, aad, out)
            seq += 1
        elapsed = pc() - t0
    return elapsed, rekeys, qkd_b, eq_b


def _period_label(period: int | None) -> str:
    return "brak rotacji" if period is None else f"co {_size_short(period)}"


def bench_dataplane(link: QKDLink, eq: EQRNGPool, cfg: BenchConfig,
                    audit: NonceAuditLog | None = None) -> list[dict]:
    payload = os.urandom(RECORD_16K)
    aad = tls_record_aad(RECORD_16K + 16)
    out = bytearray(RECORD_16K + 16)
    n_records = cfg.dataplane_bytes // RECORD_16K
    kems = {name: PQC_KEM(name, eq) for name in cfg.kems}
    alg = cfg.hash_alg
    m2_base = os.urandom(32)
    jobs: list[tuple] = []
    for period in cfg.rekey_periods:
        if period is None:
            jobs.append(("AES-256-GCM", "-", "none", None))
            continue
        jobs.append(("QKD (Clavis II)", "QKD", "qkd", period))
        if "ML-KEM-768" in kems:
            jobs.append(("ML-KEM-768", "ML-KEM-768", "kem", period))
            jobs.append(("QKD + ML-KEM-768", "ML-KEM-768", "hybrid", period))
        if "ML-KEM-1024" in kems:
            if "ML-KEM-768" not in kems:
                jobs.append(("ML-KEM-1024", "ML-KEM-1024", "kem", period))
            jobs.append(("QKD + ML-KEM-1024", "ML-KEM-1024", "hybrid", period))

    rows = []
    for job_idx, (label, kem_name, kind, period) in enumerate(jobs):
        recs_per_key = 0 if period is None else period // RECORD_16K
        expected = 0 if not recs_per_key else (n_records - 1) // recs_per_key
        installs = expected + (0 if kind == "none" else 1)
        qkd_each = KEY_SIZE_B if kind in ("qkd", "hybrid") else 0
        eq_each = EQRNG_EPOCH_B if kind in ("kem", "hybrid") else 0
        chain_base = os.urandom(48)
        epoch = 1
        series_tag = b"m2"
        rep_chain = chain_base
        installed: list[tuple[bytes, int]] | None = None
        qkd_sink: list[TrafficKeys] | None = None

        def install(kind=kind, kem_name=kem_name) -> tuple:
            nonlocal epoch
            if kind == "qkd":
                aead, iv, _, _, _ = rekey_from_qkd(link, series_tag, alg, out_keys=qkd_sink)
                if installed is not None and qkd_sink:
                    installed.append((qkd_sink[-1].key, iv))
                return aead, iv, KEY_SIZE_B, 0
            kem = kems[kem_name]
            if kind == "kem":
                ep = rekey_mlkem_only(kem, rep_chain, SESSION, epoch, alg)
            else:
                ep = rekey_hybrid_qkd_pqc(link, kem, rep_chain, SESSION, epoch, alg)
            epoch += 1
            key = ep.client_keys.client_write
            iv_int = int.from_bytes(key.iv, "big")
            if installed is not None:
                installed.append((key.key, iv_int))
            return AESGCM(key.key), iv_int, ep.qkd_bytes, ep.eqrng_draw_B

        times, rekey_counts, qkd_used, eq_used = [], [], [], []
        kms0, eq0 = link.reset_count, eq.reset_count
        for rep in range(cfg.dataplane_reps + 1):
            if qkd_each and link.keys_remaining < installs:
                link.reset(f"benchmark M2 {label}")
            if eq_each and eq.bytes_remaining < installs * eq_each:
                eq.reset(f"benchmark M2 {label}")
            series_tag = f"m2-v{job_idx}-r{rep}".encode("ascii")
            rep_chain = hkdf_expand_label(chain_base, series_tag, b"", len(chain_base), alg)
            installed = [] if audit is not None else None
            qkd_sink = [] if (audit is not None and kind == "qkd") else None
            epoch = 1
            if kind == "none":
                keys = tls13_traffic_keys(m2_base, series_tag, hash_alg=alg)
                iv = int.from_bytes(keys.iv, "big")
                if installed is not None:
                    installed.append((keys.key, iv))
                aead, q0, e0 = AESGCM(keys.key), 0, 0
                rekey = None
            else:
                aead, iv, q0, e0 = install()
                rekey = install
            gc.collect()
            gc.disable()
            try:
                dt, rk, q_in, e_in = _stream(aead, iv, n_records, recs_per_key, payload, aad, out, rekey)
            finally:
                gc.enable()
            if installed is not None and audit is not None and n_records > 0:
                if len(installed) != rk + 1:
                    raise RuntimeError(f"audyt M2 {label}: zainstalowano {len(installed)} kluczy przy {rk} rotacjach")
                if rk == 0:
                    k_b, iv_i = installed[0]
                    audit.observe_span(k_b, iv_i, n_records)
                else:
                    for k_b, iv_i in installed[:-1]:
                        audit.observe_span(k_b, iv_i, recs_per_key)
                    k_b, iv_i = installed[-1]
                    audit.observe_span(k_b, iv_i, n_records - rk * recs_per_key)
            if rep == 0:
                continue
            times.append(dt)
            rekey_counts.append(rk)
            qkd_used.append(q0 + q_in)
            eq_used.append(e0 + e_in)
        t = float(np.median(times)) / 1e9
        mbps = cfg.dataplane_bytes / t / 1e6
        rows.append({
            "kem": label, "kind": kind, "rekey_period_MB": (period / MB) if period else None,
            "rekey_period_MiB": (period / MB) if period else None,
            "rekey_period_B": period, "rekey_label": _period_label(period),
            "stream_MB": cfg.dataplane_bytes / MB, "stream_MiB": cfg.dataplane_bytes / MB,
            "record_B": RECORD_16K, "records": n_records,
            "rekeys": int(rekey_counts[0]), "keys_used": int(qkd_used[0] / KEY_SIZE_B) if qkd_each else 0,
            "qkd_key_B_used": int(qkd_used[0]), "eqrng_B_used": int(eq_used[0]),
            "kms_resets": link.reset_count - kms0, "eqrng_resets": eq.reset_count - eq0,
            "reps": cfg.dataplane_reps, "median_s": t, "min_s": float(np.min(times)) / 1e9,
            "max_s": float(np.max(times)) / 1e9, "throughput_MBps": mbps, "throughput_Gbps": mbps * 8 / 1e3,
            "zrodlo": "zmierzone",
        })
        log.info("  AES-256-GCM %-20s %-14s %8.1f MB/s  %6.2f Gb/s  (wymian: %d, QKD %d B, EQRNG %d B, "
                 "odtworzenia KMS %d, EQRNG %d)",
                 label, rows[-1]["rekey_label"], mbps, rows[-1]["throughput_Gbps"], rekey_counts[0],
                 rows[-1]["qkd_key_B_used"], rows[-1]["eqrng_B_used"],
                 rows[-1]["kms_resets"], rows[-1]["eqrng_resets"])
    return rows


# M3

def _aes_seq(size: int, cfg: BenchConfig) -> tuple[np.ndarray, int, int]:
    """Jeden klucz na caly warmup i wszystkie proby. seq rosnie i nie wraca do 0."""
    msg = os.urandom(size)
    keys = tls13_traffic_keys(os.urandom(32), size.to_bytes(4, "big"), hash_alg=cfg.hash_alg)
    aead, iv = AESGCM(keys.key), int.from_bytes(keys.iv, "big")
    chunks = [msg[i:i + RECORD_16K] for i in range(0, size, RECORD_16K)]
    aads = [tls_record_aad(len(c) + 16) for c in chunks]
    seq = 0

    def gcm() -> None:
        nonlocal seq
        for chunk, aad in zip(chunks, aads):
            aead.encrypt((iv ^ seq).to_bytes(12, "big"), chunk, aad)
            seq += 1

    ns = measure_ns(gcm, cfg.n, cfg.warmup)
    calls = cfg.n + cfg.warmup
    if seq != calls * len(chunks) or seq == 0:
        raise RuntimeError(f"AES-GCM M3: seq={seq}, oczekiwano {calls * len(chunks)} bez zerowania")
    return ns, seq, len(chunks)


def bench_otp(qkd_pool: QKDBytePool, eq_pool: EQRNGPool, cfg: BenchConfig) -> list[dict]:
    """OTP i AES-256-GCM na tych samych dlugosciach: plik QKD oraz pula 5Q."""
    if qkd_pool.size != 131264:
        raise RuntimeError(f"pula QKD ma {qkd_pool.size} B, M3 wymaga 131264 B")
    if eq_pool.size != POOL_BYTES:
        raise RuntimeError(f"pula EQRNG ma {eq_pool.size} B, M3 wymaga {POOL_BYTES} B")
    eq_otp = QKDBytePool(bytes(eq_pool._view), "EQRNG-OTP")
    rows = []
    for pool, origin in ((qkd_pool, "QKD Clavis II"), (eq_otp, "EQRNG Odra 5 B_5q")):
        size = pool.size
        msg = os.urandom(size)
        otp = OTPCipher(pool)

        def reset_pool(pool=pool, origin=origin) -> None:
            pool.reset(0, reason=f"benchmark OTP M3 ({origin}, {pool.size} B)")

        otp_ns = measure_ns(lambda otp=otp, msg=msg: otp.encrypt(msg), cfg.n, cfg.warmup, reset_pool)
        gcm_ns, seq_end, n_chunks = _aes_seq(size, cfg)
        for name, ns, ent in ((f"OTP (XOR numpy, klucz 1:1, {origin})", otp_ns, size),
                              (f"AES-256-GCM (rekordy 16 KiB, jeden klucz, {origin})", gcm_ns, 0)):
            st = summarize(ns)
            mbps = size / (st["median_us"] / 1e6) / 1e6
            rows.append({"cipher": name, "message_B": size, "buffer_origin": origin, "qkd_key_B_used": ent,
                         "pool_resets": pool.reset_count, "aes_seq_end": seq_end if ent == 0 else None,
                         "aes_records_per_trial": n_chunks if ent == 0 else None,
                         "throughput_MBps": mbps, "throughput_Gbps": mbps * 8 / 1e3, "zrodlo": "zmierzone", **st})
            log.info("  %-62s %d B: mediana %8.1f us -> %8.1f MB/s (%.2f Gb/s)",
                     name, size, st["median_us"], mbps, mbps * 8 / 1e3)
    return rows


# M4

def _sg_row(name: str, ns: np.ndarray, qkd_B: int, eq_B: int, wire: int, qkd_stock: int, eq_stock: int,
            skr_device_bps: float) -> dict:
    st = summarize(ns)
    qkd_bps = qkd_B * 8 * SMART_GRID_RATE_HZ
    eq_bps = eq_B * 8 * SMART_GRID_RATE_HZ
    life_q = qkd_stock / (qkd_B * SMART_GRID_RATE_HZ) if qkd_B else None
    life_e = eq_stock / (eq_B * SMART_GRID_RATE_HZ) if eq_B else None
    lifes = [v for v in (life_q, life_e) if v is not None]
    life_min = min(lifes) if lifes else None
    return {"method": name, "frame_B": SMART_GRID_FRAME, "frame_wire_B": wire, "qkd_key_per_frame_B": qkd_B,
            "eqrng_B_per_frame": eq_B, "frame_rate_Hz": SMART_GRID_RATE_HZ,
            "qkd_stock_B": qkd_stock if qkd_B else None, "eqrng_stock_B": eq_stock if eq_B else None,
            "pool_lifetime_s": life_min, "pool_lifetime_qkd_s": life_q, "pool_lifetime_eqrng_s": life_e,
            "wymagany_SKR_bit_s": float(qkd_bps), "wymagany_SKR_QKD_bps": float(qkd_bps),
            "wymagany_EQRNG_bps": float(eq_bps), "SKR_urzadzenie_bps": skr_device_bps,
            "wymagany_SKR_vs_urzadzenie": (qkd_bps / skr_device_bps) if qkd_B else 0.0,
            "limit_us": SMART_GRID_LIMIT_US, "meets_limit_p99": st["p99_us"] < SMART_GRID_LIMIT_US,
            "meets_limit_max": st["max_us"] < SMART_GRID_LIMIT_US,
            "budget_share_p99_pct": 100.0 * st["p99_us"] / SMART_GRID_LIMIT_US, "zrodlo": "zmierzone", **st}


def bench_smart_grid(link: QKDLink, qkd_pool: QKDBytePool, eq: EQRNGPool, cfg: BenchConfig,
                     skr_device_bps: float, audit: NonceAuditLog | None = None) -> list[dict]:
    kms0, eq0, otp0 = link.reset_count, eq.reset_count, qkd_pool.reset_count
    frame = os.urandom(SMART_GRID_FRAME)
    aad = tls_record_aad(SMART_GRID_FRAME + 16)
    alg = cfg.hash_alg
    kem = PQC_KEM("ML-KEM-768", eq)
    ensure_keys(link, 1, "benchmark M4 handshake H2-HYB")()
    ensure_eqrng(eq, EQRNG_EPOCH_B, "benchmark M4 handshake H2-HYB")()
    hs = hybrid_qkd_pqc_handshake(link, kem, hash_alg=alg, audit=audit, session_id=b"H2-m4")
    session_secret = hs.client_keys.client_write.key
    if hs.server_keys.client_write.key != session_secret:
        raise RuntimeError("H2-HYB M4: niezgodny klucz zapisu klienta i serwera")

    # Osobny klucz i IV (HKDF z klucza sesji z etykieta smartgrid-v{wariant}-r0) na kazda serie/wariant.
    k_probe = tls13_traffic_keys(session_secret, b"smartgrid-v0-r0", hash_alg=alg)
    tx0, rx0 = RecordProtector(k_probe, audit=audit), RecordProtector(k_probe)
    ct = tx0.seal(frame, aad)
    if rx0.open(ct, aad) != frame:
        raise RuntimeError("ramka H2-HYB nie zamyka sie na rozdzielonych RecordProtector")
    wire = len(ct)
    qkd_stock = link.n_keys * KEY_SIZE_B
    eq_stock = eq.size
    rows_ns = []

    k_v1 = tls13_traffic_keys(session_secret, b"smartgrid-v1-r0", hash_alg=alg)
    tx = RecordProtector(k_v1)
    ns_v1 = measure_ns(lambda: tx.seal(frame, aad), cfg.n_frames, cfg.warmup)
    if audit is not None:
        audit.observe_span(k_v1.key, tx._iv, tx.seq)
    rows_ns.append(("AES-256-GCM (H2-HYB): szyfrowanie + tag (tx)", ns_v1, 0, 0, wire))

    k_v2 = tls13_traffic_keys(session_secret, b"smartgrid-v2-r0", hash_alg=alg)
    tx2, rx2 = RecordProtector(k_v2), RecordProtector(k_v2)

    def full_duplex() -> None:
        opened = rx2.open(tx2.seal(frame, aad), aad)
        if opened != frame:
            raise RuntimeError("tx+rx")

    ns_v2 = measure_ns(full_duplex, cfg.n_frames, cfg.warmup)
    if audit is not None:
        audit.observe_span(k_v2.key, tx2._iv, tx2.seq)
    rows_ns.append(("AES-256-GCM (H2-HYB): nadawca + odbiorca (tx + rx)", ns_v2, 0, 0, wire))

    qkd_used_keys: list[TrafficKeys] | None = [] if audit is not None else None

    def qkd_frame() -> None:
        aead_a, iv_a, aead_b, iv_b, _ = rekey_from_qkd(
            link, b"smartgrid-v3-r0", alg, out_keys=qkd_used_keys)
        sealed = aead_a.encrypt(iv_a.to_bytes(12, "big"), frame, aad)
        if aead_b.decrypt(iv_b.to_bytes(12, "big"), sealed, aad) != frame:
            raise RuntimeError("ramka QKD")

    ns_v3 = measure_ns(qkd_frame, cfg.n_frames_pqc, cfg.warmup,
                       ensure_keys(link, 1, "benchmark M4 klucz QKD na ramke"))
    if qkd_used_keys is not None and audit is not None:
        for tk in qkd_used_keys:
            audit.observe(tk.key, tk.iv)
    rows_ns.append(("Nowy klucz QKD na ramkę (32 B QKD)", ns_v3, KEY_SIZE_B, 0, wire))

    chain_v4 = hkdf_expand_label(hs.chain_secret, b"smartgrid-v4-r0", b"", len(hs.chain_secret), alg)
    kem_epoch = 1
    kem_used_keys: list[TrafficKeys] | None = [] if audit is not None else None

    def kem_frame() -> None:
        nonlocal kem_epoch
        ep = rekey_mlkem_only(kem, chain_v4, b"H2-m4-v4", kem_epoch, alg)
        kem_epoch += 1
        cw = ep.client_keys.client_write
        if kem_used_keys is not None:
            kem_used_keys.append(cw)
        aead_a = AESGCM(cw.key)
        aead_b = AESGCM(ep.server_keys.client_write.key)
        sealed = aead_a.encrypt(cw.iv, frame, aad)
        if aead_b.decrypt(ep.server_keys.client_write.iv, sealed, aad) != frame:
            raise RuntimeError("ramka ML-KEM")

    ns_v4 = measure_ns(kem_frame, cfg.n_frames_pqc, cfg.warmup,
                       ensure_eqrng(eq, EQRNG_EPOCH_B, "benchmark M4 ML-KEM-768 na ramke"))
    if kem_used_keys is not None and audit is not None:
        for tk in kem_used_keys:
            audit.observe(tk.key, tk.iv)
    rows_ns.append(("Nowy klucz ML-KEM-768 na ramkę (96 B EQRNG)", ns_v4, 0, EQRNG_EPOCH_B, wire))

    chain_v5 = hkdf_expand_label(hs.chain_secret, b"smartgrid-v5-r0", b"", len(hs.chain_secret), alg)
    hyb_epoch = 1
    hyb_used_keys: list[TrafficKeys] | None = [] if audit is not None else None

    def hyb_frame() -> None:
        nonlocal hyb_epoch
        ep = rekey_hybrid_qkd_pqc(link, kem, chain_v5, b"H2-m4-v5", hyb_epoch, alg)
        hyb_epoch += 1
        cw = ep.client_keys.client_write
        if hyb_used_keys is not None:
            hyb_used_keys.append(cw)
        aead_a = AESGCM(cw.key)
        aead_b = AESGCM(ep.server_keys.client_write.key)
        sealed = aead_a.encrypt(cw.iv, frame, aad)
        if aead_b.decrypt(ep.server_keys.client_write.iv, sealed, aad) != frame:
            raise RuntimeError("ramka hybrydowa")

    def ready_hyb() -> None:
        ensure_keys(link, 1, "benchmark M4 QKD+ML-KEM na ramke")()
        ensure_eqrng(eq, EQRNG_EPOCH_B, "benchmark M4 QKD+ML-KEM na ramke")()

    ns_v5 = measure_ns(hyb_frame, cfg.n_frames_pqc, cfg.warmup, ready_hyb)
    if hyb_used_keys is not None and audit is not None:
        for tk in hyb_used_keys:
            audit.observe(tk.key, tk.iv)
    rows_ns.append(("Nowy klucz QKD + ML-KEM-768 na ramkę (32 B QKD + 96 B EQRNG)",
                    ns_v5, KEY_SIZE_B, EQRNG_EPOCH_B, wire))

    otp = OTPCipher(qkd_pool)

    def otp_frame() -> None:
        sealed, off = otp.encrypt(frame)
        if otp.decrypt(sealed, qkd_pool.peek(off, SMART_GRID_FRAME)) != frame:
            raise RuntimeError("ramka OTP")

    rows_ns.append(("OTP na ramkę (160 B QKD)",
                    measure_ns(otp_frame, cfg.n_frames_pqc, cfg.warmup,
                               ensure_bytes(qkd_pool, SMART_GRID_FRAME, "benchmark M4 OTP na ramke")),
                    SMART_GRID_FRAME, 0, SMART_GRID_FRAME))

    out = []
    for name, ns, qkd_b, eq_b, frame_wire in rows_ns:
        row = _sg_row(name, ns, qkd_b, eq_b, frame_wire, qkd_stock, eq_stock, skr_device_bps)
        out.append(row)
        log.info("  %-68s mediana %8.2f us  p99 %8.2f  max %8.2f  limit p99 %s  max %s",
                 name, row["median_us"], row["p99_us"], row["max_us"],
                 "TAK" if row["meets_limit_p99"] else "NIE", "TAK" if row["meets_limit_max"] else "NIE")
    log.info("  M4 odtworzenia pul: KMS %d, EQRNG %d, OTP QKD %d",
             link.reset_count - kms0, eq.reset_count - eq0, qkd_pool.reset_count - otp0)
    return out


def run_all(link: QKDLink, qkd_pool: QKDBytePool, eq_pool: EQRNGPool, cfg: BenchConfig,
            skr_device_bps: float, audit: NonceAuditLog | None = None) -> dict:
    log.info("Okna pomiarowe M1-M4: plik run.log na WARNING tylko w czasie stopera. "
             "Resety buforow przed stoperem zostaja na DEBUG.")
    log.info("--- M1: handshake i rotacja (N=%d, warmup=%d, hash=%s) ---", cfg.n, cfg.warmup, cfg.hash_alg)
    session, elementary, handshakes, samples, chain_verify, chain_verify_us = bench_session(link, eq_pool, cfg)
    log.info("--- M2: warstwa danych (%d MiB, rekordy 16 KiB, reps=%d, kem=%s) ---",
             cfg.dataplane_bytes // MB, cfg.dataplane_reps, ",".join(cfg.kems))
    r0 = audit.records if audit is not None else 0
    dp = bench_dataplane(link, eq_pool, cfg, audit=audit)
    m2_pairs = (audit.records - r0) if audit is not None else 0
    log.info("--- M3: OTP vs AES na buforach %d B i %d B ---", qkd_pool.size, eq_pool.size)
    otp = bench_otp(qkd_pool, eq_pool, cfg)
    log.info("--- M4: Smart Grid (ramka 160 B, limit 3 ms, %d ramek/s) ---", SMART_GRID_RATE_HZ)
    r1 = audit.records if audit is not None else 0
    sg = bench_smart_grid(link, qkd_pool, eq_pool, cfg, skr_device_bps, audit=audit)
    m4_pairs = (audit.records - r1) if audit is not None else 0
    out = {
        "config": {k: (list(v) if isinstance(v, tuple) else v) for k, v in cfg.__dict__.items()},
        "session": session,
        "handshakes": handshakes,
        "elementary": elementary,
        "chain_verify": chain_verify,
        "chain_verify_us": chain_verify_us,
        "session_samples_us": (samples / 1e3).tolist(),
        "dataplane": dp,
        "otp": otp,
        "smart_grid": sg,
        "kms_link": link.stats(),
        "otp_pool": qkd_pool.stats(),
        "eqrng_pool": eq_pool.stats(),
        "python": sys.version.split()[0],
        "zrodlo": "zmierzone",
    }
    if audit is not None:
        out["nonce_audit"] = {**audit.summary(), "scope": ["M2", "M4"], "m2_pairs": m2_pairs, "m4_pairs": m4_pairs}
    return out
