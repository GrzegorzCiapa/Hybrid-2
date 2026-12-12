"""Pomiary (metoda identyczna jak w Hybrydzie 1): M1 nawiazanie sesji PSK z QKD, M2 warstwa danych AES-256-GCM
z wymiana klucza QKD, M3 OTP, M4 Smart Grid (IEC 61850, ramka 160 B, limit 3 ms)."""

from __future__ import annotations

import gc
import logging
import os
import sys
import time
from dataclasses import dataclass
from typing import Callable

import numpy as np
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .h1_common import (KB, MB, RECORD_16K, SMART_GRID_FRAME, SMART_GRID_LIMIT_US, SMART_GRID_RATE_HZ, OTPCipher,
                        RecordProtector, _size_short, measure_ns, summarize, tls13_traffic_keys, tls_record_aad)
from .qkd_kms import KEY_SIZE_B, QKDBytePool, QKDLink
from .session import qkd_psk_handshake, rekey_from_qkd

log = logging.getLogger("hybrid2.bench")


@dataclass
class BenchConfig:
    n: int = 1000
    warmup: int = 50
    n_frames: int = 10000
    n_frames_pqc: int = 3000
    dataplane_bytes: int = 256 * MB
    dataplane_reps: int = 5
    rekey_periods: tuple = (None, 64 * MB, 16 * MB, MB, 256 * KB, 64 * KB)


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


# M1: nawiazanie sesji (petla jak bench_handshakes() w Hybrydzie 1)

def bench_session(link: QKDLink, cfg: BenchConfig) -> tuple[dict, list[dict], np.ndarray]:
    before = ensure_keys(link, 1, "benchmark M1 handshake PSK")
    for _ in range(cfg.warmup):
        before()
        qkd_psk_handshake(link)
    kme_ns = np.empty(cfg.n, np.int64)
    ks_ns = np.empty(cfg.n, np.int64)
    bf_ns = np.empty(cfg.n, np.int64)
    tot_ns = np.empty(cfg.n, np.int64)
    gc.collect()
    gc.disable()
    try:
        pc = time.perf_counter_ns
        for i in range(cfg.n):
            before()
            t0 = pc()
            r = qkd_psk_handshake(link)
            tot_ns[i] = pc() - t0
            kme_ns[i], ks_ns[i], bf_ns[i] = r.t_kme_ns, r.t_keyschedule_ns, r.t_binder_finished_ns
    finally:
        gc.enable()
    st = summarize(tot_ns)
    row = {
        "suite": "H2", "label": "TLS 1.3 PSK (psk_ke) z kluczem QKD Clavis II", "mode": "psk_ke",
        "kme_median_us": float(np.median(kme_ns) / 1e3), "kme_mean_us": float(kme_ns.mean() / 1e3),
        "keyschedule_median_us": float(np.median(ks_ns) / 1e3), "keyschedule_mean_us": float(ks_ns.mean() / 1e3),
        "binder_finished_median_us": float(np.median(bf_ns) / 1e3),
        "binder_finished_mean_us": float(bf_ns.mean() / 1e3),
        "kme_p95_us": float(np.percentile(kme_ns, 95) / 1e3),
        "keyschedule_p95_us": float(np.percentile(ks_ns, 95) / 1e3),
        "binder_finished_p95_us": float(np.percentile(bf_ns, 95) / 1e3),
        "sessions_per_s": 1e6 / st["mean_us"], "handshakes_per_s": 1e6 / st["mean_us"],
        "qkd_keys_per_session": 1, "qkd_key_B_per_session": KEY_SIZE_B,
        "note": "Pelny harmonogram kluczy RFC 8446 7.1 po obu stronach (early/handshake/master secret, binder, "
                "klucze handshake i aplikacyjne, Finished x2 w rekordach AES-256-GCM: ok. 40 wywolan HKDF); "
                "w Hybrydzie 1 faza HKDF+AEAD to uproszczone tls13_traffic_keys() x2 + Finished. Brak KEM i podpisu.",
        "zrodlo": "zmierzone",
    }
    row.update(st)
    log.info("  Sesja H2 (PSK z QKD) mediana %7.1f us  p95 %7.1f us  p99 %7.1f us  %8.0f sesji/s  "
             "[KME %.1f | harmonogram %.1f | binder+Finished %.1f us]", st["median_us"], st["p95_us"], st["p99_us"],
             row["sessions_per_s"], row["kme_median_us"], row["keyschedule_median_us"], row["binder_finished_median_us"])

    before_rk = ensure_keys(link, 1, "benchmark M1 rekey_from_qkd")
    rk = measure_ns(lambda: rekey_from_qkd(link, b"rekey"), cfg.n, cfg.warmup, before_rk)
    st_rk = summarize(rk)
    rk_row = {"operation": "rekey_from_qkd (KME A+B, HKDF obie strony, AESGCM x2)", "ops_per_s": 1e6 / st_rk["mean_us"],
              "zrodlo": "zmierzone", **st_rk}
    log.info("  rekey_from_qkd       mediana %7.1f us  p95 %7.1f us  p99 %7.1f us  %8.0f op/s",
             st_rk["median_us"], st_rk["p95_us"], st_rk["p99_us"], rk_row["ops_per_s"])
    return row, [rk_row], tot_ns


# M2: warstwa danych AES-256-GCM z wymiana klucza QKD (struktura 1:1 z bench_dataplane() / _stream() Hybrydy 1)

def _stream(aead: AESGCM, iv: int, n_records: int, recs_per_key: int, link, payload: bytes,
            aad: bytes, out: bytearray) -> tuple[int, int]:
    rekeys = 0
    seq = 0
    pc = time.perf_counter_ns
    t0 = pc()
    for i in range(n_records):
        if recs_per_key and i and i % recs_per_key == 0:
            aead, iv, _, _, _ = rekey_from_qkd(link, i.to_bytes(8, "big"))
            seq = 0
            rekeys += 1
        aead.encrypt_into((iv ^ seq).to_bytes(12, "big"), payload, aad, out)
        seq += 1
    return pc() - t0, rekeys


def _period_label(period: int | None) -> str:
    return "brak rotacji" if period is None else f"co {_size_short(period)}"


def bench_dataplane(link: QKDLink, cfg: BenchConfig) -> list[dict]:
    payload = os.urandom(RECORD_16K)
    aad = tls_record_aad(RECORD_16K + 16)
    out = bytearray(RECORD_16K + 16)
    n_records = cfg.dataplane_bytes // RECORD_16K
    rows = []
    for period in cfg.rekey_periods:
        recs_per_key = 0 if period is None else period // RECORD_16K
        expected_rekeys = 0 if period is None else (n_records - 1) // recs_per_key
        qkd = period is not None
        times, rekey_counts, resets = [], [], 0
        for rep in range(cfg.dataplane_reps + 1):
            if qkd and link.keys_remaining < expected_rekeys + 1:
                link.reset("benchmark M2 warstwa danych")
                resets += 1
            if qkd:
                aead, iv, _, _, _ = rekey_from_qkd(link, b"init")
            else:
                keys = tls13_traffic_keys(os.urandom(32), b"init")
                aead, iv = AESGCM(keys.key), int.from_bytes(keys.iv, "big")
            gc.collect()
            gc.disable()
            try:
                dt, rk = _stream(aead, iv, n_records, recs_per_key, link if qkd else None, payload, aad, out)
            finally:
                gc.enable()
            if rep > 0:
                times.append(dt)
                rekey_counts.append(rk)
        t = float(np.median(times)) / 1e9
        mbps = cfg.dataplane_bytes / t / 1e6
        keys_used = int(rekey_counts[0]) + 1 if qkd else 0
        rows.append({
            "kem": "QKD (Clavis II)" if qkd else "-", "rekey_period_MB": (period / MB) if period else None,
            "rekey_period_B": period, "rekey_label": _period_label(period),
            "stream_MB": cfg.dataplane_bytes / MB, "record_B": RECORD_16K, "records": n_records,
            "rekeys": int(rekey_counts[0]), "keys_used": keys_used, "qkd_key_B_used": keys_used * KEY_SIZE_B,
            "kms_resets": resets, "reps": cfg.dataplane_reps, "median_s": t,
            "min_s": float(np.min(times)) / 1e9, "max_s": float(np.max(times)) / 1e9,
            "throughput_MBps": mbps, "throughput_Gbps": mbps * 8 / 1e3, "zrodlo": "zmierzone",
        })
        log.info("  AES-256-GCM %-16s %-14s %8.1f MB/s  %6.2f Gb/s  (wymian: %d, kluczy QKD: %d)",
                 rows[-1]["kem"], rows[-1]["rekey_label"], mbps, mbps * 8 / 1e3, rekey_counts[0], keys_used)
    return rows


# M3: OTP (kopia bench_otp() z Hybrydy 1; pula = caly plik klucza QKD)

def bench_otp(pool: QKDBytePool, cfg: BenchConfig) -> list[dict]:
    """Wariant E (OTP 1:1) na pelnej puli vs AES-256-GCM (rekordy 16 KB) na tej samej wielkosci wiadomosci."""
    size = pool.size
    msg = os.urandom(size)
    otp = OTPCipher(pool)

    def reset_pool() -> None:
        pool.reset(0, reason="benchmark OTP (pelna pula na iteracje)")

    otp_ns = measure_ns(lambda: otp.encrypt(msg), cfg.n, cfg.warmup, reset_pool)
    keys = tls13_traffic_keys(os.urandom(32), b"otp-ref")
    aead, iv = AESGCM(keys.key), int.from_bytes(keys.iv, "big")
    chunks = [msg[i:i + RECORD_16K] for i in range(0, size, RECORD_16K)]
    aads = [tls_record_aad(len(c) + 16) for c in chunks]

    def gcm() -> None:
        for seq, (c, a) in enumerate(zip(chunks, aads)):
            aead.encrypt((iv ^ seq).to_bytes(12, "big"), c, a)

    gcm_ns = measure_ns(gcm, cfg.n, cfg.warmup)
    rows = []
    for name, ns, ent in (("OTP (XOR numpy, klucz QKD 1:1)", otp_ns, size),
                          ("AES-256-GCM (rekordy 16 KB, klucz z sesji)", gcm_ns, 0)):
        st = summarize(ns)
        mbps = size / (st["median_us"] / 1e6) / 1e6
        rows.append({"cipher": name, "message_B": size, "qkd_key_B_used": ent,
                     "throughput_MBps": mbps, "throughput_Gbps": mbps * 8 / 1e3, "zrodlo": "zmierzone", **st})
        log.info("  %-44s %d B: mediana %8.1f us -> %8.1f MB/s (%.2f Gb/s)",
                 name, size, st["median_us"], mbps, mbps * 8 / 1e3)
    return rows


# M4: Smart Grid (kopia bench_smart_grid() z Hybrydy 1 z wariantami Hybrydy 2)

def bench_smart_grid(link: QKDLink, pool: QKDBytePool, cfg: BenchConfig, skr_device_bps: float) -> list[dict]:
    frame = os.urandom(SMART_GRID_FRAME)
    aad = tls_record_aad(SMART_GRID_FRAME + 16)
    rows = []
    before = ensure_keys(link, 1, "benchmark M4 Smart Grid (klucz QKD per ramka)")
    before()
    keys = qkd_psk_handshake(link).client_keys.client_write
    tx, rx = RecordProtector(keys), RecordProtector(keys)
    ct = tx.seal(frame, aad)
    assert rx.open(ct, aad) == frame

    rows.append(("AES-256-GCM: szyfrowanie + tag (klucz sesji Hybrydy 2)",
                 measure_ns(lambda: tx.seal(frame, aad), cfg.n_frames, cfg.warmup), 0, len(ct), cfg.n_frames))
    rx_ref = RecordProtector(keys)
    rows.append(("AES-256-GCM: nadawca + odbiorca (seal + open)",
                 measure_ns(lambda: rx_ref.open(rx_ref.seal(frame, aad), aad, rx_ref.seq - 1),
                            cfg.n_frames, cfg.warmup), 0, len(ct), cfg.n_frames))

    def qkd_key_per_frame() -> None:
        aead_a, iv_a, aead_b, iv_b, _ = rekey_from_qkd(link, b"frame")
        sealed = aead_a.encrypt(iv_a.to_bytes(12, "big"), frame, aad)
        assert aead_b.decrypt(iv_b.to_bytes(12, "big"), sealed, aad) == frame

    key_id_len = len(link.key_ids[0])
    rows.append(("Nowy klucz QKD na ramkę (KMS + HKDF + AES-256-GCM seal + open)",
                 measure_ns(qkd_key_per_frame, cfg.n_frames_pqc, cfg.warmup, before), KEY_SIZE_B,
                 len(ct) + key_id_len, cfg.n_frames_pqc))

    otp = OTPCipher(pool)
    before_otp = ensure_bytes(pool, SMART_GRID_FRAME, "benchmark M4 Smart Grid (OTP per ramka)")

    def otp_per_frame() -> None:
        c, off = otp.encrypt(frame)
        assert otp.decrypt(c, pool.peek(off, SMART_GRID_FRAME)) == frame

    rows.append(("OTP na ramkę (XOR numpy, 160 B klucza QKD, nadawca + odbiorca)",
                 measure_ns(otp_per_frame, cfg.n_frames_pqc, cfg.warmup, before_otp), SMART_GRID_FRAME,
                 SMART_GRID_FRAME, cfg.n_frames_pqc))

    out = []
    stock = {KEY_SIZE_B: link.n_keys * KEY_SIZE_B, SMART_GRID_FRAME: pool.size}
    for name, ns, per_frame, wire, n in rows:
        st = summarize(ns)
        lifetime = stock[per_frame] / (per_frame * SMART_GRID_RATE_HZ) if per_frame else None
        need_skr = per_frame * 8 * SMART_GRID_RATE_HZ
        out.append({"method": name, "frame_B": SMART_GRID_FRAME, "frame_wire_B": wire,
                    "qkd_key_per_frame_B": per_frame, "frame_rate_Hz": SMART_GRID_RATE_HZ,
                    "qkd_stock_B": stock.get(per_frame), "pool_lifetime_s": lifetime,
                    "wymagany_SKR_bit_s": need_skr if per_frame else 0.0,
                    "SKR_urzadzenie_bps": skr_device_bps,
                    "wymagany_SKR_vs_urzadzenie": need_skr / skr_device_bps if per_frame else 0.0,
                    "limit_us": SMART_GRID_LIMIT_US, "meets_limit_p99": st["p99_us"] < SMART_GRID_LIMIT_US,
                    "budget_share_p99_pct": 100.0 * st["p99_us"] / SMART_GRID_LIMIT_US, "zrodlo": "zmierzone", **st})
        log.info("  %-66s mediana %7.2f us  p99 %7.2f us  (%.3f%% limitu)  ramka %3d B  zapas: %s",
                 name, st["median_us"], st["p99_us"], out[-1]["budget_share_p99_pct"], wire,
                 "bez poboru" if lifetime is None else f"{lifetime:.2f} s (wymagany SKR {need_skr / 1e3:.0f} kbit/s "
                 f"= {need_skr / skr_device_bps:.0f} x SKR urzadzenia)")
    return out


def run_all(link: QKDLink, pool: QKDBytePool, cfg: BenchConfig, skr_device_bps: float) -> dict:
    log.info("--- M1: nawiazanie sesji TLS 1.3 PSK z QKD (N=%d, warmup=%d) ---", cfg.n, cfg.warmup)
    session, elementary, samples = bench_session(link, cfg)
    log.info("--- M2: warstwa danych (%d MB, rekordy 16 KB, wymiana klucza QKD) ---", cfg.dataplane_bytes // MB)
    dp = bench_dataplane(link, cfg)
    log.info("--- M3: OTP (pula = caly plik klucza, %d B) ---", pool.size)
    otp = bench_otp(pool, cfg)
    log.info("--- M4: Smart Grid (ramka 160 B, limit 3 ms, %d ramek/s) ---", SMART_GRID_RATE_HZ)
    sg = bench_smart_grid(link, pool, cfg, skr_device_bps)
    return {
        "config": {k: (list(v) if isinstance(v, tuple) else v) for k, v in cfg.__dict__.items()},
        "session": session,
        "elementary": elementary,
        "session_samples_us": (samples / 1e3).tolist(),
        "dataplane": dp,
        "otp": otp,
        "smart_grid": sg,
        "kms_link": link.stats(),
        "otp_pool": pool.stats(),
        "python": sys.version.split()[0],
        "zrodlo": "zmierzone",
    }
