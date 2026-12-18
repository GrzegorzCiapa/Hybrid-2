"""Testy poprawnosci przed pomiarami oraz porownanie wynikow z wartosciami kontrolnymi (sekcja 5)."""

from __future__ import annotations

import base64
import hashlib
import logging
import os
import re
import uuid
from pathlib import Path
from typing import Callable

from cryptography.exceptions import InvalidTag

from .clavis_log import CONTROL as LOG_CONTROL
from .clavis_log import analyze_ids
from .eve_sim import eve_params, mc_consistency
from .key_budget import integrated_budget
from .kms_dynamics import compute_initial_stock, exhaustion_check
from .h1_common import (GB, RECORD_16K, _SHA256, NonceAuditLog, canon_size_label, tls13_traffic_keys,
                        tls_record_aad)
from .network_model import psk_handshake_bytes
from .pqc_kem import EQRNGPool, PQC_KEM, PQC_SIG
from .qkd_kms import (IDS_FILE, KEY_FILE, KEY_FILE_SHA256, KEY_SIZE_B, MAX_KEY_PER_REQUEST, InvalidSizeError,
                      KeyAlreadyDeliveredError, KeyExhaustedError, KeySyncError, QBERAlarmError, QKDLink,
                      UnknownKeyIDError)
from .session import (BinderVerificationError, FinishedVerificationError, KeyConfirmError, QKDDegradationPolicy,
                      hybrid_qkd_pqc_handshake, qkd_psk_handshake, rekey_from_qkd, rekey_hybrid_qkd_pqc)

log = logging.getLogger("hybrid2.verify")

# Kontrola z qkd_stage2_report.json (bloki KeyID na cykl destylacji) - wylacznie do asercji.
EXPECTED_ID_BLOCKS = (187, 915, 449, 601, 561, 817, 378, 194)


def _flip(data: bytes, index: int, bit: int = 0) -> bytes:
    b = bytearray(data)
    b[index] ^= 1 << bit
    return bytes(b)


class _Checks:
    def __init__(self):
        self.rows: list[dict] = []

    def add(self, no: int, name: str, fn: Callable[[], tuple[bool, str]]) -> None:
        try:
            ok, detail = fn()
        except Exception as exc:  # noqa: BLE001
            ok, detail = False, f"wyjatek {type(exc).__name__}: {exc}"
        self.rows.append({"no": no, "test": name, "ok": bool(ok), "detail": detail})
        log.info("  [%s] %2d. %s %s", "OK " if ok else "BLAD", no, name, detail)


def _expect(exc_type, fn) -> tuple[bool, str]:
    try:
        fn()
    except exc_type as exc:
        status = getattr(exc, "http_status", None)
        return True, exc.__class__.__name__ + (f" (HTTP {status})" if status else "")
    if isinstance(exc_type, tuple):
        label = "/".join(item.__name__ for item in exc_type)
    else:
        label = exc_type.__name__
    return False, f"brak wyjatku {label}"


def verify_hybrid2(data_dir: Path, clavis: dict, mc_pulses: int, seed: int) -> dict:
    """Testy 1-19 (dane, KMS, PSK, modele) oraz 20-27 (H2-HYB, audyt nonce, zapas i bilans Odry)."""
    log.info("=== verify_hybrid2 ===")
    c = _Checks()
    raw = (data_dir / KEY_FILE).read_bytes()
    issued: list[str] = []

    c.add(1, "SHA-256 pliku klucza", lambda: (hashlib.sha256(raw).hexdigest() == KEY_FILE_SHA256,
                                              hashlib.sha256(raw).hexdigest()[:16] + "..."))
    c.add(2, "Rozmiar pliku klucza", lambda: (len(raw) == 131_264 and len(raw) % KEY_SIZE_B == 0,
                                              f"{len(raw)} B = {len(raw) // KEY_SIZE_B} x {KEY_SIZE_B} B"))

    def t3():
        ids = analyze_ids(data_dir / IDS_FILE)
        blocks = tuple(x["packets"] for x in ids["cycles"])
        ok = (ids["n_rows"] == len(raw) // KEY_SIZE_B and ids["n_unique"] == ids["n_rows"] and ids["duplicates"] == 0
              and blocks == EXPECTED_ID_BLOCKS)
        return ok, f"{ids['n_rows']} wierszy, {ids['n_unique']} unikalnych, {ids['duplicates']} duplikatow, bloki {list(blocks)}"
    c.add(3, "Plik KeyID: unikalnosc i 8 cykli", t3)

    def t4():
        s = clavis["stats"]
        ctrl = LOG_CONTROL
        skr, skr_e, skr_p = s["SKR_urzadzenie_bps"], s["SKR_efektywny_bps"], s["SKR_probka_plik_bps"]
        q, qw = 100 * s["qber_mean"], 100 * s["qber_weighted_mean"]
        hb384, hb256 = psk_handshake_bytes("sha384")["total_B"], psk_handshake_bytes("sha256")["total_B"]
        ok = (s["n_cycles"] == ctrl["cycles"] and s["sum_sifted_bits"] == ctrl["sum_sifted_bits"]
              and s["sum_secret_bits"] == ctrl["sum_secret_bits"]
              and abs(s["session_time_s"] - ctrl["session_time_s"][0]) <= ctrl["session_time_s"][1]
              and abs(skr - ctrl["skr_device_bps"][0]) <= ctrl["skr_device_bps"][1]
              and abs(skr_e - ctrl["skr_effective_bps"][0]) <= ctrl["skr_effective_bps"][1]
              and abs(skr_p - ctrl["skr_sample_bps"][0]) <= ctrl["skr_sample_bps"][1]
              and abs(q - ctrl["qber_mean_pct"][0]) <= ctrl["qber_mean_pct"][1]
              and abs(qw - ctrl["qber_weighted_pct"][0]) <= ctrl["qber_weighted_pct"][1]
              and hb384 == 568 and hb256 == 520
              and QBERAlarmError.http_status == 503 and KeySyncError.http_status == 409)
        return ok, (f"{s['n_cycles']} cykli, sesja {s['session_time_s']:.0f} s, "
                    f"SKR {skr:.2f} / {skr_e:.2f} / {skr_p:.2f} bit/s, "
                    f"QBER {q:.4f}% / {qw:.4f}%, handshake {hb384:.0f}/{hb256:.0f} B")
    c.add(4, "Log Clavis: sesja 5127 s, 3 SKR, handshake", t4)

    link = QKDLink.from_data_dir(data_dir, "weryfikacja")
    c.add(5, "KME get_status", lambda: (
        link.kme_a.get_status("SAE-B")["stored_key_count"] == link.n_keys == 4102
        and link.kme_b.get_status("SAE-A")["stored_key_count"] == link.n_keys,
        f"stored_key_count A/B = {link.kme_a.get_status('SAE-B')['stored_key_count']}/"
        f"{link.kme_b.get_status('SAE-A')['stored_key_count']}"))

    state = {}

    def t6():
        ka = link.kme_a.get_key("SAE-B")["keys"][0]
        kb = link.kme_b.get_key_with_key_ids("SAE-A", [ka["key_ID"]])["keys"][0]
        issued.append(ka["key_ID"])
        state["first"] = ka["key_ID"]
        a, b = base64.b64decode(ka["key"]), base64.b64decode(kb["key"])
        return (a == b == raw[:KEY_SIZE_B] and kb["key_ID"] == ka["key_ID"],
                f"key_ID {ka['key_ID']} (Clavis {link.clavis_key_id(ka['key_ID'])}), bajty 0-31 pliku")
    c.add(6, "get_key + get_key_with_key_ids: te same bajty", t6)
    c.add(7, "Ponowne pobranie tego samego key_ID", lambda: _expect(
        KeyAlreadyDeliveredError, lambda: link.kme_b.get_key_with_key_ids("SAE-A", [state["first"]])))
    c.add(8, "Nieznany key_ID", lambda: _expect(
        UnknownKeyIDError, lambda: link.kme_b.get_key_with_key_ids("SAE-A", [str(uuid.uuid4())])))
    c.add(9, "Rozmiar klucza != 256 bit", lambda: _expect(
        InvalidSizeError, lambda: link.kme_a.get_key("SAE-B", size=128)))

    def t10():
        tmp = link.copy("weryfikacja-wyczerpanie")
        drained = []
        while tmp.keys_remaining:
            n = min(MAX_KEY_PER_REQUEST, tmp.keys_remaining)
            ids = [k["key_ID"] for k in tmp.kme_a.get_key("SAE-B", number=n)["keys"]]
            tmp.kme_b.get_key_with_key_ids("SAE-A", ids)
            drained += ids
        state["drained"] = drained
        ok, det = _expect(KeyExhaustedError, lambda: tmp.kme_a.get_key("SAE-B"))
        order_ok = drained == tmp.key_ids
        return ok and order_ok and tmp.reset_count == 0, (f"po {len(drained)} kluczach: {det}; kolejnosc = plik .bin: "
                                                          f"{order_ok}; resetow 0")
    c.add(10, "Wyczerpanie bufora (fail-closed)", t10)

    def t12():
        audit = NonceAuditLog()
        r = qkd_psk_handshake(link, audit=audit)
        issued.append(r.key_ID)
        r256 = qkd_psk_handshake(link, hash_alg="sha256", audit=audit)
        issued.append(r256.key_ID)
        hb, hb256 = psk_handshake_bytes("sha384"), psk_handshake_bytes("sha256")

        def _sizes(result, model) -> bool:
            return (result.msg_lengths["client_hello_msg_B"] + 5 == model["client_hello_B"]
                    and 5 + result.msg_lengths["server_hello_msg_B"] + 6 + result.msg_lengths["server_encrypted_record_B"]
                    == model["server_flight_B"]
                    and 6 + result.msg_lengths["client_finished_record_B"] == model["client_finished_B"])

        split = (r.client_keys.client_write.key != r.client_keys.server_write.key
                 and r256.client_keys.client_write.key != r256.client_keys.server_write.key)
        ok = (r.client_keys == r.server_keys and r256.client_keys == r256.server_keys
              and _sizes(r, hb) and _sizes(r256, hb256)
              and hb["total_B"] == 568 and hb256["total_B"] == 520
              and r.hash_alg == "sha384" and r256.hash_alg == "sha256"
              and split and audit.duplicates == 0 and audit.records == 4)
        return ok, (f"binder + Finished x2; SHA-384 {hb['total_B']:.0f} B, SHA-256 {hb256['total_B']:.0f} B; "
                    f"c_ap != s_ap; nonce duplicates {audit.duplicates}")
    c.add(12, "Handshake TLS 1.3 PSK (psk_ke, SHA-384 i SHA-256)", t12)

    def t13():
        before = link.keys_remaining
        ok, det = _expect(BinderVerificationError, lambda: qkd_psk_handshake(link, lambda p: _flip(p, 0)))
        issued.append(link.key_ids[link.n_keys - before])
        return ok, det + " przy 1 zmienionym bicie PSK serwera"
    c.add(13, "Binder odrzuca inny PSK", t13)

    def t14():
        aead_a, iv_a, aead_b, iv_b, kid = rekey_from_qkd(link, b"verify")
        _, _, aead_b2, iv_b2, kid2 = rekey_from_qkd(link, b"verify")
        issued.extend([kid, kid2])
        payload = os.urandom(RECORD_16K)
        aad = tls_record_aad(RECORD_16K + 16)
        nonce = iv_a.to_bytes(12, "big")
        ct = aead_a.encrypt(nonce, payload, aad)
        rt = aead_b.decrypt(iv_b.to_bytes(12, "big"), ct, aad) == payload
        flip_ok, _ = _expect(InvalidTag, lambda: aead_b.decrypt(nonce, _flip(ct, 100), aad))
        wrong_ok, _ = _expect(InvalidTag, lambda: aead_b2.decrypt(iv_b2.to_bytes(12, "big"), ct, aad))
        return rt and flip_ok and wrong_ok and iv_a == iv_b, (
            "rekord 16 KiB: round-trip OK; 1 bit szyfrogramu -> InvalidTag; klucz z innego key_ID -> InvalidTag")
    c.add(14, "AES-256-GCM z kluczem QKD", t14)

    def t15():
        _, iv1, _, _, kid1 = rekey_from_qkd(link, b"nonce")
        _, iv2, _, _, kid2 = rekey_from_qkd(link, b"nonce")
        issued.extend([kid1, kid2])
        n1 = {(iv1 ^ s).to_bytes(12, "big") for s in range(10_000)}
        seq_after = 0
        first_after = (iv2 ^ seq_after).to_bytes(12, "big")
        return len(n1) == 10_000 and first_after == iv2.to_bytes(12, "big") and iv1 != iv2, (
            f"{len(n1)} unikalnych nonce IV^seq; po wymianie klucza seq = 0 (nonce = nowy IV)")
    c.add(15, "Nonce IV XOR seq", t15)

    def t16():
        psk = raw[:KEY_SIZE_B]
        ctx0 = b"ctx" + link.key_ids[0].encode()
        k1 = tls13_traffic_keys(psk, ctx0)
        k2 = tls13_traffic_keys(psk, ctx0)
        k3 = tls13_traffic_keys(psk, b"ctx" + link.key_ids[1].encode())
        k256 = tls13_traffic_keys(psk, ctx0, hash_alg=_SHA256)
        ok = (k1 == k2 and k1.key != k3.key and k1.iv != k3.iv
              and len(k1.key) == 32 and len(k1.iv) == 12 and len(k1.finished_key) == 48
              and len(k256.finished_key) == 32 and k1.key != k256.key)
        return ok, "SHA-384 Finished 48 B, SHA-256 Finished 32 B; ten sam PSK i key_ID -> te same klucze"
    c.add(16, "Determinizm HKDF", t16)

    def t17():
        psk = raw[:KEY_SIZE_B]
        k = tls13_traffic_keys(psk, b"ctx" + link.key_ids[0].encode())
        return k.key != psk and k.iv not in psk, "klucz ruchu != surowy PSK"
    c.add(17, "Klucz ruchu != PSK", t17)

    def t11():
        drained = state.get("drained", [])
        ok = (len(issued) == len(set(issued)) and len(drained) == len(set(drained))
              and len(issued) == link.stats()["keys_delivered_total"] and link.reset_count == 0)
        return ok, (f"lacze testowe: {len(issued)} key_ID, {len(set(issued))} unikalnych (= wydane przez KMS); "
                    f"kopia do wyczerpania: {len(drained)} / {len(set(drained))}")
    c.add(11, "Brak ponownego uzycia klucza", t11)

    def t18():
        q0 = eve_params(clavis["stats"])["Q0"]
        r = mc_consistency(q0, mc_pulses, seed + 18)
        return r[0.0]["inside"] and r[1.0]["inside"], (
            f"N_imp = {mc_pulses}: f=0 Q_MC {100 * r[0.0]['Q_mc']:.4f}% vs Q0 {100 * r[0.0]['Q_model']:.4f}% "
            f"(99% CI +/- {100 * r[0.0]['ci99_half']:.4f}); f=1 Q_MC {100 * r[1.0]['Q_mc']:.3f}% vs "
            f"{100 * r[1.0]['Q_model']:.3f}% (+/- {100 * r[1.0]['ci99_half']:.3f})")
    c.add(18, "Monte Carlo Ewy zgodne z modelem", t18)

    def t19():
        res = exhaustion_check(clavis["trace"], clavis["stats"]["session_time_s"], link.n_keys)
        return all(r["ok"] for r in res), "; ".join(
            f"{r['scenario']}: sym. {r['sim_s']} s vs analit. {r['analytic_s']:.1f} s" for r in res) + " (dt = 1 s)"
    c.add(19, "Model bufora: wyczerpanie sym. = analityczne", t19)

    pool = EQRNGPool(data_dir)
    kem768, kem1024 = PQC_KEM("ML-KEM-768", pool), PQC_KEM("ML-KEM-1024", pool)
    dsa65, dsa87 = PQC_SIG("ML-DSA-65", pool), PQC_SIG("ML-DSA-87", pool)
    pk65, _ = dsa65.keygen()
    pk87, _ = dsa87.keygen()
    sid = b"H2-verify"
    order_plain = ("EncryptedExtensions", "ServerFinished")
    order_cert = ("EncryptedExtensions", "Certificate", "CertificateVerify", "ServerFinished")

    def _hybrid_ok(hs, cert: bool) -> bool:
        return (hs.client_keys == hs.server_keys and hs.mode == "H2-HYB" and hs.with_cert is cert
                and hs.msg_order == (order_cert if cert else order_plain) and hs.psk_mode == 1
                and hs.hash_alg == "sha384" and hs.total_ns > 0
                and hs.client_keys.client_write.key != hs.client_keys.server_write.key
                and hs.handshake_keys.client_write.key != hs.handshake_keys.server_write.key
                and hs.handshake_keys.client_write.key != hs.client_keys.client_write.key)

    def t20():
        variants = (
            (kem768, None, None, False), (kem1024, None, None, False),
            (kem768, dsa65, pk65, True), (kem1024, dsa87, pk87, True),
        )
        for kem, sig, pk, cert in variants:
            hs = hybrid_qkd_pqc_handshake(link, kem, sig, with_cert=cert, cert_pk=pk, session_id=sid)
            issued.append(hs.key_ID)
            if not _hybrid_ok(hs, cert):
                return False, f"{kem.alg} cert={cert} mode={hs.mode} order={hs.msg_order}"
        return True, "L3/L5, bez ML-DSA i z ML-DSA; c_ap != s_ap; klucz aplikacji != handshake"

    def t21():
        ok, det = _expect(BinderVerificationError, lambda: hybrid_qkd_pqc_handshake(
            link, kem768, tamper_server_psk=lambda p: _flip(p, 0), session_id=sid))
        return ok, det + " po flipie 1 bitu SS_QKD"

    def t22():
        ok, det = _expect((InvalidTag, FinishedVerificationError), lambda: hybrid_qkd_pqc_handshake(
            link, kem768, tamper_ct=lambda ct: _flip(ct, 0), session_id=sid))
        return ok, det + " po flipie 1 bitu ct (implicit rejection)"

    def t23():
        base = hybrid_qkd_pqc_handshake(link, kem768, session_id=sid)
        issued.append(base.key_ID)

        def flip_id(kid: str) -> str:
            return _flip(kid.encode("ascii"), 0).decode("ascii")

        ek_ok, ek_det = _expect(KeyConfirmError, lambda: rekey_hybrid_qkd_pqc(
            link, kem768, base.chain_secret, sid, 1, tamper_server_ek=lambda ek: _flip(ek, 0)))
        id_ok, id_det = _expect(KeyConfirmError, lambda: rekey_hybrid_qkd_pqc(
            link, kem768, base.chain_secret, sid, 1, tamper_server_key_id=flip_id))
        return ek_ok and id_ok, f"ek -> {ek_det}; key_ID -> {id_det}"

    def t24():
        audit = NonceAuditLog()
        hs = hybrid_qkd_pqc_handshake(link, kem768, audit=audit, session_id=sid)
        issued.append(hs.key_ID)

        def chat(protectors, n: int, aad: bytes, size: int) -> bool:
            for i in range(n):
                body = i.to_bytes(2, "big") + b"\x00" * (size - 2)
                ct = protectors.c_tx.seal(body, aad)
                if protectors.c_rx.open(ct, aad) != body:
                    return False
                ct = protectors.s_tx.seal(body, aad)
                if protectors.s_rx.open(ct, aad) != body:
                    return False
            return True

        if not chat(hs.protectors, 1000, b"bi", 8):
            return False, "ramka dwukierunkowa"
        chain, protectors = hs.chain_secret, hs.protectors
        for epoch in range(1, 6):
            ep = rekey_hybrid_qkd_pqc(link, kem768, chain, sid, epoch, audit=audit)
            issued.append(ep.key_ID)
            if ep.protectors.c_tx.seq != 0 or ep.protectors.s_tx.seq != 0:
                return False, f"seq epoki {epoch} != 0"
            chain, protectors = ep.chain_secret, ep.protectors
            if epoch < 5 and not chat(protectors, 1, b"ep", 8):
                return False, f"ramka epoki {epoch}"
        if not chat(protectors, 1000, b"sg", 160):
            return False, "ramka Smart Grid"
        return audit.duplicates == 0, f"duplicates={audit.duplicates}, records={audit.records}"

    def _drain(target: QKDLink) -> None:
        while target.keys_remaining:
            number = min(MAX_KEY_PER_REQUEST, target.keys_remaining)
            got = target.kme_a.get_key("SAE-B", number=number)["keys"]
            target.kme_b.get_key_with_key_ids("SAE-A", [item["key_ID"] for item in got])

    def t25():
        alarm = link.copy("t25-qber")
        alarm.set_qber_alarm(True, "test QBER")
        qber_ok, qber_det = _expect(QBERAlarmError, lambda: hybrid_qkd_pqc_handshake(
            alarm, kem768, policy=QKDDegradationPolicy.FAIL_CLOSED, session_id=sid))
        fb = hybrid_qkd_pqc_handshake(alarm, kem768, dsa65, cert_pk=pk65,
                                      policy=QKDDegradationPolicy.FALLBACK_PQC, session_id=sid)
        fb_ok = (fb.mode == "PQC_ONLY_FALLBACK" and fb.mode_tag == b"H2-PQC-FALLBACK-v1" and fb.qkd_bytes == 0
                 and any(ev["reason"] == "QBERAlarmError" and ev["new_mode"] == "PQC_ONLY_FALLBACK"
                         for ev in fb.audit_events))
        empty = link.copy("t25-empty")
        _drain(empty)
        exh_ok, exh_det = _expect(KeyExhaustedError, lambda: hybrid_qkd_pqc_handshake(
            empty, kem768, policy=QKDDegradationPolicy.FAIL_CLOSED, session_id=sid))
        live = link.copy("t25-rekey")
        started = hybrid_qkd_pqc_handshake(live, kem768, session_id=sid)
        live.set_qber_alarm(True, "test QBER rekey")
        re_ok, re_det = _expect(QBERAlarmError, lambda: rekey_hybrid_qkd_pqc(
            live, kem768, started.chain_secret, sid, 1, policy=QKDDegradationPolicy.FAIL_CLOSED))
        fb_ep = rekey_hybrid_qkd_pqc(live, kem768, started.chain_secret, sid, 1,
                                     policy=QKDDegradationPolicy.FALLBACK_PQC)
        ep_ok = (fb_ep.mode == "PQC_ONLY_FALLBACK" and fb_ep.label == b"H2-PQC-FALLBACK-v1"
                 and fb_ep.key_ID is None and not fb_ep.qkd_in_ikm
                 and any(ev["reason"] == "QBERAlarmError" for ev in fb_ep.audit_events))
        synced = link.copy("t25-sync")
        removed = synced.inject_sync_fault(1)
        hs = hybrid_qkd_pqc_handshake(synced, kem768, session_id=sid)
        sync_ok = (hs.mode == "H2-HYB" and hs.key_ID not in removed and hs.client_keys == hs.server_keys
                   and any(ev["reason"] == "UnknownKeyIDError" for ev in hs.audit_events))
        ok = qber_ok and fb_ok and exh_ok and re_ok and ep_ok and sync_ok
        return ok, (f"QBER {qber_det}; fallback handshake {fb.mode}; wyczerpanie {exh_det}; "
                    f"rekey {re_det}; epoka {fb_ep.mode}; resync key_ID {hs.key_ID}")

    def t26():
        hs = hybrid_qkd_pqc_handshake(link, kem768, dsa65, with_cert=True, cert_pk=pk65, session_id=sid)
        issued.append(hs.key_ID)
        ep = rekey_hybrid_qkd_pqc(link, kem768, hs.chain_secret, sid, 1)
        issued.append(ep.key_ID)
        ok = (ep.qkd_bytes == 32 and ep.eqrng_draw_B == 96 and hs.qkd_bytes == 32 and hs.eqrng_draw_B >= 128)
        return ok, f"epoka {ep.qkd_bytes} B QKD + {ep.eqrng_draw_B} B EQRNG; handshake ML-DSA {hs.eqrng_draw_B} B"

    def t27():
        stock = compute_initial_stock(clavis["trace"], clavis["stats"]["session_time_s"], 10e9, GB)
        bud = integrated_budget(clavis["stats"], data_dir)
        s100, s50 = stock["shares"]["100"], stock["shares"]["50"]
        odra, ref = bud["odra_b5q"], bud["reference_10g_1gib"]
        ok = (stock["N_req"] == 5969 and abs(stock["dt_epoch_s"] - 0.8589934592) < 1e-12
              and round(stock["qkd_demand_bps"], 2) == 298.02 and round(stock["mlkem_demand_bps"], 2) == 894.07
              and s100["initial_stock"] == 1009 and s100["end_saldo"] == 3056
              and s50["initial_stock"] == 2061 and s50["end_saldo"] == -1457
              and s100["without_remainder"] == {"initial_stock": 1009, "end_saldo": 3053}
              and s50["without_remainder"] == {"initial_stock": 2065, "end_saldo": -1461}
              and odra["pool_B"] == 216_384 and odra["epochs_96"] == 2254
              and odra["sessions_128"] == 1690 and odra["remainder_B"] == 64
              and round(odra["wall_bps"], 2) == 1505.82 and round(odra["coverage_wall"], 3) == 1.684
              and round(odra["surplus_wall_bps"], 2) == 611.75
              and round(odra["server_bps"], 2) == 1629.57
              and round(odra["eq_only_wall_bps"], 2) == 3011.63
              and round(odra["eq_only_server_bps"], 2) == 3259.14
              and round(bud["clavis"]["supply_50_bps"], 2) == 225.34
              and round(bud["clavis"]["keys_per_s_32B"], 2) == 1.76
              and ref["bottleneck_100"] == "BRAK" and ref["bottleneck_50"] == "QKD")
        return ok, (f"N_req {stock['N_req']}, 100% {s100['initial_stock']}/{s100['end_saldo']:+d}, "
                    f"50% {s50['initial_stock']}/{s50['end_saldo']:+d}, "
                    f"Odra {odra['pool_B']} B, pokrycie {odra['coverage_wall']:.3f}x")

    c.add(20, "H2-HYB handshake L3/L5, bez ML-DSA i z ML-DSA", t20)
    c.add(21, "Flip 1 bitu SS_QKD odrzuca binder", t21)
    c.add(22, "Flip 1 bitu ct ML-KEM odrzuca lot serwera", t22)
    c.add(23, "Flip 1 bitu ek lub key_ID odrzuca KeyConfirm", t23)
    c.add(24, "NonceAuditLog: handshake, 1000+1000 ramek, 5 epok", t24)
    c.add(25, "FAIL_CLOSED, FALLBACK_PQC i resynchronizacja", t25)
    c.add(26, "Zuzycie 32 B QKD + 96 B EQRNG na epoke", t26)
    c.add(27, "Zapas poczatkowy i bilans Odry 5 B_5q", t27)

    c.rows.sort(key=lambda r: r["no"])
    n_ok = sum(r["ok"] for r in c.rows)
    log.info("=== verify_hybrid2: %d/%d testow zaliczonych ===", n_ok, len(c.rows))
    return {"all_passed": n_ok == len(c.rows), "n_tests": len(c.rows), "n_passed": n_ok, "checks": c.rows,
            "link_stats": link.stats()}


# Wartosci kontrolne (sekcja 5 instrukcji): nazwa, pobranie z results, oczekiwana wartosc, tolerancja, jednostka.
# Tolerancja = polowa ostatniej podanej cyfry (dla wartosci "ok."), 0 dla wartosci dokladnych.

def _g(*path) -> Callable[[dict], float]:
    def get(res: dict):
        x = res
        for p in path:
            x = x[p]
        return x
    return get


def _row(rows, key, value, col):
    return next(r for r in rows if r[key] == value)[col]


CONTROL_VALUES: list[tuple[str, Callable[[dict], float], float, float, str]] = [
    ("Cykle sesji (udane)", _g("clavis", "stats", "n_cycles"), 8, 0, ""),
    ("Suma bitow przesianych", _g("clavis", "stats", "sum_sifted_bits"), 6_217_948, 0, "bit"),
    ("Suma bitow tajnych", _g("clavis", "stats", "sum_secret_bits"), 2_310_633, 0, "bit"),
    *[(f"QBER cyklu {i + 1}", (lambda i: lambda r: 100 * r["clavis"]["stats"]["qber_per_cycle"][i])(i), v, 0.0005, "%")
      for i, v in enumerate((1.608, 1.434, 1.476, 1.597, 1.543, 1.439, 1.595, 1.576))],
    ("QBER sredni (niewazony)", lambda r: 100 * r["clavis"]["stats"]["qber_mean"], 1.5335, 0.001, "%"),
    ("QBER wazony", lambda r: 100 * r["clavis"]["stats"]["qber_weighted_mean"], 1.5155, 0.001, "%"),
    ("QBER sigma miedzy cyklami", lambda r: 100 * r["clavis"]["stats"]["qber_std"], 0.073, 0.0005, "p.p."),
    ("r (tajne/przesiane)", _g("clavis", "stats", "r_weighted"), 0.3716, 0.00005, ""),
    ("r cykli min", lambda r: min(r["clavis"]["stats"]["r_per_cycle"]), 0.348, 0.0005, ""),
    ("r cykli max", lambda r: max(r["clavis"]["stats"]["r_per_cycle"]), 0.379, 0.0005, ""),
    ("f_EC cykli min", lambda r: min(r["clavis"]["stats"]["f_EC_per_cycle"]), 1.14, 0.005, ""),
    ("f_EC cykli max", lambda r: max(r["clavis"]["stats"]["f_EC_per_cycle"]), 1.19, 0.005, ""),
    ("f_EC sredni", _g("clavis", "stats", "f_EC_mean"), 1.18, 0.005, ""),
    ("SKR_urzadzenie", _g("clavis", "stats", "SKR_urzadzenie_bps"), 423.11, 0.05, "bit/s"),
    ("Czas sesji", _g("clavis", "stats", "session_time_s"), 5127, 0, "s"),
    ("SKR_efektywny", _g("clavis", "stats", "SKR_efektywny_bps"), 450.68, 0.05, "bit/s"),
    ("SKR_probka", _g("clavis", "stats", "SKR_probka_plik_bps"), 204.82, 0.05, "bit/s"),
    ("Handshake H2-QKD SHA-384", lambda r: r["network"]["psk_handshake_B"]["sha384"], 568, 0, "B"),
    ("Handshake H2-QKD SHA-256", lambda r: r["network"]["psk_handshake_B"]["sha256"], 520, 0, "B"),
    ("udzial_puli", _g("clavis", "stats", "udzial_puli"), 0.454, 0.0005, ""),
    ("dT_min (SKR urzadzenia)", _g("key_budget", "delta_T_min_s", "urzadzenie"), 0.605, 0.0005, "s"),
    ("R_max @64 MiB (SKR urzadzenia)", lambda r: _rmax(r, "64 MiB"), 0.887, 0.0005, "Gb/s"),
    ("R_max @1 GiB (SKR urzadzenia)", lambda r: _rmax(r, "1 GiB"), 14.2, 0.05, "Gb/s"),
    ("KLR @64 MiB", lambda r: _lev(r, "64 MiB")["klr"], 2_097_152, 0, ":1"),
    ("KLR @1 GiB", lambda r: _lev(r, "1 GiB")["klr"], 33_554_432, 0, ":1"),
    ("Wolumen 4102 kluczy @1 GiB", lambda r: _lev(r, "1 GiB")["volume_B"] / 1024 ** 3, 4102, 0, "GiB"),
    ("Wolumen 4102 kluczy @1 GiB (TiB)", lambda r: _lev(r, "1 GiB")["volume_B"] / 1024 ** 4, 4.01, 0.005, "TiB"),
    ("T_wyczerp_bez_QKD 1 Gb/s @1 GiB", lambda r: _grid(r, "1 Gb/s", "1 GiB")["T_wyczerp_bez_QKD_h"], 9.8, 0.05, "h"),
    ("T_wyczerp_bez_QKD 10 Gb/s @1 GiB", lambda r: _grid(r, "10 Gb/s", "1 GiB")["T_wyczerp_bez_QKD_min"], 58.7, 0.05,
     "min"),
    ("T_wyczerp_bez_QKD 1 Gb/s @64 MiB", lambda r: _grid(r, "1 Gb/s", "64 MiB")["T_wyczerp_bez_QKD_min"], 36.7, 0.05,
     "min"),
    ("T_wyczerp_bez_QKD 10 Gb/s @64 MiB", lambda r: _grid(r, "10 Gb/s", "64 MiB")["T_wyczerp_bez_QKD_min"], 3.7, 0.05,
     "min"),
    ("Handshake H2-HYB-L3", lambda r: _hs_total(r, "H2-HYB-L3"), 2840, 0, "B"),
    ("Epoki 10 Gb/s 1 GiB", lambda r: _stock(r, "N_req"), 5969, 0, ""),
    ("Zapotrzebowanie QKD 10 Gb/s 1 GiB", lambda r: _stock(r, "qkd_demand_bps"), 298.02, 0.02, "bit/s"),
    ("Zapotrzebowanie ML-KEM 10 Gb/s 1 GiB", lambda r: _stock(r, "mlkem_demand_bps"), 894.07, 0.02, "bit/s"),
    ("Zapas poczatkowy 100%", lambda r: _share(r, "100", "initial_stock"), 1009, 0, "porcji"),
    ("Saldo koncowe 100%", lambda r: _share(r, "100", "end_saldo"), 3056, 0, "porcji"),
    ("Zapas poczatkowy 50%", lambda r: _share(r, "50", "initial_stock"), 2061, 0, "porcji"),
    ("Saldo koncowe 50%", lambda r: _share(r, "50", "end_saldo"), -1457, 0, "porcji"),
    ("Odra 5 B_5q pula", lambda r: _odra(r, "pool_B"), 216_384, 0, "B"),
    ("Odra 5 B_5q porcje 96 B", lambda r: _odra(r, "epochs_96"), 2254, 0, ""),
    ("Odra 5 B_5q sesje 128 B", lambda r: _odra(r, "sessions_128"), 1690, 0, ""),
    ("Odra 5 B_5q reszta", lambda r: _odra(r, "remainder_B"), 64, 0, "B"),
    ("Odra 5 B_5q czas rzeczywisty", lambda r: _odra(r, "wall_bps"), 1505.82, 0.1, "bit/s"),
    ("Odra 5 B_5q serwer", lambda r: _odra(r, "server_bps"), 1629.57, 0.1, "bit/s"),
    ("Odra 5 B_5q tylko EQ rzeczywisty", lambda r: _odra(r, "eq_only_wall_bps"), 3011.63, 0.1, "bit/s"),
    ("Odra 5 B_5q tylko EQ serwer", lambda r: _odra(r, "eq_only_server_bps"), 3259.14, 0.1, "bit/s"),
    ("Odra 5 B_5q nadwyzka", lambda r: _odra(r, "surplus_wall_bps"), 611.75, 0.05, "bit/s"),
    ("Odra 5 B_5q pokrycie", lambda r: _odra(r, "coverage_wall"), 1.684, 0.005, "x"),
    ("ML-KEM-768 ek", lambda r: _hs_field(r, "H2-HYB-L3", "client_share_B"), 1184, 0, "B"),
    ("ML-KEM-768 ct", lambda r: _hs_field(r, "H2-HYB-L3", "server_share_B"), 1088, 0, "B"),
    ("NonceAuditLog.duplicates", lambda r: _nonce_duplicates(r), 0, 0, ""),
    ("AES-256-GCM bez rotacji", lambda r: _dp0(r["benchmarks"]["dataplane"]), 49.0, 2.45, "Gb/s"),
    ("delta (kalibracja SKR)", _g("eve", "summary", "delta"), 0.38, 0.005, ""),
    ("Q_kal", lambda r: 100 * r["eve"]["summary"]["Q_kal"], 4.93, 0.05, "%"),
    ("f_kal", _g("eve", "summary", "f_kal"), 0.14, 0.005, ""),
    ("Prog Shor-Preskill", lambda r: 100 * r["eve"]["summary"]["Q_SP"], 11.0, 0.05, "%"),
    ("f_SP", _g("eve", "summary", "f_SP"), 0.39, 0.005, ""),
    ("Q_alarm (mu + 3 sigma)", lambda r: 100 * r["eve"]["summary"]["Q_alarm"], 1.74, 0.01, "%"),
    ("f_alarm (rzedu 1%)", _g("eve", "summary", "f_alarm"), 0.0164, 0.001, ""),
    ("Q(f=1)", lambda r: 100 * r["eve"]["summary"]["Q_f1"], 25.8, 0.05, "%"),
    ("AES-256-GCM bez rotacji: H2 vs H1", lambda r: 100 * (_dp0(r["benchmarks"]["dataplane"])
                                                          / _dp0(r["h1_reference"]["dataplane"]) - 1), 0.0, 5.0, "%"),
]


def _period_is(got, want) -> bool:
    return canon_size_label(got) == canon_size_label(want)


def _rmax(r, period):
    return next(x for x in r["key_budget"]["R_max"]
                if x["skr"] == "urzadzenie" and x["udzial"] == "1,0" and _period_is(x["period"], period))["R_max_Gbps"]


def _lev(r, period):
    return next(x for x in r["key_budget"]["leverage"]
                if x["scheme"].startswith("Hybryda 2") and _period_is(x["period"], period))


def _grid(r, link, period):
    return next(x for x in r["key_budget"]["grid"] if x["link"] == link and _period_is(x["period"], period))


def _hs_total(r, suite, scenario="I"):
    return next(h["total_B"] for h in r["network"]["handshakes"] if h["suite"] == suite and h["scenario"] == scenario)


def _hs_field(r, suite, field, scenario="I"):
    return next(h[field] for h in r["network"]["handshakes"] if h["suite"] == suite and h["scenario"] == scenario)


def _stock(r, field):
    return r["kms_dynamics"]["initial_stock"][field]


def _share(r, pct, field):
    return r["kms_dynamics"]["initial_stock"]["shares"][pct][field]


def _odra(r, field):
    return r["key_budget"]["integrated"]["odra_b5q"][field]


def _nonce_duplicates(r):
    audit = r.get("verification", {}).get("nonce_audit")
    extra = float(audit["duplicates"]) if isinstance(audit, dict) and "duplicates" in audit else 0.0
    row = next(c for c in r["verification"]["checks"] if c["no"] == 24)
    if not row["ok"]:
        return max(1.0, extra)
    match = re.search(r"duplicates=(\d+)", row.get("detail") or "")
    if not match:
        raise KeyError("brak duplicates w tescie 24")
    return float(match.group(1)) + extra


def _dp0(rows):
    return next(x for x in rows if x["rekey_period_MB"] is None)["throughput_Gbps"]


MEASURED_IN_QUICK_UNRELIABLE = {"AES-256-GCM bez rotacji: H2 vs H1", "AES-256-GCM bez rotacji"}


def control_report(results: dict) -> list[dict]:
    """Porownanie z sekcja 5; pozycje, ktorych jeszcze nie policzono, oznaczane jako 'brak'."""
    out = []
    quick = results.get("meta", {}).get("quick_mode", False)
    for name, get, expected, tol, unit in CONTROL_VALUES:
        try:
            value = float(get(results))
        except (KeyError, IndexError, TypeError, StopIteration):
            out.append({"name": name, "expected": expected, "tolerance": tol, "unit": unit, "value": None,
                        "status": "brak"})
            continue
        ok = abs(value - expected) <= tol + 1e-12
        status = "OK" if ok else "ODCHYLENIE"
        if quick and name in MEASURED_IN_QUICK_UNRELIABLE and not ok:
            status = "quick: pomiar niemiarodajny"
        out.append({"name": name, "expected": expected, "tolerance": tol, "unit": unit, "value": value,
                    "deviation": value - expected, "status": status})
    for r in out:
        if r["status"].startswith("quick"):
            log.info("  [quick] %-30s %.6g %s (oczekiwano %.6g +/- %.3g) - ocena dopiero w pelnym przebiegu",
                     r["name"], r["value"], r["unit"], r["expected"], r["tolerance"])
    n_ok = sum(r["status"] == "OK" for r in out)
    bad = [r for r in out if r["status"] == "ODCHYLENIE"]
    log.info("  wartosci kontrolne (sekcja 5): %d OK, %d odchylen, %d jeszcze nie policzonych",
             n_ok, len(bad), sum(r["status"] == "brak" for r in out))
    for r in bad:
        log.warning("  [ODCHYLENIE] %-30s %.6g %s (oczekiwano %.6g +/- %.3g)", r["name"], r["value"], r["unit"],
                    r["expected"], r["tolerance"])
    return out
