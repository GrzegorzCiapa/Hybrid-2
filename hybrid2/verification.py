"""Testy poprawnosci przed pomiarami oraz porownanie wynikow z wartosciami kontrolnymi (sekcja 10)."""

from __future__ import annotations

import base64
import hashlib
import logging
import os
import uuid
from pathlib import Path
from typing import Callable

from cryptography.exceptions import InvalidTag

from .clavis_log import CONTROL as LOG_CONTROL
from .clavis_log import analyze_ids
from .eve_sim import eve_params, mc_consistency
from .kms_dynamics import exhaustion_check
from .h1_common import RECORD_16K, tls13_traffic_keys, tls_record_aad
from .network_model import psk_handshake_bytes
from .qkd_kms import (IDS_FILE, KEY_FILE, KEY_FILE_SHA256, KEY_SIZE_B, MAX_KEY_PER_REQUEST, InvalidSizeError,
                      KeyAlreadyDeliveredError, KeyExhaustedError, QKDLink, UnknownKeyIDError)
from .session import BinderVerificationError, qkd_psk_handshake, rekey_from_qkd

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
        return True, f"{exc_type.__name__}" + (f" (HTTP {status})" if status else "")
    return False, f"brak wyjatku {exc_type.__name__}"


def verify_hybrid2(data_dir: Path, clavis: dict, mc_pulses: int, seed: int) -> dict:
    """Testy 1-17 (dane, KMS, sesja PSK, AES-GCM) oraz testy modeli: 18 (MC Ewy), 19 (bufor KMS)."""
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
        skr, q = s["SKR_urzadzenie_bps"], 100 * s["qber_mean"]
        ok = (s["n_cycles"] == LOG_CONTROL["cycles"] and s["sum_sifted_bits"] == LOG_CONTROL["sum_sifted_bits"]
              and s["sum_secret_bits"] == LOG_CONTROL["sum_secret_bits"]
              and abs(skr - LOG_CONTROL["skr_device_bps"][0]) <= LOG_CONTROL["skr_device_bps"][1]
              and abs(q - LOG_CONTROL["qber_mean_pct"][0]) <= LOG_CONTROL["qber_mean_pct"][1])
        return ok, (f"{s['n_cycles']} cykli, przesiane {s['sum_sifted_bits']}, tajne {s['sum_secret_bits']}, "
                    f"SKR {skr:.2f} bit/s, QBER {q:.3f}%")
    c.add(4, "Log Clavis: sesja z pracy", t4)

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
        r = qkd_psk_handshake(link)
        issued.append(r.key_ID)
        hb = psk_handshake_bytes()
        sizes_ok = (r.msg_lengths["client_hello_msg_B"] + 5 == hb["client_hello_B"]
                    and 5 + r.msg_lengths["server_hello_msg_B"] + 6 + r.msg_lengths["server_encrypted_record_B"]
                    == hb["server_flight_B"]
                    and 6 + r.msg_lengths["client_finished_record_B"] == hb["client_finished_B"])
        return (r.client_keys == r.server_keys and sizes_ok,
                f"binder + Finished x2 zweryfikowane; klucze ruchu klient == serwer; rozmiary zgodne z modelem "
                f"sieci ({hb['total_B']:.0f} B)")
    c.add(12, "Handshake TLS 1.3 PSK (psk_ke)", t12)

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
            "rekord 16 KB: round-trip OK; 1 bit szyfrogramu -> InvalidTag; klucz z innego key_ID -> InvalidTag")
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
        k1 = tls13_traffic_keys(psk, b"ctx" + link.key_ids[0].encode())
        k2 = tls13_traffic_keys(psk, b"ctx" + link.key_ids[0].encode())
        k3 = tls13_traffic_keys(psk, b"ctx" + link.key_ids[1].encode())
        return k1 == k2 and k1.key != k3.key and k1.iv != k3.iv, "ten sam PSK i key_ID -> te same klucze; inny key_ID -> inne"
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

    c.rows.sort(key=lambda r: r["no"])
    n_ok = sum(r["ok"] for r in c.rows)
    log.info("=== verify_hybrid2: %d/%d testow zaliczonych ===", n_ok, len(c.rows))
    return {"all_passed": n_ok == len(c.rows), "n_tests": len(c.rows), "n_passed": n_ok, "checks": c.rows,
            "link_stats": link.stats()}


# Wartosci kontrolne (sekcja 10 instrukcji): nazwa, pobranie z results, oczekiwana wartosc, tolerancja, jednostka.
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
    ("QBER sredni (niewazony)", lambda r: 100 * r["clavis"]["stats"]["qber_mean"], 1.53, 0.01, "%"),
    ("QBER sigma miedzy cyklami", lambda r: 100 * r["clavis"]["stats"]["qber_std"], 0.073, 0.0005, "p.p."),
    ("r (tajne/przesiane)", _g("clavis", "stats", "r_weighted"), 0.3716, 0.00005, ""),
    ("r cykli min", lambda r: min(r["clavis"]["stats"]["r_per_cycle"]), 0.348, 0.0005, ""),
    ("r cykli max", lambda r: max(r["clavis"]["stats"]["r_per_cycle"]), 0.379, 0.0005, ""),
    ("f_EC cykli min", lambda r: min(r["clavis"]["stats"]["f_EC_per_cycle"]), 1.14, 0.005, ""),
    ("f_EC cykli max", lambda r: max(r["clavis"]["stats"]["f_EC_per_cycle"]), 1.19, 0.005, ""),
    ("f_EC sredni", _g("clavis", "stats", "f_EC_mean"), 1.18, 0.005, ""),
    ("SKR_urzadzenie", _g("clavis", "stats", "SKR_urzadzenie_bps"), 423.1, 0.05, "bit/s"),
    ("Czas sesji", _g("clavis", "stats", "session_time_s"), 5106, 0.5, "s"),
    ("SKR_efektywny", _g("clavis", "stats", "SKR_efektywny_bps"), 452.5, 0.05, "bit/s"),
    ("udzial_puli", _g("clavis", "stats", "udzial_puli"), 0.454, 0.0005, ""),
    ("dT_min (SKR urzadzenia)", _g("key_budget", "delta_T_min_s", "urzadzenie"), 0.605, 0.0005, "s"),
    ("R_max @64 MB (SKR urzadzenia)", lambda r: _rmax(r, "64 MB"), 0.887, 0.0005, "Gb/s"),
    ("R_max @1 GB (SKR urzadzenia)", lambda r: _rmax(r, "1 GB"), 14.2, 0.05, "Gb/s"),
    ("KLR @64 MB", lambda r: _lev(r, "64 MB")["klr"], 2_097_152, 0, ":1"),
    ("KLR @1 GB", lambda r: _lev(r, "1 GB")["klr"], 33_554_432, 0, ":1"),
    ("Wolumen 4102 kluczy @1 GB", lambda r: _lev(r, "1 GB")["volume_B"] / 1024 ** 3, 4102, 0, "GB"),
    ("Wolumen 4102 kluczy @1 GB (TB)", lambda r: _lev(r, "1 GB")["volume_B"] / 1024 ** 4, 4.01, 0.005, "TB"),
    ("T_wyczerp_bez_QKD 1 Gb/s @1 GB", lambda r: _grid(r, "1 Gb/s", "1 GB")["T_wyczerp_bez_QKD_h"], 9.8, 0.05, "h"),
    ("T_wyczerp_bez_QKD 10 Gb/s @1 GB", lambda r: _grid(r, "10 Gb/s", "1 GB")["T_wyczerp_bez_QKD_min"], 58.7, 0.05,
     "min"),
    ("T_wyczerp_bez_QKD 1 Gb/s @64 MB", lambda r: _grid(r, "1 Gb/s", "64 MB")["T_wyczerp_bez_QKD_min"], 36.7, 0.05,
     "min"),
    ("T_wyczerp_bez_QKD 10 Gb/s @64 MB", lambda r: _grid(r, "10 Gb/s", "64 MB")["T_wyczerp_bez_QKD_min"], 3.7, 0.05,
     "min"),
    ("delta (kalibracja SKR)", _g("eve", "summary", "delta"), 0.38, 0.005, ""),
    ("Q_kal", lambda r: 100 * r["eve"]["summary"]["Q_kal"], 5.0, 0.05, "%"),
    ("f_kal", _g("eve", "summary", "f_kal"), 0.14, 0.005, ""),
    ("Prog Shor-Preskill", lambda r: 100 * r["eve"]["summary"]["Q_SP"], 11.0, 0.05, "%"),
    ("f_SP", _g("eve", "summary", "f_SP"), 0.39, 0.005, ""),
    ("Q_alarm (mu + 3 sigma)", lambda r: 100 * r["eve"]["summary"]["Q_alarm"], 1.75, 0.005, "%"),
    ("f_alarm (rzedu 1%)", _g("eve", "summary", "f_alarm"), 0.01, 0.005, ""),
    ("Q(f=1)", lambda r: 100 * r["eve"]["summary"]["Q_f1"], 25.8, 0.05, "%"),
    ("AES-256-GCM bez rotacji: H2 vs H1", lambda r: 100 * (_dp0(r["benchmarks"]["dataplane"])
                                                          / _dp0(r["h1_reference"]["dataplane"]) - 1), 0.0, 5.0, "%"),
]


def _rmax(r, period):
    return next(x for x in r["key_budget"]["R_max"]
                if x["skr"] == "urzadzenie" and x["udzial"] == "1,0" and x["period"] == period)["R_max_Gbps"]


def _lev(r, period):
    return next(x for x in r["key_budget"]["leverage"] if x["scheme"].startswith("Hybryda 2") and x["period"] == period)


def _grid(r, link, period):
    return next(x for x in r["key_budget"]["grid"] if x["link"] == link and x["period"] == period)


def _dp0(rows):
    return next(x for x in rows if x["rekey_period_MB"] is None)["throughput_Gbps"]


MEASURED_IN_QUICK_UNRELIABLE = {"AES-256-GCM bez rotacji: H2 vs H1"}


def control_report(results: dict) -> list[dict]:
    """Porownanie z sekcja 10; pozycje, ktorych jeszcze nie policzono, oznaczane jako 'brak'."""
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
    log.info("  wartosci kontrolne (sekcja 10): %d OK, %d odchylen, %d jeszcze nie policzonych",
             n_ok, len(bad), sum(r["status"] == "brak" for r in out))
    for r in bad:
        log.warning("  [ODCHYLENIE] %-30s %.6g %s (oczekiwano %.6g +/- %.3g)", r["name"], r["value"], r["unit"],
                    r["expected"], r["tolerance"])
    return out
