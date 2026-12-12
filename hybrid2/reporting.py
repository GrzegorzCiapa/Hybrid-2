"""Specyfikacja srodowiska, eksport wynikow (JSON, CSV, LaTeX, PNG, headline.json)."""

from __future__ import annotations

import logging
import platform
import sys
from importlib import metadata
from pathlib import Path

import numpy as np

from .h1_common import (DPI, GB, KB, MB, TLS_ASSUMPTIONS, _cpuid_flags, _pl, _setup_mpl, _size_short, _table, _tex,
                        fmt_bytes_pl, fmt_pl, write_csv, write_json)

log = logging.getLogger("hybrid2.report")

H2_COL = "#2471a3"
H2_TEAL = "#17a589"
H2_PHASES = (("KME (get_key + get_key_with_key_ids)", "kme", "#1a5276"),
             ("Harmonogram kluczy RFC 8446 (HKDF)", "keyschedule", "#2e86c1"),
             ("Binder + Finished (HMAC)", "binder_finished", "#76d7c4"))
H1_COLS = {"A2": "#95a5a6", "D1": "#27ae60", "D2": "#1e8449", "ML-KEM-768": "#27ae60", "ML-KEM-1024": "#1e8449"}
OTP_COL = "#8e44ad"
THR_COL = "#c0392b"
LINK_1G = "1 Gb/s (RTT 2 ms)"

LIMITATIONS = [
    "Klucz QKD pochodzi z rzeczywistego pomiaru, ale tylko po stronie Boba (naprzemienna rezerwacja KeyID). "
    "Obie strony symulacji używają tej samej kopii.",
    "KME działa w procesie; brak opóźnień sieciowych i mTLS interfejsu ETSI 014.",
    "Atak Ewy to wyłącznie przechwyć-i-wyślij na ułamku impulsów; nie modelujemy ataku PNS na impulsy "
    "wielofotonowe WCP (Clavis II nie używa stanów pułapkowych), ataków na detektory ani ataków na kanał klasyczny.",
    "Model SKR(Q) jest kalibrowany do 8 cykli w wąskim zakresie QBER (ok. 1,4–1,6%); ekstrapolacja do wyższych "
    "QBER jest przybliżeniem.",
    "Przepustowości sieci pochodzą z modelu analitycznego (jak w H1) ze zmierzonymi czasami CPU.",
    "Pomiary CPU na jednym rdzeniu laptopa (Windows 11, Python + OpenSSL przez cryptography) – jak w H1.",
]

HEADLINE_CONSOLE = (
    "aes_bez_rotacji_Gbps", "aes_co_64MB_Gbps", "aes_co_1MB_Gbps", "sesja_H2_mediana_us", "sesja_D1_vs_H2_x",
    "R_max_64MB_Gbps", "R_max_1GB_Gbps", "f_alarm", "Q_kal_pct", "T_wyczerp_10Gbps_1GB_od_ataku_min",
)


# Srodowisko i zalozenia

def collect_environment(pinning: dict) -> dict:
    """Jak collect_environment() z Hybrydy 1, bez czesci liboqs."""
    from cryptography.hazmat.backends.openssl import backend
    pkgs = {}
    for p in ("cryptography", "numpy", "scipy", "matplotlib"):
        try:
            pkgs[p] = metadata.version(p)
        except metadata.PackageNotFoundError:
            pkgs[p] = None
    try:
        flags = _cpuid_flags()
    except Exception as exc:  # noqa: BLE001
        flags = {"error": repr(exc)}
    return {
        "os": f"{platform.system()} {platform.release()} ({platform.version()})",
        "machine": platform.machine(),
        "cpu": flags.pop("brand", platform.processor()),
        "cpu_flags": flags,
        "python": sys.version,
        "openssl": backend.openssl_version_text(),
        "packages": pkgs,
        "pinning": pinning,
        "timer": "time.perf_counter_ns()",
    }


def build_assumptions(results: dict) -> dict:
    """Wszystkie nazwane zalozenia (ASSUMPTIONS) w jednym miejscu results.json."""
    from .eve_sim import EVE_ASSUMPTIONS
    from .kms_dynamics import KMS_ASSUMPTIONS
    from .network_model import PSK_ASSUMPTIONS
    from .qkd_kms import KEY_FILE, KEY_FILE_SHA256, KEY_SIZE_BITS, MAX_KEY_PER_REQUEST, NAMESPACE
    meta, st = results["meta"], results["clavis"]["stats"]
    kd = results.get("kms_dynamics", {})
    return {
        "jednostki": {
            "rozmiary": "binarne: 1 KB = 1024 B, 1 MB = 1024^2 B, 1 GB = 1024^3 B, 1 TB = 1024^4 B",
            "przepustowosci": "dziesietne: 1 Mb/s = 10^6 bit/s, 1 Gb/s = 10^9 bit/s",
        },
        "dane_wejsciowe": {
            "key_file": KEY_FILE, "key_file_sha256": KEY_FILE_SHA256,
            "key_file_bits": st["key_file_bits"], "n_keys": st["key_file_bits"] // KEY_SIZE_BITS,
            "sesja": "ostatnia sesja QKDSequence z 8 cyklami Succeeded (2026-12-04), od SOFTWARE_START do "
                     "nastepnego SOFTWARE_START",
            "czas_sesji": "od SOFTWARE_START do ostatniego DISTILLATION_RESULT (wariant do ostatniego "
                          "DISTILLATION_START eksportowany obok)",
            "SKR_urzadzenie": "srednia wartosci SECRET_KEY_RATE z logu sesji",
            "SKR_efektywny": "suma bitow tajnych / czas sesji",
            "udzial_puli": "bity w pliku klucza / suma bitow tajnych sesji (naprzemienna rezerwacja KeyID)",
        },
        "kms": {
            "interfejs": "ETSI GS QKD 014 v1.1.1 w procesie (get_status, get_key, get_key_with_key_ids), bez HTTP",
            "key_size_bits": KEY_SIZE_BITS, "max_key_per_request": MAX_KEY_PER_REQUEST,
            "key_ID": f"UUIDv5(namespace {NAMESPACE}, KeyID Clavisa)",
            "fail_closed": "kazdy klucz wydawany raz; wyczerpanie -> KeyExhaustedError (HTTP 503); reset() tylko "
                           "w benchmarkach, logowany i liczony",
        },
        "tls_psk": PSK_ASSUMPTIONS,
        "tls_h1": TLS_ASSUMPTIONS,
        "pomiary": {
            "metoda": "measure_ns() i petle warstwy danych skopiowane z Hybrydy 1 (perf_counter_ns, GC wylaczony, "
                      "przypiecie do rdzenia P)",
            "config": results.get("benchmarks", {}).get("config"),
        },
        "ewa": EVE_ASSUMPTIONS,
        "kms_dynamics": {**KMS_ASSUMPTIONS, "horizon_h": kd.get("horizon_h"), "attack_h": kd.get("attack_h"),
                         "attack_f": kd.get("attack_f"), "keys_start": kd.get("keys_start"),
                         "trace_period_s": kd.get("trace_period_s")},
        "seed": meta.get("seed"),
        "cli": meta.get("cli"),
        "limitations": LIMITATIONS,
    }


def load_h1_reference(path: Path) -> dict:
    """Wyniki Hybrydy 1 (tylko odczyt). Brak pliku -> porownania oznaczane jako 'brak danych H1'."""
    import json
    if not path.exists():
        log.warning("  brak %s - porownania z Hybryda 1 oznaczone jako 'brak danych H1'", path)
        return {"available": False, "note": "brak danych H1", "path": str(path)}
    r = json.loads(path.read_text(encoding="utf-8"))
    b, n = r["benchmarks"], r["network"]
    suites = ("A2", "D1", "D2")
    hs = [{k: h[k] for k in ("suite", "label", "median_us", "p95_us", "p99_us", "mean_us", "handshakes_per_s",
                             "kem_median_us", "sig_median_us", "kdf_aead_median_us")}
          for h in b["handshake"] if h["suite"] in suites]
    ent = [x for x in r["entropy_budget"]["rows"] if x["pool"] == "5Q" and x["level"].startswith("L3")]
    out = {
        "available": True, "path": str(path), "zrodlo": "zmierzone/model (Hybryda 1)",
        "meta": r["meta"], "environment": {k: r["environment"].get(k) for k in ("cpu", "python", "openssl",
                                                                                   "packages", "pinning")},
        "bench_config": b["config"],
        "handshake": hs, "dataplane": b["dataplane"], "otp": b["otp"], "smart_grid": b["smart_grid"],
        "network_handshakes": [h for h in n["handshakes"] if h["suite"] in suites],
        "network_rows": [x for x in n["rows"] if x["suite"] in suites],
        "entropy_5q_l3": ent[0] if ent else None,
        "aes_gcm_key_limit": r["entropy_budget"].get("aes_gcm_key_limit"),
    }
    log.info("  wczytano wyniki Hybrydy 1 (%s, %s, quick=%s): %d wierszy handshake, %d wierszy sieci",
             path.name, r["meta"].get("generated"), r["meta"].get("quick_mode"), len(hs), len(out["network_rows"]))
    return out


# Wybor wierszy

def _h1(res: dict) -> dict:
    h1 = res.get("h1_reference") or {}
    return h1 if h1.get("available") else {}


def _dp_h2(res: dict, period_B: int | None) -> dict | None:
    return next((r for r in res["benchmarks"]["dataplane"] if r["rekey_period_B"] == period_B), None)


def _dp_h1(res: dict, kem: str | None, period_B: int | None) -> dict | None:
    for r in _h1(res).get("dataplane", []):
        p = None if r["rekey_period_MB"] is None else int(round(r["rekey_period_MB"] * MB))
        if p == period_B and (period_B is None or r["kem"] == kem):
            return r
    return None


def _net(res: dict, suite: str, data_B: int, scenario: str = "I", link: str = LINK_1G) -> dict | None:
    return next((r for r in res["network"]["rows"] if r["suite"] == suite and r["data_B"] == data_B
                 and r["scenario"] == scenario and r["link"] == link and r["loss_pct"] == 0), None)


def _net_hs(res: dict, suite: str, scenario: str = "I") -> dict | None:
    rows = res["network"]["handshakes"] + _h1(res).get("network_handshakes", [])
    return next((h for h in rows if h["suite"] == suite and h["scenario"] == scenario), None)


def _lev(res: dict, scheme_prefix: str, period: str) -> dict | None:
    return next((r for r in res["key_budget"]["leverage"] if r["scheme"].startswith(scheme_prefix)
                 and r["period"] == period), None)


def _rmax(res: dict, period: str, skr: str = "urzadzenie", udzial: str = "1,0") -> dict | None:
    return next((r for r in res["key_budget"]["R_max"] if r["period"] == period and r["skr"] == skr
                 and r["udzial"] == udzial), None)


def _scen(res: dict, name: str) -> dict | None:
    return next((r for r in res.get("kms_dynamics", {}).get("scenarios", []) if r["scenario"] == name), None)


def _dur_tex(s: float | None) -> str:
    if s is None:
        return "--"
    if s < 120:
        return f"{fmt_pl(s, 1)} s"
    if s < 2 * 3600:
        return f"{fmt_pl(s / 60, 1)} min"
    return f"{fmt_pl(s / 3600, 2)} h"


def _dur_pl(s: float | None) -> str:
    if s is None:
        return "–"
    if s < 120:
        return f"{_pl(s, 1)} s"
    if s < 2 * 3600:
        return f"{_pl(s / 60, 1)} min"
    return f"{_pl(s / 3600, 2)} h"


def _pct(x: float | None, nd: int = 3) -> str:
    return "--" if x is None else fmt_pl(100 * x, nd)


# Tabele LaTeX

def write_latex(res: dict, path: Path) -> None:
    out = ["% Tabele Hybrydy 2 - wymagany pakiet booktabs", ""]
    st = res["clavis"]["stats"]

    body = [
        ["Sesja (start, log Clavis II)", _tex(st["session_start"])],
        ["Długość linii (szpula) [km]", fmt_pl(st["calibration"]["LINE_LENGTH_km"]["mean"], 3)],
        ["Cykle udane / wszystkie", f"{st['n_cycles']} / {st['n_cycles_total']}"],
        ["Bity surowe", fmt_pl(st["sum_raw_bits"], 0)],
        ["Bity przesiane", fmt_pl(st["sum_sifted_bits"], 0)],
        ["Bity tajne", fmt_pl(st["sum_secret_bits"], 0)],
        ["Bity ujawnione (Cascade)", fmt_pl(st["sum_disclosed_bits"], 0)],
        ["QBER średni / ważony [\\%]", f"{_pct(st['qber_mean'])} / {_pct(st['qber_weighted_mean'])}"],
        ["QBER min / max [\\%]", f"{_pct(st['qber_min'])} / {_pct(st['qber_max'])}"],
        ["$\\sigma_{\\mathrm{cykl}}$ QBER [p.p.]", _pct(st["qber_std"])],
        ["$f_{EC}$ średni / ważony (min--max)",
         f"{fmt_pl(st['f_EC_mean'], 3)} / {fmt_pl(st['f_EC_weighted'], 3)} "
         f"({fmt_pl(min(st['f_EC_per_cycle']), 3)}--{fmt_pl(max(st['f_EC_per_cycle']), 3)})"],
        ["$r$ = tajne / przesiane (min--max)",
         f"{fmt_pl(st['r_weighted'], 4)} ({fmt_pl(min(st['r_per_cycle']), 3)}--{fmt_pl(max(st['r_per_cycle']), 3)})"],
        [f"SKR urządzenia [bit/s] (średnia {st['skr_device_n']} wartości)", fmt_pl(st["SKR_urzadzenie_bps"], 1)],
        ["Czas sesji [s]", fmt_pl(st["session_time_s"], 0)],
        ["SKR efektywny [bit/s] (bity tajne / czas sesji)", fmt_pl(st["SKR_efektywny_bps"], 1)],
        ["Przepływność przesiewania $R_{sift}$ [bit/s]", fmt_pl(st["R_sift_bps"], 1)],
        ["Średni odstęp cykli [s]", fmt_pl(st["cycle_interval_mean_s"], 1)],
        ["Przesiewanie / Cascade / PA / uwierzytelnienie [s] (śr. na cykl)",
         f"{fmt_pl(st['sifting_time_mean_s'], 2)} / {fmt_pl(st['cascade_time_mean_s'], 2)} / "
         f"{fmt_pl(st['pa_time_mean_s'], 3)} / {fmt_pl(st['auth_time_mean_s'], 3)}"],
        ["Klucz w pliku [bit] (klucze 256 bit)",
         f"{fmt_pl(st['key_file_bits'], 0)} ({fmt_pl(st['key_file_bits'] // 256, 0)})"],
        ["Udział puli (plik / bity tajne sesji)", fmt_pl(st["udzial_puli"], 3)],
    ]
    out.append(_table("Parametry sesji QKD Clavis II (BB84, 2026-12-04) odczytane z logów urządzenia",
                      "tab:h2_clavis", "lr", ["Wielkość", "Wartość"], body))

    s = res["benchmarks"]["session"]
    h1 = _h1(res)
    rows = [("H2", "PSK z QKD (psk\\_ke)", s)] + [(h["suite"], _tex(h["label"]), h) for h in h1.get("handshake", [])]
    body = []
    for sid, label, h in rows:
        hs = _net_hs(res, sid)
        g = [_net(res, sid, d) for d in (KB, MB, 100 * MB)]
        body.append([sid, label, fmt_pl(h["median_us"]), fmt_pl(h["p99_us"]), fmt_pl(h["handshakes_per_s"], 0),
                     fmt_pl(hs["total_B"], 0) if hs else "--", str(hs["segments_total"]) if hs else "--",
                     *[fmt_pl(x["goodput_Mbps"], 1) if x else "--" for x in g],
                     fmt_pl(g[0]["overhead_vs_A2_pct"], 2) if g[0] else "--",
                     fmt_pl(g[2]["overhead_vs_A2_pct"], 3) if g[2] else "--"])
    out.append(_table("Nawiązanie sesji (1 wątek): Hybryda 2 (TLS 1.3 z zewnętrznym PSK z QKD) wobec A2, D1, D2 z "
                      "Hybrydy 1. Goodput i narzut TTLB względem A2 z modelu sieci (1 Gb/s, RTT 2 ms, bez strat, "
                      "scenariusz I). H2 liczy pełny harmonogram kluczy RFC 8446 po obu stronach.",
                      "tab:h2_sesja", "llrrrrrrrrrr",
                      ["Wariant", "Zestaw", "Mediana [$\\mu$s]", "p99 [$\\mu$s]", "Sesje/s", "Start [B]",
                       "Segm.", "GP 1 KB", "GP 1 MB", "GP 100 MB", "Narzut 1 KB [\\%]", "Narzut 100 MB [\\%]"],
                      body))

    base = _dp_h2(res, None)
    periods = sorted({r["rekey_period_B"] for r in res["benchmarks"]["dataplane"] if r["rekey_period_B"]}
                     | {int(round(r["rekey_period_MB"] * MB)) for r in h1.get("dataplane", []) if r["rekey_period_MB"]},
                     reverse=True)
    body = []
    for p in [None] + periods:
        r2 = _dp_h2(res, p)
        r768, r1024 = _dp_h1(res, "ML-KEM-768", p), _dp_h1(res, "ML-KEM-1024", p)
        body.append(["brak rotacji" if p is None else f"co {_size_short(p)}",
                     str(r2["rekeys"]) if r2 else "--", fmt_pl(r2["qkd_key_B_used"], 0) if r2 else "--",
                     fmt_pl(r2["throughput_Gbps"], 2) if r2 else "--",
                     fmt_pl(100 * (r2["throughput_Gbps"] / base["throughput_Gbps"] - 1), 1) if r2 and p else "--",
                     fmt_pl(r768["throughput_Gbps"], 2) if r768 else "--",
                     fmt_pl(r1024["throughput_Gbps"], 2) if r1024 and p else "--"])
    otp2 = next(r for r in res["benchmarks"]["otp"] if "OTP" in r["cipher"])
    otp1 = next((r for r in h1.get("otp", []) if "OTP" in r["cipher"]), None)
    body.append(["OTP (XOR, klucz 1:1)", "--", fmt_pl(otp2["qkd_key_B_used"], 0), fmt_pl(otp2["throughput_Gbps"], 2),
                 "--", fmt_pl(otp1["throughput_Gbps"], 2) if otp1 else "--", "--"])
    out.append(_table(f"Przepustowość AES-256-GCM (strumień {base['stream_MB']:.0f} MB, rekordy 16 KB, mediana z "
                      f"{base['reps']} {'powtórzenia' if base['reps'] == 1 else 'powtórzeń'}) przy wymianie klucza QKD z bufora KMS co V bajtów (H2) oraz przy "
                      "rekeyingu ML-KEM z EQRNG (H1, ten sam laptop, ta sama metoda; H1: strumień "
                      f"{h1.get('bench_config', {}).get('dataplane_bytes', 0) // MB} MB). OTP: XOR numpy na "
                      "pełnej puli klucza.", "tab:h2_dataplane", "lrrrrrr",
                      ["Okres wymiany", "Wymian", "Klucz QKD [B]", "H2 QKD [Gb/s]", "$\\Delta$ H2 [\\%]",
                       "H1 ML-KEM-768 [Gb/s]", "H1 ML-KEM-1024 [Gb/s]"], body))

    kb = res["key_budget"]
    body = []
    for per in ("64 MB", "256 MB", "1 GB"):
        l2, l1 = _lev(res, "Hybryda 2", per), _lev(res, "Hybryda 1", per)
        ru, re_ = _rmax(res, per, "urzadzenie"), _rmax(res, per, "efektywny")
        rp = _rmax(res, per, "urzadzenie", "udzial_puli")
        body.append([per, fmt_pl(l2["keys"], 0), _tex(fmt_bytes_pl(l2["volume_B"])), fmt_pl(l2["klr"], 0),
                     fmt_pl(l1["keys"], 0) if l1 else "--", _tex(fmt_bytes_pl(l1["volume_B"])) if l1 else "--",
                     fmt_pl(l1["klr"], 0) if l1 else "--", fmt_pl(ru["R_max_Gbps"], 3), fmt_pl(re_["R_max_Gbps"], 3),
                     fmt_pl(rp["R_max_Gbps"], 3) if rp else "--"])
    otp_rows = [r for r in kb["leverage"] if r["scheme"].startswith("OTP")]
    otp_txt = "; ".join(f"{_tex(r['scheme'])}: {_tex(fmt_bytes_pl(r['volume_B']))}" for r in otp_rows)
    out.append(_table("Dźwignia klucza (KLR) i wolumen chroniony zapasem 4102 kluczy QKD (H2, 32 B na wymianę) wobec "
                      "jednej akwizycji 5Q z Hybrydy 1 (L3, PFS 96 B na rotację) oraz maksymalna szybkość łącza "
                      "$R_{max}(V) = \\mathrm{SKR} \\cdot 8V / 256$, przy której QKD nadąża. "
                      f"$\\Delta T_{{min}}$ = {fmt_pl(kb['delta_T_min_s']['urzadzenie'], 3)} s (SKR urządzenia), "
                      f"{fmt_pl(kb['delta_T_min_s']['efektywny'], 3)} s (SKR efektywny). OTP: {otp_txt}.",
                      "tab:h2_budzet", "lrrrrrrrrr",
                      ["V", "Wymian H2", "Wolumen H2", "KLR H2", "Rotacji H1", "Wolumen H1", "KLR H1",
                       "$R_{max}$ urz. [Gb/s]", "$R_{max}$ ef. [Gb/s]", "$R_{max}$ udz. [Gb/s]"], body))

    body = []
    for g in kb["grid"]:
        sc = _scen(res, f"{g['link']}, {g['period']}")
        body.append([g["link"], g["period"], fmt_pl(g["zuzycie_kluczy_s"], 3), fmt_pl(g["doplyw_kluczy_s"], 3),
                     "tak" if g["nadaza"] else "nie", "$\\infty$" if g["nadaza"] else _dur_tex(g["T_wyczerp_s"]),
                     _dur_tex(g["T_wyczerp_bez_QKD_s"]),
                     "--" if sc is None else ("brak w horyzoncie" if sc["t_exhaust_s"] is None
                                              else _dur_tex(sc["t_exhaust_s"]))])
    kd = res.get("kms_dynamics", {})
    out.append(_table("Nadążanie QKD za zapotrzebowaniem łącza (obciążenie 100\\%, SKR urządzenia): czas wyczerpania "
                      "zapasu 4102 kluczy z dopływem QKD (bez ataku) i bez dopływu (atak wykryty, nowe klucze "
                      "odrzucane). Ostatnia kolumna: symulacja bufora KMS z rzeczywistym śladem cykli i atakiem w "
                      f"{fmt_pl(kd.get('attack_h', 0), 1)} h (czas od startu).",
                      "tab:h2_nadazanie", "llrrcrrr",
                      ["Łącze", "V", "Zużycie [kl./s]", "Dopływ [kl./s]", "Nadąża", "$T$ z QKD", "$T$ bez QKD",
                       "Symulacja z atakiem"], body))

    e = res["eve"]["summary"]
    body = [
        ["$Q_0$ (średnia ważona cykli) [\\%]", _pct(e["Q0"]), "zmierzone"],
        ["$\\sigma_{\\mathrm{cykl}}$ / $\\sigma_{\\mathrm{tot}}$ [p.p.]",
         f"{_pct(e['sigma_cykl'])} / {_pct(e['sigma_tot'])}", "zmierzone / model"],
        ["Próg alarmu $Q_{alarm} = Q_0 + 3\\sigma_{tot}$ [\\%]", _pct(e["Q_alarm"]), "model"],
        ["$f_{alarm}$ (wariant: próg = maks. QBER cykli)", f"{fmt_pl(e['f_alarm'], 4)} ({fmt_pl(e['f_alarm_alt'], 4)})",
         "model"],
        ["Prawdopodobieństwo fałszywego alarmu na cykl", fmt_pl(e["P_false_alarm"], 5), "model"],
        ["Informacja Ewy $I_E(f_{alarm})$ [bit/bit przesiany]", fmt_pl(e["I_E_f_alarm"], 4), "model"],
        ["$\\delta$ (kalibracja SKR do pomiaru)", fmt_pl(e["delta"], 4), "model"],
        ["$Q_{kal}$ / $f_{kal}$ (SKR skalibrowany = 0)", f"{_pct(e['Q_kal'])} / {fmt_pl(e['f_kal'], 4)}", "model"],
        ["$Q_{SP}$ / $f_{SP}$ (Shor--Preskill = 0)", f"{_pct(e['Q_SP'])} / {fmt_pl(e['f_SP'], 4)}", "model"],
        ["$Q(f=1)$ [\\%]", _pct(e["Q_f1"]), "model"],
        ["SKR skalibrowany przy $f = 0$ / $f_{alarm}$ [bit/s]",
         f"{fmt_pl(e['SKR0_kal_bps'], 1)} / {fmt_pl(e['SKR_kal_at_f_alarm_bps'], 1)}", "model"],
        ["Maks. opóźnienie wykrycia (odstęp cykli)", _dur_tex(e["detection_delay_max_s"]), "zmierzone"],
        ["Bity tajne odrzucane przy wykryciu (śr. cykl)", fmt_pl(e["discarded_key_bits_per_detection"], 0),
         "zmierzone"],
    ]
    out.append(_table(f"Podsłuch Ewy (przechwyć-i-wyślij na ułamku $f$ impulsów): progi wykrycia i bezpieczeństwa. "
                      f"Monte Carlo: {fmt_pl(res['eve']['mc_pulses'], 0)} impulsów na punkt $f$, seed "
                      f"{res['eve']['seed']}.", "tab:h2_ewa", "lrl", ["Wielkość", "Wartość", "Źródło"], body))

    sg = res["benchmarks"]["smart_grid"]
    body = [[_tex(r["method"]), str(r["n"]), fmt_pl(r["median_us"], 2), fmt_pl(r["p99_us"], 2),
             fmt_pl(r["budget_share_p99_pct"], 2), "tak" if r["meets_limit_p99"] else "nie",
             fmt_pl(r["frame_wire_B"], 0), fmt_pl(r["qkd_key_per_frame_B"], 0),
             fmt_pl(r["wymagany_SKR_bit_s"] / 1000, 0), fmt_pl(r["wymagany_SKR_vs_urzadzenie"], 0),
             "$\\infty$" if r["pool_lifetime_s"] is None else fmt_pl(r["pool_lifetime_s"], 2)] for r in sg]
    out.append(_table(f"Ochrona ramki 160 B (IEC 61850, {fmt_pl(sg[0]['frame_rate_Hz'] / 1000, 0)} kHz) na tle "
                      "limitu 3 ms: wymagana przepływność klucza QKD i czas wyczerpania zapasu "
                      f"{fmt_pl(sg[2]['qkd_stock_B'], 0)} B przy SKR urządzenia "
                      f"{fmt_pl(sg[0]['SKR_urzadzenie_bps'], 1)} bit/s.", "tab:h2_smartgrid", "lrrrrcrrrrr",
                      ["Metoda", "N", "Mediana [$\\mu$s]", "p99 [$\\mu$s]", "p99 / limit [\\%]", "$<3$ ms",
                       "Ramka [B]", "Klucz/ramkę [B]", "Wym. SKR [kbit/s]", "$\\times$ SKR", "Zapas [s]"], body))
    path.write_text("\n".join(out), encoding="utf-8")


# Wykresy

def _tick(v, _pos=None) -> str:
    if v == 0:
        return "0"
    if abs(v) >= 1000:
        return _pl(v, 0)
    return f"{v:.6g}".replace(".", ",")


def _comma_axes(plt, ax, x=True, y=True) -> None:
    f = plt.FuncFormatter(_tick)
    if x:
        ax.xaxis.set_major_formatter(f)
    if y:
        ax.yaxis.set_major_formatter(f)


def fig1_dataplane_smartgrid(res: dict, path: Path) -> None:
    plt = _setup_mpl()
    b, h1 = res["benchmarks"], _h1(res)
    periods = sorted({r["rekey_period_B"] for r in b["dataplane"] if r["rekey_period_B"]}
                     | {int(round(r["rekey_period_MB"] * MB)) for r in h1.get("dataplane", []) if r["rekey_period_MB"]},
                     reverse=True)
    cols = [None] + periods
    fig, (a, bx) = plt.subplots(1, 2, figsize=(13, 5.2), gridspec_kw={"width_ratios": [1.25, 1]})
    x = np.arange(len(cols))
    series = [("Hybryda 2: klucz QKD z bufora KMS", lambda p: _dp_h2(res, p), H2_COL)]
    if h1:
        series += [("Hybryda 1: rekeying ML-KEM-768 (EQRNG)", lambda p: _dp_h1(res, "ML-KEM-768", p), H1_COLS["ML-KEM-768"]),
                   ("Hybryda 1: rekeying ML-KEM-1024 (EQRNG)",
                    lambda p: _dp_h1(res, "ML-KEM-1024", p) if p else None, H1_COLS["ML-KEM-1024"])]
    w = 0.8 / len(series)
    top = 0.0
    for i, (lab, get, col) in enumerate(series):
        xs, vals = [], []
        for xi, p in zip(x, cols):
            r = get(p)
            if r:
                xs.append(xi + (i - (len(series) - 1) / 2) * w)
                vals.append(r["throughput_Gbps"])
        if not vals:
            continue
        bars = a.bar(xs, vals, w, color=col, label=lab)
        top = max(top, max(vals))
        for bar, v in zip(bars, vals):
            a.text(bar.get_x() + bar.get_width() / 2, v * 1.01, _pl(v, 1), ha="center", va="bottom", fontsize=6.8,
                   rotation=90 if len(cols) > 6 else 0)
    otp = next(r for r in b["otp"] if "OTP" in r["cipher"])
    a.axhline(otp["throughput_Gbps"], color=OTP_COL, ls="--", lw=1.3,
              label=f"OTP (XOR numpy, klucz QKD 1:1): {_pl(otp['throughput_Gbps'], 2)} Gb/s")
    a.set_xticks(x, ["brak\nrotacji" if p is None else f"co\n{_size_short(p)}" for p in cols])
    a.set_ylabel("Przepustowość szyfrowania [Gb/s]")
    base = _dp_h2(res, None)
    a.set_title(f"(a) AES-256-GCM, strumień {base['stream_MB']:.0f} MB w rekordach 16 KB")
    a.set_ylim(0, max(top, otp["throughput_Gbps"]) * 1.3)
    _comma_axes(plt, a, x=False)
    a.legend(frameon=False, loc="upper right", fontsize=7.6)

    sg = b["smart_grid"]
    names = ["AES-256-GCM\n(klucz sesji, szyfrowanie)", "AES-256-GCM\n(klucz sesji, nadawca+odbiorca)",
             "Nowy klucz QKD na ramkę\n(KMS + HKDF + AES-GCM)", "OTP na ramkę\n(160 B klucza QKD)"][:len(sg)]
    names = [f"{n}\nramka: {_pl(r['frame_wire_B'], 0)} B" for n, r in zip(names, sg)]
    med = np.array([r["median_us"] for r in sg])
    p99 = np.array([r["p99_us"] for r in sg])
    y = np.arange(len(sg))
    bx.barh(y, med, 0.55, color=[H2_COL, "#5dade2", H2_TEAL, OTP_COL][:len(sg)],
            xerr=[np.zeros_like(med), p99 - med], capsize=4, ecolor="black")
    for yi, m, p, r in zip(y, med, p99, sg):
        bx.text(p * 1.3, yi - 0.12, f"{_pl(m, 2)} µs (p99 {_pl(p, 1)})", va="center", fontsize=7.5)
        if r["pool_lifetime_s"] is not None:
            bx.text(p * 1.3, yi + 0.2,
                    f"zapas klucza QKD: {_pl(r['pool_lifetime_s'], 2)} s; wymaga {_pl(r['wymagany_SKR_bit_s'] / 1000, 0)}"
                    f" kbit/s ({_pl(r['wymagany_SKR_vs_urzadzenie'], 0)}× SKR)",
                    va="center", fontsize=7, color=THR_COL)
    bx.axvline(3000, color=THR_COL, ls="--", lw=1.3, label="limit IEC 61850: 3 ms")
    bx.set_xscale("log")
    bx.set_yticks(y, names)
    bx.invert_yaxis()
    bx.set_xlim(med.min() / 3, 3000 * 40)
    _comma_axes(plt, bx, y=False)
    bx.set_xlabel("Opóźnienie ochrony ramki 160 B [µs] (mediana, wąs: p99, skala log.)")
    bx.set_title("(b) Smart Grid: klucz sesji z QKD vs klucz QKD na każdą ramkę")
    bx.legend(frameon=False, loc="lower right")
    fig.tight_layout()
    fig.savefig(path, dpi=DPI)
    plt.close(fig)


def fig2_eve(res: dict, path: Path) -> None:
    plt = _setup_mpl()
    e = res["eve"]
    s, p = e["summary"], e["params"]
    cv = {k: np.array(v, float) for k, v in e["curve"].items()}
    m = cv["f"] >= 0.0025
    f0 = 0.0013
    ticks = [f0, 0.0025, 0.005, 0.01, 0.02, 0.05, 0.1, 0.2, 0.5, 1.0]
    labels = ["0", "0,0025", "0,005", "0,01", "0,02", "0,05", "0,1", "0,2", "0,5", "1"]
    rows = e["rows"]
    fig, axes = plt.subplots(1, 3, figsize=(15, 4.9))

    def xaxis(ax):
        ax.set_xscale("log")
        ax.set_xlim(0.0011, 1.15)
        ax.set_xticks(ticks, labels, rotation=40, ha="right")
        ax.minorticks_off()
        ax.axvline(0.0019, color="#bbbbbb", lw=0.8, ls=":")
        ax.set_xlabel("Ułamek impulsów przechwyconych przez Ewę f (skala log.)")

    a = axes[0]
    a.axhspan(100 * p["qber_min"], 100 * p["qber_max"], color=H2_COL, alpha=0.12, lw=0,
              label="zakres QBER 8 cykli (min–max)")
    a.axhline(100 * s["Q0"], color=H2_COL, lw=1, label=f"Q0 = {_pl(100 * s['Q0'], 3)}%")
    for val, lab, ls in ((s["Q_alarm"], "Q_alarm (μ + 3σ)", "--"), (s["Q_kal"], "Q_kal (SKR skalibrowany = 0)", "-."),
                         (s["Q_SP"], "Shor–Preskill (11%)", (0, (6, 2)))):
        a.axhline(100 * val, color=THR_COL, ls=ls, lw=1.1, label=f"{lab}: {_pl(100 * val, 2)}%")
    a.axhline(25.0, color="#7f8c8d", ls=":", lw=1, label="25% (pełny przechwyć-i-wyślij)")
    a.plot(cv["f"][m], 100 * cv["Q"][m], color=H2_TEAL, lw=1.6, label="model Q(f) = Q0 + (1 − 2Q0) f / 4")
    mc = [r for r in rows if r["f"] > 0]
    a.errorbar([r["f"] for r in mc], [100 * r["Q_mc"] for r in mc],
               yerr=[[100 * (r["Q_mc"] - r["Q_mc_ci95_lo"]) for r in mc],
                     [100 * (r["Q_mc_ci95_hi"] - r["Q_mc"]) for r in mc]],
               fmt="o", ms=4, color="black", capsize=2.5, lw=0.9, label="Monte Carlo (95% CI)")
    r0 = next(r for r in rows if r["f"] == 0)
    a.errorbar([f0], [100 * r0["Q_mc"]], yerr=[[100 * (r0["Q_mc"] - r0["Q_mc_ci95_lo"])],
                                               [100 * (r0["Q_mc_ci95_hi"] - r0["Q_mc"])]],
               fmt="D", ms=4, color="black", capsize=2.5, lw=0.9)
    xaxis(a)
    a.set_yscale("log")
    a.set_yticks([1, 1.5, 2, 3, 5, 10, 20, 30], ["1", "1,5", "2", "3", "5", "10", "20", "30"])
    a.minorticks_off()
    a.set_ylim(1.2, 32)
    a.set_ylabel("QBER [%] (skala log.)")
    a.set_title("(a) QBER w funkcji ułamka podsłuchu")
    a.legend(frameon=False, fontsize=6.6, loc="upper left")

    bx = axes[1]
    bx.plot(cv["f"][m], cv["SKR_kal_bps"][m], color=H2_COL, lw=1.6, label="SKR skalibrowany do pomiaru (δ)")
    bx.plot(cv["f"][m], cv["SKR_SP_bps"][m], color=H2_TEAL, lw=1.4, ls="--", label="SKR Shor–Preskill (asympt.)")
    bx.plot([f0], [p["SKR_urzadzenie_bps"]], "D", color="black", ms=5,
            label=f"pomiar: SKR urządzenia {_pl(p['SKR_urzadzenie_bps'], 1)} bit/s (f = 0)")
    bx.plot([f0], [p["SKR_efektywny_bps"]], "o", mfc="white", mec="black", ms=5,
            label=f"pomiar: SKR efektywny {_pl(p['SKR_efektywny_bps'], 1)} bit/s")
    for val, lab, ls in ((s["f_alarm"], "f_alarm", "--"), (s["f_kal"], "f_kal", "-."), (s["f_SP"], "f_SP", (0, (6, 2)))):
        bx.axvline(val, color=THR_COL, ls=ls, lw=1.1)
        bx.text(val * 1.06, 0.98, f"{lab} = {_pl(val, 3)}", rotation=90, fontsize=7, color=THR_COL, va="top",
                transform=bx.get_xaxis_transform())
    xaxis(bx)
    bx.set_ylim(0, s["SKR0_SP_bps"] * 1.12)
    _comma_axes(plt, bx, x=False)
    bx.set_ylabel("Przepływność klucza tajnego SKR [bit/s]")
    bx.set_title("(b) Spadek SKR przy podsłuchu", pad=14)
    bx.legend(frameon=False, fontsize=6.8, loc="lower left", bbox_to_anchor=(0.07, 0.02))

    c = axes[2]
    c.plot(cv["f"][m], cv["P_wykrycia"][m], color=H2_COL, lw=1.6, label="model: próg Q_alarm (μ + 3σ)")
    c.plot(cv["f"][m], cv["P_wykrycia_alt"][m], color=H2_TEAL, lw=1.3, ls="--", label="model: próg = maks. QBER cykli")
    mcp = [r for r in rows if r["f"] > 0 and r.get("P_wykrycia_mc") is not None]
    c.plot([r["f"] for r in mcp], [r["P_wykrycia_mc"] for r in mcp], "o", color="black", ms=4,
           label="Monte Carlo (cykle)")
    c.plot([f0], [r0["P_wykrycia"]], "D", color="black", ms=4)
    c.axvline(s["f_alarm"], color=THR_COL, ls="--", lw=1.2, label=f"f_alarm = {_pl(s['f_alarm'], 4)}")
    c.axhline(0.99, color="#7f8c8d", ls=":", lw=1, label="P = 0,99")
    xaxis(c)
    c.set_ylim(-0.02, 1.05)
    _comma_axes(plt, c, x=False)
    c.set_ylabel("Prawdopodobieństwo wykrycia w jednym cyklu")
    c.set_title("(c) Wykrywalność podsłuchu (1 cykl destylacji)")
    c.legend(frameon=False, fontsize=6.8, loc="center right")
    fig.tight_layout()
    fig.savefig(path, dpi=DPI)
    plt.close(fig)


def fig3_kms_buffer(res: dict, path: Path) -> None:
    plt = _setup_mpl()
    kd = res["kms_dynamics"]
    tl = kd["timeline"]
    main = [r for r in kd["scenarios"] if r["group"] == "glowny"]
    colors = {"1 Gb/s, 1 GB": "#1a5276", "10 Gb/s, 1 GB": "#2e86c1", "1 Gb/s, 64 MB": H2_TEAL,
              "10 Gb/s, 64 MB": "#0e6655"}
    fig, ax = plt.subplots(figsize=(12, 5.4))
    t_att = kd["attack_h"]
    t_alarm = next((r["t_alarm_s"] for r in main if r["t_alarm_s"] is not None), None)
    horizon = kd["horizon_h"]
    ax.axvspan(0, t_att, color="#2ecc71", alpha=0.07, lw=0)
    if t_alarm is not None:
        ax.axvspan(t_att, t_alarm / 3600, color="#f1c40f", alpha=0.12, lw=0)
        ax.axvspan(t_alarm / 3600, horizon, color="#e67e22", alpha=0.08, lw=0)
    ymax = max(r["keys"] for r in tl) * 1.12
    for r in main:
        pts = [(q["t_h"], q["keys"]) for q in tl if q["scenario"] == r["scenario"]]
        t, k = np.array(pts).T
        thin = not r["attack"]
        col = colors.get(r["scenario"].replace(" (bez ataku)", ""), H2_COL)
        ax.plot(t, k, color=col, lw=0.9 if thin else 1.7, ls=":" if thin else "-",
                label=f"{r['scenario']}" + ("" if thin else " – atak"))
        if r["t_exhaust_s"] is not None:
            te = r["t_exhaust_s"] / 3600
            ax.plot([te], [0], "X", color=THR_COL, ms=8, zorder=5)
            txt = (f"pusty po {_dur_pl(r['t_exhaust_s'])}" if r["exhausted_before_attack"] or not r["attack"] else
                   f"pusty {_dur_pl(r['t_exhaust_from_attack_s'])} po ataku")
            ax.annotate(txt, (te, 0), xytext=(te + 0.05, ymax * (0.06 + 0.06 * main.index(r))), fontsize=7.5,
                        color=col, arrowprops={"arrowstyle": "-", "color": col, "lw": 0.6})
        elif r["attack"]:
            ax.text(horizon * 0.995, k[-1] + ymax * 0.015, f"brak wyczerpania w {_pl(horizon, 0)} h", ha="right",
                    va="bottom", fontsize=7.5, color=col)
    ax.axvline(t_att, color=THR_COL, ls="--", lw=1.3, label=f"początek ataku (f = {_pl(kd['attack_f'], 4)})")
    if t_alarm is not None:
        ax.axvline(t_alarm / 3600, color=THR_COL, ls=":", lw=1.2,
                   label=f"alarm po cyklu destylacji ({_pl(t_alarm / 3600, 2)} h)")
    from matplotlib.patches import Patch
    handles, labels = ax.get_legend_handles_labels()
    handles += [Patch(color="#2ecc71", alpha=0.2), Patch(color="#f1c40f", alpha=0.3), Patch(color="#e67e22", alpha=0.25)]
    labels += ["stan: QKD OK", "atak niewykryty (cykl w toku)", "stan: ALARM – praca na zapasie (X: BUFOR PUSTY → PQC)"]
    ax.legend(handles, labels, frameon=False, fontsize=7.4, loc="upper left", ncol=2)
    ax.set_xlim(0, horizon)
    ax.set_ylim(0, ymax * 1.25)
    _comma_axes(plt, ax)
    ax.set_xlabel("Czas [h]")
    ax.set_ylabel("Liczba kluczy 256 bit w buforze KMS")
    ax.set_title(f"Bufor KMS: zapas {_pl(kd['keys_start'], 0)} kluczy, dopływ z rzeczywistego śladu cykli Clavis II, "
                 "łącze obciążone w 100%")
    fig.tight_layout()
    fig.savefig(path, dpi=DPI)
    plt.close(fig)


def fig4_leverage_rmax(res: dict, path: Path) -> None:
    plt = _setup_mpl()
    kb = res["key_budget"]
    fig, (a, bx) = plt.subplots(1, 2, figsize=(13, 5.4), gridspec_kw={"width_ratios": [1, 1.1]})
    pers = ["64 MB", "256 MB", "1 GB"]
    otp2 = next(r for r in kb["leverage"] if r["scheme"].startswith("OTP (klucz QKD"))
    series = [("OTP (klucz QKD 1:1)", [otp2["volume_B"]] * 3, OTP_COL)]
    if _lev(res, "Hybryda 1", "64 MB"):
        series.append(("Hybryda 1: akwizycja 5Q, PFS 96 B / rotację",
                       [_lev(res, "Hybryda 1", p)["volume_B"] for p in pers], H1_COLS["D1"]))
    series.append(("Hybryda 2: 4102 klucze QKD, 32 B / wymianę", [_lev(res, "Hybryda 2", p)["volume_B"] for p in pers],
                    H2_COL))
    x = np.arange(len(pers))
    w = 0.8 / len(series)
    for i, (lab, vals, col) in enumerate(series):
        bars = a.bar(x + (i - (len(series) - 1) / 2) * w, vals, w, color=col, label=lab)
        for bar, v in zip(bars, vals):
            a.text(bar.get_x() + bar.get_width() / 2, v * 1.6, fmt_bytes_pl(v), ha="center", va="bottom", fontsize=7,
                   rotation=90)
    a.set_yscale("log")
    a.set_yticks([1024 ** k for k in range(1, 6)], ["1 KB", "1 MB", "1 GB", "1 TB", "1 PB"])
    a.minorticks_off()
    a.set_xticks(x, [f"wymiana co {p}" for p in pers])
    a.set_ylabel("Maksymalny wolumen chronionych danych (skala log.)")
    a.set_title("(a) Dźwignia klucza: wolumen z jednego zapasu klucza")
    a.set_ylim(otp2["volume_B"] / 4, max(max(v) for _, v, _ in series) * 400)
    a.legend(frameon=False, loc="upper left", fontsize=7.6)

    curve = kb["R_max_curve"]
    for skr, col in (("urzadzenie", H2_COL), ("efektywny", H2_TEAL)):
        for ud, ls in (("1,0", "-"), ("udzial_puli", "--")):
            pts = sorted((r["period_B"], r["R_max_bps"]) for r in curve if r["skr"] == skr and r["udzial"] == ud)
            if not pts:
                continue
            v, rm = np.array(pts, float).T
            skr_bps = kb["inputs"]["skr_bps"][skr]
            lab = (f"SKR {'urządzenia' if skr == 'urzadzenie' else 'efektywny'} {_pl(skr_bps, 1)} bit/s" +
                   ("" if ud == "1,0" else f", udział puli {_pl(kb['inputs']['udzial_puli'], 3)}"))
            bx.plot(v, rm / 1e9, color=col, ls=ls, lw=1.6 if ud == "1,0" else 1.1, label=lab)
    for g in (1, 10, 100):
        bx.axhline(g, color="#7f8c8d", ls=":", lw=0.9)
        bx.text(curve[0]["period_B"] * 1.1, g * 1.08, f"{g} Gb/s", fontsize=7.5, color="#555555")
    for per, vb in (("64 MB", 64 * MB), ("1 GB", GB)):
        r = _rmax(res, per)
        bx.axvline(vb, color=THR_COL, ls="--", lw=1)
        bx.plot([vb], [r["R_max_Gbps"]], "o", color=THR_COL, ms=5)
        bx.annotate(f"V = {per}: {_pl(r['R_max_Gbps'], 3)} Gb/s", (vb, r["R_max_Gbps"]),
                    xytext=(8, -16), textcoords="offset points", fontsize=7.5, color=THR_COL,
                    bbox={"boxstyle": "square,pad=0.1", "fc": "white", "ec": "none", "alpha": 0.85})
    bx.set_xscale("log")
    bx.set_yscale("log")
    xt = [64 * KB, MB, 16 * MB, 256 * MB, 4 * GB]
    bx.set_xticks(xt, [_size_short(t) for t in xt])
    bx.minorticks_off()
    _comma_axes(plt, bx, x=False)
    bx.set_xlabel("Okres wymiany klucza V (skala log.)")
    bx.set_ylabel("Maks. szybkość łącza R_max, przy której QKD nadąża [Gb/s] (log.)")
    bx.set_title("(b) R_max(V) = SKR · 8V / 256")
    bx.legend(frameon=False, loc="lower right", fontsize=7.4)
    fig.tight_layout()
    fig.savefig(path, dpi=DPI)
    plt.close(fig)


def fig5_session_cpu(res: dict, path: Path) -> None:
    plt = _setup_mpl()
    s, h1 = res["benchmarks"]["session"], _h1(res)
    hs = h1.get("handshake", [])
    ids = [h["suite"] for h in hs] + ["H2"]
    x = np.arange(len(ids))
    fig, ax = plt.subplots(figsize=(9.5, 5.2))
    for xi, h in zip(x, hs):
        ax.bar(xi, h["median_us"], 0.6, color=H1_COLS.get(h["suite"], "#95a5a6"))
        ax.errorbar(xi, h["median_us"], yerr=[[0], [max(h["p95_us"] - h["median_us"], 0)]], fmt="none",
                    ecolor="black", capsize=4, lw=1)
        ax.text(xi, h["p95_us"] * 1.02, f"{_pl(h['median_us'], 1)} µs\n(p95: {_pl(h['p95_us'], 1)})", ha="center",
                va="bottom", fontsize=7.2)
    bottom = 0.0
    xi = x[-1]
    for lab, key, col in H2_PHASES:
        v = s[f"{key}_median_us"]
        ax.bar(xi, v, 0.6, bottom=bottom, color=col, label=f"H2: {lab}")
        bottom += v
    ax.errorbar(xi, bottom, yerr=[[0], [max(s["p95_us"] - s["median_us"], 0)]], fmt="none", ecolor="black",
                capsize=4, lw=1, label="wąs: p95 całej sesji")
    ax.text(xi, bottom + max(s["p95_us"] - s["median_us"], 0) * 1.05 + 4,
            f"{_pl(s['median_us'], 1)} µs\n(p95: {_pl(s['p95_us'], 1)})", ha="center", va="bottom", fontsize=7.2)
    names = {h["suite"]: f"{h['suite']}\n{h['label']}" for h in hs}
    names["H2"] = "H2\nTLS 1.3 PSK (psk_ke)\nz kluczem QKD"
    ax.set_xticks(x, [names[i].replace(" + ", "\n+ ").replace(" (EQRNG)", "") for i in ids], fontsize=7.6)
    ax.set_ylabel("Czas CPU nawiązania sesji [µs] (mediana, 1 wątek)")
    ax.set_title("Nawiązanie sesji: Hybryda 2 (PSK z QKD) vs A2, D1, D2 z Hybrydy 1")
    top = max([h["p95_us"] for h in hs] + [s["p95_us"], bottom])
    ax.set_ylim(0, top * 1.25)
    _comma_axes(plt, ax, x=False)
    ax.legend(frameon=False, loc="upper left", fontsize=7.6)
    fig.tight_layout()
    fig.savefig(path, dpi=DPI)
    plt.close(fig)


# Liczby do tekstu

def build_headline(res: dict) -> dict:
    out: dict[str, dict] = {}

    def put(key, value, unit, zrodlo, opis):
        out[key] = {"wartosc": None if value is None else float(value), "jednostka": unit, "zrodlo": zrodlo,
                    "opis": opis}

    b, h1 = res["benchmarks"], _h1(res)
    base = _dp_h2(res, None)
    put("aes_bez_rotacji_Gbps", base["throughput_Gbps"], "Gb/s", "zmierzone", "AES-256-GCM H2 bez rotacji")
    for p, nm in ((64 * MB, "64MB"), (16 * MB, "16MB"), (MB, "1MB"), (256 * KB, "256KB"), (64 * KB, "64KB")):
        r = _dp_h2(res, p)
        put(f"aes_co_{nm}_Gbps", r and r["throughput_Gbps"], "Gb/s", "zmierzone",
            f"AES-256-GCM H2 z wymiana klucza QKD co {_size_short(p)}")
        if nm in ("64MB", "1MB"):
            put(f"spadek_co_{nm}_pct", r and 100 * (1 - r["throughput_Gbps"] / base["throughput_Gbps"]), "%",
                "zmierzone", f"spadek przepustowosci przy wymianie co {_size_short(p)} wzgledem braku rotacji")
    h1base = _dp_h1(res, None, None)
    put("aes_H1_bez_rotacji_Gbps", h1base and h1base["throughput_Gbps"], "Gb/s", "zmierzone (Hybryda 1)",
        "AES-256-GCM H1 bez rotacji (ten sam laptop)")
    s = b["session"]
    put("sesja_H2_mediana_us", s["median_us"], "us", "zmierzone", "nawiazanie sesji TLS 1.3 PSK z kluczem QKD")
    for sid in ("A2", "D1", "D2"):
        h = next((x for x in h1.get("handshake", []) if x["suite"] == sid), None)
        put(f"sesja_{sid}_vs_H2_x", h and h["median_us"] / s["median_us"], "x", "zmierzone",
            f"ile razy handshake {sid} (H1) jest wolniejszy od sesji H2 (mediany)")
    put("rekey_from_qkd_us", b["elementary"][0]["median_us"], "us", "zmierzone",
        "wymiana klucza z bufora KMS (obie strony)")
    otp = next(r for r in b["otp"] if "OTP" in r["cipher"])
    put("otp_Gbps", otp["throughput_Gbps"], "Gb/s", "zmierzone", "OTP XOR numpy na pelnej puli QKD")
    hs2, hsa2 = _net_hs(res, "H2"), _net_hs(res, "A2")
    put("start_H2_B", hs2["total_B"], "B", "model", "rozmiar nawiazania sesji H2 (psk_ke)")
    put("start_A2_B", hsa2 and hsa2["total_B"], "B", "model (Hybryda 1)", "rozmiar handshake A2, scenariusz I")
    g2, ga = _net(res, "H2", 100 * MB), _net(res, "A2", 100 * MB)
    put("goodput_100MB_H2_Mbps", g2["goodput_Mbps"], "Mb/s", "model", "goodput 100 MB, 1 Gb/s, RTT 2 ms")
    put("goodput_100MB_A2_Mbps", ga and ga["goodput_Mbps"], "Mb/s", "model (Hybryda 1)",
        "goodput 100 MB, 1 Gb/s, RTT 2 ms")
    put("narzut_100MB_vs_A2_pct", g2["overhead_vs_A2_pct"], "%", "model", "narzut TTLB H2 wzgledem A2 dla 100 MB")
    kb = res["key_budget"]
    for per, nm in (("64 MB", "64MB"), ("1 GB", "1GB")):
        put(f"KLR_{nm}", _lev(res, "Hybryda 2", per)["klr"], ":1", "model", f"dzwignia klucza przy wymianie co {per}")
        put(f"R_max_{nm}_Gbps", _rmax(res, per)["R_max_Gbps"], "Gb/s", "model",
            f"maks. szybkosc lacza, przy ktorej QKD nadaza (V = {per}, SKR urzadzenia)")
    put("wolumen_1GB_B", _lev(res, "Hybryda 2", "1 GB")["volume_B"], "B", "model",
        "wolumen chroniony 4102 kluczami przy wymianie co 1 GB")
    put("delta_T_min_s", kb["delta_T_min_s"]["urzadzenie"], "s", "model", "min. odstep wymian (SKR urzadzenia)")
    st = res["clavis"]["stats"]
    put("SKR_urzadzenie_bps", st["SKR_urzadzenie_bps"], "bit/s", "zmierzone", "srednia SECRET_KEY_RATE")
    put("SKR_efektywny_bps", st["SKR_efektywny_bps"], "bit/s", "zmierzone", "bity tajne / czas sesji")
    e = res["eve"]["summary"]
    put("Q0_pct", 100 * e["Q0"], "%", "zmierzone", "QBER bez podsluchu (srednia wazona cykli)")
    put("Q_alarm_pct", 100 * e["Q_alarm"], "%", "model", "prog alarmu Q0 + 3 sigma_tot")
    put("f_alarm", e["f_alarm"], "-", "model", "ulamek podsluchu wykrywany w 1 cyklu z P = 0,99")
    put("Q_kal_pct", 100 * e["Q_kal"], "%", "model", "QBER, przy ktorym skalibrowany SKR = 0")
    put("f_kal", e["f_kal"], "-", "model", "ulamek podsluchu, przy ktorym skalibrowany SKR = 0")
    put("f_SP", e["f_SP"], "-", "model", "ulamek podsluchu, przy ktorym SKR Shor-Preskill = 0")
    put("opoznienie_wykrycia_max_min", e["detection_delay_max_s"] / 60, "min", "zmierzone",
        "maks. opoznienie wykrycia = sredni odstep cykli")
    for name, nm in (("1 Gb/s, 1 GB", "1Gbps_1GB"), ("10 Gb/s, 1 GB", "10Gbps_1GB"), ("1 Gb/s, 64 MB", "1Gbps_64MB"),
                     ("10 Gb/s, 64 MB", "10Gbps_64MB")):
        sc = _scen(res, name)
        if sc is None:
            continue
        put(f"T_wyczerp_{nm}_od_startu_h", sc["t_exhaust_h"], "h", "symulacja",
            f"wyczerpanie bufora KMS ({name}, atak w {res['kms_dynamics']['attack_h']} h); brak = nie w horyzoncie")
        put(f"T_wyczerp_{nm}_od_ataku_min",
            None if sc["t_exhaust_from_attack_s"] is None or sc["exhausted_before_attack"]
            else sc["t_exhaust_from_attack_s"] / 60, "min", "symulacja",
            f"czas pracy na zapasie po ataku ({name}); brak = przed atakiem lub nie w horyzoncie")
    return out


def log_headline(headline: dict) -> None:
    log.info("=== Najwazniejsze liczby (headline.json) ===")
    for k in HEADLINE_CONSOLE:
        h = headline.get(k)
        if h is None:
            continue
        v = h["wartosc"]
        log.info("  %-36s %14s %-5s [%s] %s", k, "-" if v is None else f"{v:.6g}", h["jednostka"], h["zrodlo"],
                 h["opis"])


# Eksport

def export_all(results: dict, out_dir: Path) -> list[Path]:
    out_dir.mkdir(parents=True, exist_ok=True)
    files = []

    def target(name):
        p = out_dir / name
        files.append(p)
        return p

    write_json(results, target("results.json"))
    if "clavis" in results:
        write_csv(results["clavis"]["cycles"], target("clavis_session_cycles.csv"))
    if "verification" in results:
        write_csv(results["verification"]["checks"], target("verification.csv"))
    if "benchmarks" in results:
        b = results["benchmarks"]
        cpu_rows = [{"operation": "Nawiazanie sesji TLS 1.3 PSK (psk_ke) z kluczem QKD", **b["session"]}]
        cpu_rows += [dict(r) for r in b["elementary"]]
        write_csv(cpu_rows, target("benchmark_cpu_session.csv"))
        write_csv([dict(r, cipher="AES-256-GCM") for r in b["dataplane"]], target("benchmark_dataplane_rekeying.csv"))
        write_csv(b["otp"], target("benchmark_otp.csv"))
        write_csv(b["smart_grid"], target("benchmark_smart_grid.csv"))
    if "network" in results:
        write_csv(results["network"]["rows"], target("network_goodput_ttlb.csv"))
    if "key_budget" in results:
        kb = results["key_budget"]
        write_csv(kb["leverage"] + kb["R_max"] + kb["V_min"]
                  + [{"quantity": "delta_T_min_s", "skr": k, "value": v, "zrodlo": "model"}
                     for k, v in kb["delta_T_min_s"].items()], target("key_budget_qkd.csv"))
        write_csv(kb["grid"], target("key_sustainability_grid.csv"))
    if "eve" in results:
        write_csv(results["eve"]["rows"], target("eve_qber_skr.csv"))
        write_csv(results["eve"]["mc"], target("eve_mc.csv"))
    if "kms_dynamics" in results:
        write_csv(results["kms_dynamics"]["timeline"], target("kms_buffer_timeline.csv"))
        write_csv(results["kms_dynamics"]["scenarios"], target("kms_scenarios.csv"))
    if "control_checks" in results:
        write_csv(results["control_checks"], target("control_checks.csv"))
    complete = all(k in results for k in ("clavis", "benchmarks", "network", "key_budget", "eve", "kms_dynamics"))
    if complete:
        headline = build_headline(results)
        write_json(headline, target("headline.json"))
        write_latex(results, target("tables_latex.tex"))
        fig1_dataplane_smartgrid(results, target("fig1_h2_dataplane_smartgrid.png"))
        fig2_eve(results, target("fig2_h2_ewa.png"))
        fig3_kms_buffer(results, target("fig3_h2_bufor_kms.png"))
        fig4_leverage_rmax(results, target("fig4_h2_dzwignia_nadazanie.png"))
        fig5_session_cpu(results, target("fig5_h2_sesja_cpu.png"))
    for p in files:
        log.info("  zapisano %s", p.name)
    if complete:
        log_headline(headline)
    return files
