"""Specyfikacja srodowiska, eksport wynikow (JSON, CSV, LaTeX, PNG, headline.json)."""

from __future__ import annotations

import logging
import math
import platform
import sys
from importlib import metadata
from pathlib import Path

import numpy as np

from .h1_common import (DPI, GB, KB, MB, TLS_ASSUMPTIONS, _cpuid_flags, _pl, _setup_mpl, _size_short, _table, _tex,
                        canon_size_label, fmt_bytes_pl, fmt_pl, write_csv, write_json)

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

METHOD_CAVEATS = [
    "Bilans 10 Gb/s / 1 GiB (298,02 i 894,07 bit/s) dotyczy modelu jednego kierunku bez kosztu podpisu "
    "(pełna sesja z ML-DSA lub łącze dwukierunkowe wymaga większego poboru).",
    "Zapas początkowy (1009 / 2061) zakłada dostępność materiału z chwilą destylacji "
    "(dziennik Clavisa nie rejestruje czasu udostępnienia w KMS).",
    "session.py to model kosztu operacji inspirowany TLS 1.3 (RFC 8446) z uproszczonym zapisem komunikatów "
    "i bez walidacji łańcucha certyfikatów X.509; rotacja epok nie jest standardowym KeyUpdate TLS 1.3.",
    "Pomiar Smart Grid bada wyłącznie koszt lokalny (całą drogę ramki w sieci należy zbadać osobno).",
    "Kolejność czasów CPU (na przykład A2 wobec H1 i H2-HYB) zależy od środowiska uruchomieniowego "
    "(system operacyjny, kompilacja bibliotek).",
    "Zapisane klucze z Clavisa II i pule z Odry 5 są w tym badaniu traktowane wyłącznie jako jawne dane testowe.",
]

SESSION_ORDER = ("A2", "H1-MLKEM-L3", "H1-MLKEM-L5", "H2-QKD", "H2-HYB-L3", "H2-HYB-L5",
                 "H2-HYB-L3+DSA", "H2-HYB-L5+DSA")
LOCAL_NET_SUITES = ("A2", "H1-MLKEM-L3", "H1-MLKEM-L5", "H2", "H2-HYB-L3", "H2-HYB-L5",
                    "H2-HYB-L3+DSA", "H2-HYB-L5+DSA")
ROTATION_LABELS = ("64 MiB", "256 MiB", "1 GiB")

HEADLINE_CONSOLE = (
    "aes_bez_rotacji_Gbps", "aes_co_64MiB_Gbps", "aes_co_1MiB_Gbps",
    "aes_hyb768_co_64MiB_Gbps", "aes_hyb768_co_1MiB_Gbps",
    "sesja_H2_QKD_mediana_us", "sesja_H2_HYB_L3_mediana_us", "start_H2_HYB_L3_B",
    "goodput_100MiB_H2HYB_Mbps", "narzut_100MiB_H2HYB_vs_A2_pct",
    "zapas_100", "saldo_100", "zapas_50", "saldo_50", "odra_wall_bps", "odra_pokrycie",
    "nonce_duplicates", "f_alarm", "Q_kal_pct",
)


# Srodowisko i zalozenia

def collect_environment(pinning: dict) -> dict:
    """Specyfikacja srodowiska uruchomieniowego, flag CPUID, OpenSSL oraz liboqs."""
    from cryptography.hazmat.backends.openssl import backend
    pkgs = {}
    for p in ("cryptography", "numpy", "scipy", "matplotlib", "liboqs-python"):
        try:
            pkgs[p] = metadata.version(p)
        except metadata.PackageNotFoundError:
            pkgs[p] = None
    liboqs_info: dict[str, str | None] = {"oqs_version": None, "oqs_python_version": pkgs.get("liboqs-python")}
    try:
        import oqs
        if hasattr(oqs, "oqs_version"):
            liboqs_info["oqs_version"] = oqs.oqs_version()
        elif hasattr(oqs, "OQS_VERSION"):
            liboqs_info["oqs_version"] = str(oqs.OQS_VERSION)
        if hasattr(oqs, "oqs_python_version"):
            py_ver = oqs.oqs_python_version()
            liboqs_info["oqs_python_version"] = py_ver
            if pkgs["liboqs-python"] is None:
                pkgs["liboqs-python"] = py_ver
    except Exception as exc:  # noqa: BLE001
        liboqs_info["error"] = repr(exc)
    if pkgs["liboqs-python"] is None:
        try:
            pkgs["oqs"] = metadata.version("oqs")
        except metadata.PackageNotFoundError:
            pass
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
        "liboqs": liboqs_info,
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
            "rozmiary": "binarne: 1 KiB = 1024 B, 1 MiB = 1024^2 B, 1 GiB = 1024^3 B, 1 TiB = 1024^4 B",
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
        "zastrzezenia_metodyczne": list(METHOD_CAVEATS),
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


def _dp(res: dict, period_B: int | None, kind: str | None = None, kem: str | None = None) -> dict | None:
    for row in res["benchmarks"]["dataplane"]:
        if row.get("rekey_period_B") != period_B:
            continue
        if kind is not None and row.get("kind") != kind:
            continue
        if kem is not None and kem not in row.get("kem", ""):
            continue
        return row
    return None


def _dp_h2(res: dict, period_B: int | None) -> dict | None:
    """AES bez rotacji albo sam klucz QKD przy danym okresie (nie pierwszy wiersz z listy)."""
    if period_B is None:
        return _dp(res, None, "none") or _dp(res, None)
    return _dp(res, period_B, "qkd") or _dp(res, period_B)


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


def _same_period(got, want) -> bool:
    return canon_size_label(str(got)) == canon_size_label(str(want))


def _lev(res: dict, scheme_prefix: str, period: str) -> dict | None:
    return next((r for r in res["key_budget"]["leverage"] if r["scheme"].startswith(scheme_prefix)
                 and _same_period(r["period"], period)), None)


def _rmax(res: dict, period: str, skr: str = "urzadzenie", udzial: str = "1,0") -> dict | None:
    return next((r for r in res["key_budget"]["R_max"] if _same_period(r["period"], period) and r["skr"] == skr
                 and r["udzial"] == udzial), None)


def _scen(res: dict, name: str) -> dict | None:
    want = canon_size_label(name)
    return next((r for r in res.get("kms_dynamics", {}).get("scenarios", [])
                 if canon_size_label(r["scenario"]) == want), None)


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


def _signed_pl(n, nd: int = 0) -> str:
    text = fmt_pl(n, nd)
    return f"+{text}" if n > 0 else text


def _signed_text(n, nd: int = 0) -> str:
    text = _pl(n, nd)
    return f"+{text}" if n > 0 else text


def _opt(value, nd: int = 1) -> str:
    return "--" if value is None else fmt_pl(value, nd)


def _hs_row(res: dict, suite: str) -> dict | None:
    return next((row for row in res["benchmarks"]["handshakes"] if row["suite"] == suite), None)


def _net_suite(suite: str) -> str:
    return "H2" if suite == "H2-QKD" else suite


def _present(row: dict, drop: tuple[str, ...] = ()) -> dict:
    out = {}
    for key, value in row.items():
        if key in drop or isinstance(value, (list, dict)):
            continue
        out[key] = canon_size_label(value) if isinstance(value, str) else value
    return out


def _with_total_ns(row: dict, rodzaj: str) -> dict:
    out = _present(row)
    out["rodzaj"] = rodzaj
    out["statystyka"] = "total_ns"
    for stat in ("median", "p95", "p99", "p99_9", "max"):
        us = row.get(f"{stat}_us")
        if us is not None:
            out[f"{stat}_ns"] = int(round(us * 1000.0))
    return out


def qkd_balance_curve(trace, share: float, session_s: float, r_bps: float, v_b: int):
    """Saldo porcji (dostawy - pobrania) bez zapasu poczatkowego. Przy dostawie zapisuje punkt przed uznaniem bitow."""
    dt = 8.0 * v_b / r_bps
    n_req = math.floor(session_s / dt) + 1
    events = [(i * dt, 0, 0) for i in range(n_req)]
    events += [(float(t), 1, int(bits)) for t, bits in trace]
    events.sort(key=lambda item: (item[0], item[1]))
    cum = 0.0
    keys = demanded = 0
    times, saldo = [], []
    min_s, min_t, end = 0, 0.0, 0
    for t, kind, bits in events:
        if t > session_s + 1e-6:
            continue
        if kind == 1:
            before = keys - demanded
            times.append(t)
            saldo.append(before)
            if before < min_s or (before == min_s and t > min_t):
                min_s, min_t = before, t
            cum += bits * share
            keys = math.floor(cum / 256.0)
        else:
            demanded += 1
        now = keys - demanded
        times.append(t)
        saldo.append(now)
        if now < min_s or (now == min_s and t > min_t):
            min_s, min_t = now, t
        end = now
    return times, saldo, min_s, min_t, end


# Tabele LaTeX

def _caveat_block() -> str:
    lines = ["\\paragraph{Zastrzeżenia metodyczne}", "\\begin{enumerate}"]
    lines += [f"\\item {_tex(item)}" for item in METHOD_CAVEATS]
    lines += ["\\end{enumerate}", ""]
    return "\n".join(lines)


def _zapas_table(res: dict) -> str:
    stock = res["kms_dynamics"]["initial_stock"]
    integ = res["key_budget"]["integrated"]
    by_cycle: dict[int, dict] = {}
    for row in stock["deliveries"]:
        by_cycle.setdefault(row["cycle"], {})[row["share_pct"]] = row
    body = []
    for cycle in sorted(by_cycle):
        full, half = by_cycle[cycle][100], by_cycle[cycle][50]
        body.append([
            str(cycle), fmt_pl(full["t_end_s"], 0), fmt_pl(full["secret_bits"], 0),
            fmt_pl(full["deficit"], 0), fmt_pl(half["deficit"], 0),
            fmt_pl(full["keys_after"], 0), fmt_pl(half["keys_after"], 0),
        ])
    s100, s50 = stock["shares"]["100"], stock["shares"]["50"]
    w100, w50 = s100["without_remainder"], s50["without_remainder"]
    cpu = integ["cpu_ready_pool"]
    odra = integ["odra_b5q"]
    clavis = integ["clavis"]
    ref = integ["reference_10g_1gib"]
    cond = integ.get("sha256_conditioning") or {}
    geom = "--"
    if cond.get("n_blocks") and cond.get("input_block_B"):
        geom = f"{fmt_pl(cond['n_blocks'], 0)} $\\times$ {fmt_pl(cond['input_block_B'], 0)} B"
    supply = [
        ["Zapas początkowy 100\\% / 50\\% [porcji]",
         f"{fmt_pl(s100['initial_stock'], 0)} / {fmt_pl(s50['initial_stock'], 0)}"],
        ["Saldo końcowe 100\\% / 50\\% [porcji]",
         f"{_signed_pl(s100['end_saldo'])} / {_signed_pl(s50['end_saldo'])}"],
        ["CPU na gotowej puli, epoki H2-HYB-L3 (średni czas całkowity) [epok/s]", _opt(cpu.get("epochs_per_s"), 2)],
        ["CPU na gotowej puli, sesje H2-HYB-L3 (średni czas całkowity) [sesji/s]", _opt(cpu.get("sessions_per_s"), 2)],
        ["Odra 5 B\\_5q, czas rzeczywisty [bit/s]", fmt_pl(odra["wall_bps"], 2)],
        ["Odra 5 B\\_5q, serwer [bit/s]", fmt_pl(odra["server_bps"], 2)],
        ["Odra 5 B\\_5q, tylko EQ, czas rzeczywisty [bit/s]", fmt_pl(odra["eq_only_wall_bps"], 2)],
        ["Odra 5 B\\_5q, tylko EQ, serwer [bit/s]", fmt_pl(odra["eq_only_server_bps"], 2)],
        [f"Kondycjonowanie SHA-256 puli ({geom}) [$\\mu$s]", _opt(cond.get("duration_us"), 1)],
        ["Clavis II, SKR efektywny 100\\% / 50\\% [bit/s]",
         f"{fmt_pl(clavis['supply_100_bps'], 2)} / {fmt_pl(clavis['supply_50_bps'], 2)}"],
        ["Zapotrzebowanie QKD / ML-KEM przy 10 Gb/s, 1 GiB [bit/s]",
         f"{fmt_pl(ref['qkd_demand_bps'], 2)} / {fmt_pl(ref['mlkem_demand_bps'], 2)}"],
        ["Wąskie gardło 100\\% / 50\\%", f"{ref['bottleneck_100']} / {ref['bottleneck_50']}"],
    ]
    caption = (
        f"Osiem dostaw Clavisa II w sesji {fmt_pl(stock['session_s'], 0)} s przy 10 Gb/s i rotacji co 1 GiB. "
        f"Deficyt to pobrania sprzed dostawy minus klucze już wydane. Zapas początkowy "
        f"{fmt_pl(s100['initial_stock'], 0)} / {fmt_pl(s50['initial_stock'], 0)} porcji, "
        f"saldo {_signed_pl(s100['end_saldo'])} / {_signed_pl(s50['end_saldo'])}. "
        f"Wariant bez przenoszenia reszt bitowych między cyklami: "
        f"{fmt_pl(w100['initial_stock'], 0)} / {_signed_pl(w100['end_saldo'])} oraz "
        f"{fmt_pl(w50['initial_stock'], 0)} / {_signed_pl(w50['end_saldo'])}. "
        "Poniżej: wydajność CPU na gotowej puli wobec produkcji Odry 5 B\\_5q "
        f"({fmt_pl(odra['wall_bps'], 2)} / {fmt_pl(odra['server_bps'], 2)} / "
        f"{fmt_pl(odra['eq_only_wall_bps'], 2)} / {fmt_pl(odra['eq_only_server_bps'], 2)} bit/s "
        f"oraz lokalny SHA-256) i efektywnej produkcji Clavisa II ({fmt_pl(clavis['supply_100_bps'], 2)} bit/s). "
        "Zastrzeżenia metodyczne 1 i 2."
    )
    lines = ["\\begin{table}[htbp]", "\\centering", "\\footnotesize", f"\\caption{{{caption}}}",
             "\\label{tab:h2_zapas_bilans}", "\\begin{tabular}{rrrrrrr}", "\\toprule",
             " & ".join(["Cykl", "$t$ [s]", "Bity tajne", "Deficyt 100\\%", "Deficyt 50\\%",
                        "Po dostawie 100\\%", "Po dostawie 50\\%"]) + " \\\\", "\\midrule"]
    lines += [" & ".join(row) + " \\\\" for row in body]
    lines += ["\\bottomrule", "\\end{tabular}", "\\vspace{0.6em}", "\\begin{tabular}{lr}", "\\toprule",
              "Wielkość & Wartość \\\\", "\\midrule"]
    lines += [" & ".join(row) + " \\\\" for row in supply]
    lines += ["\\bottomrule", "\\end{tabular}", "\\end{table}", ""]
    return "\n".join(lines)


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
        ["QBER średni / ważony [\\%]",
         f"{fmt_pl(100 * st['qber_mean'], 4)} / {fmt_pl(100 * st['qber_weighted_mean'], 4)}"],
        ["QBER min / max [\\%]", f"{_pct(st['qber_min'])} / {_pct(st['qber_max'])}"],
        ["$\\sigma_{\\mathrm{cykl}}$ QBER [p.p.]", _pct(st["qber_std"])],
        ["$f_{EC}$ średni / ważony (min--max)",
         f"{fmt_pl(st['f_EC_mean'], 3)} / {fmt_pl(st['f_EC_weighted'], 3)} "
         f"({fmt_pl(min(st['f_EC_per_cycle']), 3)}--{fmt_pl(max(st['f_EC_per_cycle']), 3)})"],
        ["$r$ = tajne / przesiane (min--max)",
         f"{fmt_pl(st['r_weighted'], 4)} ({fmt_pl(min(st['r_per_cycle']), 3)}--{fmt_pl(max(st['r_per_cycle']), 3)})"],
        [f"SKR urządzenia [bit/s] (średnia {st['skr_device_n']} wartości)", fmt_pl(st["SKR_urzadzenie_bps"], 2)],
        ["Czas sesji", f"{fmt_pl(st['session_time_s'], 1)} s ({fmt_pl(st['session_time_s'] / 60, 2)} min)"],
        ["SKR efektywny [bit/s] (bity tajne / czas sesji)", fmt_pl(st["SKR_efektywny_bps"], 2)],
        ["SKR próbki pliku [bit/s]", fmt_pl(st["SKR_probka_plik_bps"], 2)],
        ["Przepływność przesiewania $R_{sift}$ [bit/s]", fmt_pl(st["R_sift_bps"], 1)],
        ["Średni odstęp cykli [s]", fmt_pl(st["cycle_interval_mean_s"], 1)],
        ["Przesiewanie / Cascade / PA / uwierzytelnienie [s] (śr. na cykl)",
         f"{fmt_pl(st['sifting_time_mean_s'], 2)} / {fmt_pl(st['cascade_time_mean_s'], 2)} / "
         f"{fmt_pl(st['pa_time_mean_s'], 3)} / {fmt_pl(st['auth_time_mean_s'], 3)}"],
        ["Klucz w pliku [bit] (klucze 256 bit)",
         f"{fmt_pl(st['key_file_bits'], 0)} ({fmt_pl(st['key_file_bits'] // 256, 0)})"],
        ["Udział puli (plik / bity tajne sesji)", fmt_pl(st["udzial_puli"], 3)],
    ]
    out.append(_table("Parametry sesji QKD Clavis II (BB84, 2026-12-04, 17:38:04--19:03:31) odczytane z logów "
                      "urządzenia. Trzy prędkości SKR i oba QBER. Zastrzeżenie metodyczne 6.",
                      "tab:h2_clavis", "lr", ["Wielkość", "Wartość"], body))

    body = []
    for suite in SESSION_ORDER:
        measured = _hs_row(res, suite)
        if measured is None:
            continue
        net_id = _net_suite(suite)
        hs = _net_hs(res, net_id)
        goodput = [_net(res, net_id, size) for size in (KB, MB, 100 * MB)]
        body.append([
            _tex(suite), _tex(measured["label"]),
            fmt_pl(measured["median_us"], 1), fmt_pl(measured["p95_us"], 1), fmt_pl(measured["p99_us"], 1),
            fmt_pl(measured["handshakes_per_s"], 0),
            fmt_pl(hs["total_B"], 0) if hs else "--", str(hs["segments_total"]) if hs else "--",
            *[_opt(row["goodput_Mbps"], 1) if row else "--" for row in goodput],
            _opt(goodput[0]["overhead_vs_A2_pct"], 2) if goodput[0] else "--",
            _opt(goodput[2]["overhead_vs_A2_pct"], 3) if goodput[2] else "--",
        ])
    out.append(_table("Nawiązanie sesji na jednym rdzeniu P: lokalne A2, H1-MLKEM i H2-QKD oraz H2-HYB-L3/L5 "
                      "bez ML-DSA i z ML-DSA. Mediana, p95 i p99 pochodzą z rozkładu całkowitego czasu pojedynczej próby. "
                      "Goodput i narzut TTLB względem A2: model sieci, 1 Gb/s, RTT 2 ms, bez strat, scenariusz I. "
                      "Zastrzeżenia metodyczne 3 i 5.",
                      "tab:h2_sesja", "llrrrrrrrrrrr",
                      ["Wariant", "Zestaw", "Mediana [$\\mu$s]", "p95 [$\\mu$s]", "p99 [$\\mu$s]", "Sesje/s",
                       "Start [B]", "Segm.", "GP 1 KiB", "GP 1 MiB", "GP 100 MiB",
                       "Narzut 1 KiB [\\%]", "Narzut 100 MiB [\\%]"],
                      body))

    base = _dp_h2(res, None)
    periods = sorted({r["rekey_period_B"] for r in res["benchmarks"]["dataplane"] if r["rekey_period_B"]},
                     reverse=True)
    body = []
    for period in [None] + periods:
        qkd = _dp(res, period, "none" if period is None else "qkd")
        kem768 = _dp(res, period, "kem", "ML-KEM-768")
        hyb768 = _dp(res, period, "hybrid", "ML-KEM-768")
        hyb1024 = _dp(res, period, "hybrid", "ML-KEM-1024")
        body.append([
            "brak rotacji" if period is None else f"co {_size_short(period)}",
            str(qkd["rekeys"]) if qkd else "--",
            fmt_pl(qkd["qkd_key_B_used"], 0) if qkd else "--",
            fmt_pl((hyb768 or kem768 or {}).get("eqrng_B_used"), 0) if (hyb768 or kem768) else "--",
            fmt_pl(qkd["throughput_Gbps"], 2) if qkd else "--",
            fmt_pl(kem768["throughput_Gbps"], 2) if kem768 else "--",
            fmt_pl(hyb768["throughput_Gbps"], 2) if hyb768 else "--",
            fmt_pl(hyb1024["throughput_Gbps"], 2) if hyb1024 else "--",
        ])
    stream = base.get("stream_MiB", base["stream_MB"])
    reps = base["reps"]
    rep_word = "powtórzenia" if reps == 1 else "powtórzeń"
    out.append(_table(f"Przepustowość AES-256-GCM (strumień {stream:.0f} MiB, rekordy 16 KiB, mediana z "
                      f"{reps} {rep_word}). Wiersz bez rotacji to jeden klucz. Pozostałe wiersze: samo QKD, "
                      "sam ML-KEM-768 oraz QKD + ML-KEM-768/1024. Kolumna EQRNG dotyczy wariantu hybrydowego "
                      "albo samego ML-KEM, gdy hybrydy nie ma.",
                      "tab:h2_dataplane", "lrrrrrrr",
                      ["Okres wymiany", "Wymian", "Klucz QKD [B]", "EQRNG [B]", "QKD [Gb/s]",
                       "ML-KEM-768 [Gb/s]", "QKD + ML-KEM-768 [Gb/s]", "QKD + ML-KEM-1024 [Gb/s]"], body))

    kb = res["key_budget"]
    body = []

    def _fmt_bytes_tex(num_b: float) -> str:
        return _tex(fmt_bytes_pl(num_b)).replace(",", "{,}")

    for per in ROTATION_LABELS:
        l2, l1 = _lev(res, "Hybryda 2", per), _lev(res, "Hybryda 1", per)
        ru, re_ = _rmax(res, per, "urzadzenie"), _rmax(res, per, "efektywny")
        rp = _rmax(res, per, "urzadzenie", "udzial_puli")
        body.append([per, fmt_pl(l2["keys"], 0), _fmt_bytes_tex(l2["volume_B"]), fmt_pl(l2["klr"], 0),
                     fmt_pl(l1["keys"], 0) if l1 else "--", _fmt_bytes_tex(l1["volume_B"]) if l1 else "--",
                     fmt_pl(l1["klr"], 0) if l1 else "--", fmt_pl(ru["R_max_Gbps"], 3), fmt_pl(re_["R_max_Gbps"], 3),
                     fmt_pl(rp["R_max_Gbps"], 3) if rp else "--"])
    otp_rows = [r for r in kb["leverage"] if r["scheme"].startswith("OTP")]
    otp_txt = "; ".join(f"{_tex(r['scheme'])}: {_fmt_bytes_tex(r['volume_B'])}" for r in otp_rows)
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
        ["Średni odstęp cykli (maks. czas wykrycia nieustalony)", _dur_tex(e["detection_delay_max_s"]), "zmierzone"],
        ["Bity tajne odrzucane przy wykryciu (śr. cykl)", fmt_pl(e["discarded_key_bits_per_detection"], 0),
         "zmierzone"],
    ]
    out.append(_table(f"Podsłuch Ewy (przechwyć-i-wyślij na ułamku $f$ impulsów): progi wykrycia i bezpieczeństwa. "
                      f"Monte Carlo: {fmt_pl(res['eve']['mc_pulses'], 0)} impulsów na punkt $f$, seed "
                      f"{res['eve']['seed']}.", "tab:h2_ewa", "lrl", ["Wielkość", "Wartość", "Źródło"], body))

    sg = res["benchmarks"]["smart_grid"]
    body = []
    for row in sg:
        lifes = [v for v in (row["pool_lifetime_qkd_s"], row["pool_lifetime_eqrng_s"]) if v is not None]
        life = min(lifes) if lifes else None
        method_pl = row["method"].replace("na ramke", "na ramkę")
        body.append([
            _tex(method_pl), str(row["n"]), fmt_pl(row["median_us"], 2), fmt_pl(row["p99_us"], 2),
            fmt_pl(row["max_us"], 2), "tak" if row["meets_limit_p99"] else "nie",
            "tak" if row["meets_limit_max"] else "nie", fmt_pl(row["qkd_key_per_frame_B"], 0),
            fmt_pl(row["eqrng_B_per_frame"], 0), fmt_pl(row["wymagany_SKR_QKD_bps"] / 1000, 1),
            "$\\infty$" if life is None else fmt_pl(life, 2),
        ])
    out.append(_table(f"Ochrona ramki 160 B (IEC 61850, {fmt_pl(sg[0]['frame_rate_Hz'] / 1000, 0)} kHz), limit 3 ms. "
                      "Sześć wariantów, w tym klucz sesji H2-HYB i nowy klucz QKD + ML-KEM-768 na ramkę. "
                      "Kolumna max to maksimum z prób. Zapas to czas życia szybciej wyczerpującej się puli "
                      "(QKD lub EQRNG); dla wariantu hybrydowego ogranicza pula EQRNG: 2{,}25 s wobec 4{,}10 s QKD. "
                      f"Zastrzeżenie metodyczne 4. SKR urządzenia {fmt_pl(sg[0]['SKR_urzadzenie_bps'], 2)} bit/s.",
                      "tab:h2_smartgrid", "lrrrrccrrrr",
                      ["Metoda", "N", "Mediana [$\\mu$s]", "p99 [$\\mu$s]", "max [$\\mu$s]",
                       "p99 $<$ 3 ms", "max $<$ 3 ms", "QKD [B]", "EQRNG [B]", "Wym. QKD [kbit/s]", "Zapas [s]"],
                      body))
    out.append(_zapas_table(res))
    out.append(_caveat_block())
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
    b = res["benchmarks"]
    periods = sorted({r["rekey_period_B"] for r in b["dataplane"] if r["rekey_period_B"]}, reverse=True)
    cols = [None] + periods
    fig, (a, bx) = plt.subplots(1, 2, figsize=(15.4, 6.4), gridspec_kw={"width_ratios": [1.35, 1]})
    x = np.arange(len(cols))
    cand_series = [
        ("QKD (bufor KMS)", lambda p: _dp(res, p, "qkd"), H2_COL),
        ("ML-KEM-768", lambda p: _dp(res, p, "kem", "ML-KEM-768"), H1_COLS["ML-KEM-768"]),
        ("QKD + ML-KEM-768", lambda p: _dp(res, p, "hybrid", "ML-KEM-768"), "#1a5276"),
        ("QKD + ML-KEM-1024", lambda p: _dp(res, p, "hybrid", "ML-KEM-1024"), "#5d6d7e"),
    ]
    if not any(_dp(res, p, "kem", "ML-KEM-768") for p in periods):
        cand_series.insert(1, ("ML-KEM-1024", lambda p: _dp(res, p, "kem", "ML-KEM-1024"), H1_COLS["ML-KEM-1024"]))
    series = [(lab, get, col) for lab, get, col in cand_series if any(get(p) for p in periods)]
    w = 0.8 / max(1, len(series))
    top = 0.0
    base = _dp_h2(res, None)
    if base:
        v0 = base["throughput_Gbps"]
        bar0 = a.bar([x[0]], [v0], w * 1.15, color="#34495e", label="AES-256-GCM (bez rotacji)")
        top = max(top, v0)
        a.text(bar0[0].get_x() + bar0[0].get_width() / 2, v0 * 1.01, _pl(v0, 1),
               ha="center", va="bottom", fontsize=6.8)
    for i, (lab, get, col) in enumerate(series):
        xs, vals = [], []
        for xi, p in zip(x[1:], periods):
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
    otp = next(r for r in b["otp"] if r["cipher"].startswith("OTP") and r["message_B"] == 131264)
    a.axhline(otp["throughput_Gbps"], color=OTP_COL, ls="--", lw=1.3,
              label=f"OTP, bufor QKD {_pl(otp['message_B'], 0)} B: {_pl(otp['throughput_Gbps'], 2)} Gb/s")
    a.set_xticks(x, ["brak\nrotacji" if p is None else f"co\n{_size_short(p)}" for p in cols])
    a.set_ylabel("Przepustowość szyfrowania [Gb/s]")
    stream = base.get("stream_MiB", base["stream_MB"])
    a.set_title(f"(a) AES-256-GCM, strumień {stream:.0f} MiB w rekordach 16 KiB")
    a.set_ylim(0, max(top, otp["throughput_Gbps"]) * 1.3)
    _comma_axes(plt, a, x=False)
    a.legend(frameon=False, loc="upper right", fontsize=7.6)

    sg = b["smart_grid"]
    short = {
        "AES-256-GCM (H2-HYB): szyfrowanie + tag (tx)": "H2-HYB: szyfrowanie + tag",
        "AES-256-GCM (H2-HYB): nadawca + odbiorca (tx + rx)": "H2-HYB: nadawca + odbiorca",
        "Nowy klucz QKD na ramkę (32 B QKD)": "QKD na ramkę",
        "Nowy klucz ML-KEM-768 na ramkę (96 B EQRNG)": "ML-KEM-768 na ramkę",
        "Nowy klucz QKD + ML-KEM-768 na ramkę (32 B QKD + 96 B EQRNG)": "H2-HYB: QKD + ML-KEM na ramkę",
        "OTP na ramkę (160 B QKD)": "OTP na ramkę",
    }
    names = [short.get(r["method"].replace("na ramke", "na ramkę"), r["method"]) for r in sg]
    med = np.array([r["median_us"] for r in sg])
    p99 = np.array([r["p99_us"] for r in sg])
    ymax = np.array([r["max_us"] for r in sg])
    y = np.arange(len(sg))
    palette = [H2_COL, "#5dade2", H2_TEAL, "#1e8449", "#6c3483", OTP_COL]
    bx.axvline(3000, color=THR_COL, ls="--", lw=1.3, zorder=2, label="limit IEC 61850: 3 ms")
    bx.barh(y, med, 0.55, color=[palette[i % len(palette)] for i in range(len(sg))],
            xerr=[np.zeros_like(med), np.maximum(p99 - med, 0)], capsize=4, ecolor="black", zorder=3)
    label_box = {"boxstyle": "round,pad=0.16", "fc": "white", "ec": "none", "alpha": 0.85}
    for yi, m, p, mx, label in zip(y, med, p99, ymax, names):
        if label.startswith("H2-HYB") and p >= 200:
            note = f"med. {_pl(m, 2)} µs\np99 {_pl(p, 1)} µs\nmax {_pl(mx, 1)} µs"
            xpos, fs = p * 1.14, 6.8
        elif label.startswith("H2-HYB"):
            note = f"mediana {_pl(m, 2)} µs, p99 {_pl(p, 1)}\nmax {_pl(mx, 1)} µs"
            xpos, fs = p * 1.22, 7.0
        elif p >= 200:
            note = f"med. {_pl(m, 2)} µs\np99 {_pl(p, 1)} µs"
            xpos, fs = p * 1.14, 6.8
        else:
            note = f"mediana {_pl(m, 2)} µs, p99 {_pl(p, 1)}"
            xpos, fs = p * 1.22, 7.0
        bx.text(xpos, yi, note, va="center", fontsize=fs, bbox=label_box, zorder=4)
    bx.set_xscale("log")
    bx.set_yticks(y, names)
    bx.invert_yaxis()
    bx.set_xlim(med.min() / 3, max(3000, float(p99.max())) * 120)
    _comma_axes(plt, bx, y=False)
    bx.set_xlabel("Opóźnienie ochrony ramki 160 B [µs] (mediana, wąs: p99, skala log.)")
    bx.set_title("(b) Smart Grid: warianty H2-HYB z adnotacją max")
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
    bx.axhline(p["SKR_efektywny_bps"], color=H2_TEAL, ls=":", lw=1.3,
               label=f"SKR_efektywny = {_pl(p['SKR_efektywny_bps'], 2)} bit/s")
    bx.plot([f0], [p["SKR_efektywny_bps"]], "o", mfc="white", mec="black", ms=5,
            label="pomiar SKR efektywnego przy f = 0")
    vline_box = {"boxstyle": "round,pad=0.15", "fc": "white", "ec": "none", "alpha": 0.85}
    for val, lab, ls, ypos in (
        (s["f_alarm"], "f_alarm", "--", 0.78),
        (s["f_kal"], "f_kal", "-.", 0.97),
        (s["f_SP"], "f_SP", (0, (6, 2)), 0.97),
    ):
        bx.axvline(val, color=THR_COL, ls=ls, lw=1.1)
        bx.text(val * 1.09, ypos, f"{lab} = {_pl(val, 3)}", rotation=90, fontsize=7, color=THR_COL, va="top",
                transform=bx.get_xaxis_transform(), bbox=vline_box, zorder=4)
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
    colors = {"1 Gb/s, 1 GiB": "#1a5276", "10 Gb/s, 1 GiB": "#2e86c1", "1 Gb/s, 64 MiB": H2_TEAL,
              "10 Gb/s, 64 MiB": "#0e6655"}
    fig, ax = plt.subplots(figsize=(12, 5.4))
    t_att = kd["attack_h"]
    t_alarm = next((r["t_alarm_s"] for r in main if r["t_alarm_s"] is not None), None)
    horizon = kd["horizon_h"]
    ax.axvspan(0, t_att, color="#2ecc71", alpha=0.07, lw=0)
    if t_alarm is not None:
        ax.axvspan(t_att, t_alarm / 3600, color="#f1c40f", alpha=0.12, lw=0)
        ax.axvspan(t_alarm / 3600, horizon, color="#e67e22", alpha=0.08, lw=0)
    ymax = max(r["keys"] for r in tl) * 1.12
    note_box = {"boxstyle": "round,pad=0.2", "fc": "white", "ec": "none", "alpha": 0.85}
    for r in main:
        pts = [(q["t_h"], q["keys"]) for q in tl if q["scenario"] == r["scenario"]]
        t, k = np.array(pts).T
        thin = not r["attack"]
        base_name = r["scenario"].replace(" (bez ataku)", "")
        col = colors.get(base_name, H2_COL)
        ax.plot(t, k, color=col, lw=0.9 if thin else 1.7, ls=":" if thin else "-",
                label=f"{r['scenario']}" + ("" if thin else " – atak"))
        if r["t_exhaust_s"] is not None:
            te = r["t_exhaust_s"] / 3600
            ax.plot([te], [0], "X", color=THR_COL, ms=8, zorder=5)
            txt = (f"pusty po {_dur_pl(r['t_exhaust_s'])}" if r["exhausted_before_attack"] or not r["attack"] else
                   f"pusty {_dur_pl(r['t_exhaust_from_attack_s'])} po ataku")
            if r["exhausted_before_attack"]:
                xt = (0.37, ymax * 0.095)
            elif base_name == "1 Gb/s, 64 MiB":
                xt = (te + 0.12, ymax * 0.04)
            elif base_name == "10 Gb/s, 1 GiB":
                xt = (te + 0.12, ymax * 0.21)
            else:
                xt = (te + 0.08, ymax * (0.06 + 0.06 * main.index(r)))
            ax.annotate(txt, (te, 0), xytext=xt, fontsize=7.5, color=col, bbox=note_box, zorder=6,
                        arrowprops={"arrowstyle": "-", "color": col, "lw": 0.65})
        elif r["attack"]:
            ax.text(horizon * 0.99, k[-1] + ymax * 0.04, f"brak wyczerpania w {_pl(horizon, 0)} h", ha="right",
                    va="bottom", fontsize=7.5, color=col, bbox=note_box, zorder=6)
    fb = _scen(res, "H2-HYB 10 Gb/s, 1 GiB, FALLBACK_PQC")
    if fb is not None:
        pts = [(q["t_h"], q["keys"]) for q in tl if q["scenario"] == fb["scenario"]]
        if pts:
            ft, fk = np.array(pts).T
            ax.plot(ft, fk, color="#6c3483", lw=1.8, ls="-.", label="H2-HYB 10 Gb/s, 1 GiB, FALLBACK_PQC")
            if fb.get("t_fallback_s"):
                tf = fb["t_fallback_s"] / 3600
                ax.axvline(tf, color="#6c3483", ls=":", lw=1.1)
                ax.annotate(f"FALLBACK_PQC od {_dur_pl(fb['t_fallback_s'])}",
                            (tf, ymax * 0.42), xytext=(6, 0), textcoords="offset points",
                            fontsize=7.4, color="#6c3483", bbox=note_box, zorder=6)
    skr_eff = res["clavis"]["stats"]["SKR_efektywny_bps"]
    ax.text(0.985, 0.22, f"SKR_efektywny = {_pl(skr_eff, 2)} bit/s", transform=ax.transAxes,
            ha="right", va="bottom", fontsize=8, color=H2_COL, bbox=note_box, zorder=6)
    ax.axvline(t_att, color=THR_COL, ls="--", lw=1.3, label=f"początek ataku (f = {_pl(kd['attack_f'], 4)})")
    if t_alarm is not None:
        ax.axvline(t_alarm / 3600, color=THR_COL, ls=":", lw=1.2,
                   label=f"alarm po cyklu destylacji ({_pl(t_alarm / 3600, 2)} h)")
    from matplotlib.patches import Patch
    handles, labels = ax.get_legend_handles_labels()
    handles += [Patch(color="#2ecc71", alpha=0.2), Patch(color="#f1c40f", alpha=0.3), Patch(color="#e67e22", alpha=0.25)]
    labels += ["stan: QKD OK", "atak niewykryty (cykl w toku)", "stan: ALARM – praca na zapasie (X: BUFOR PUSTY → PQC)"]
    leg = ax.legend(handles, labels, frameon=True, facecolor="white", framealpha=0.9, edgecolor="#dddddd",
                    fontsize=7.4, loc="upper left", ncol=2)
    leg.set_zorder(7)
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
    pers = list(ROTATION_LABELS)
    otp2 = next(r for r in kb["leverage"] if r["scheme"].startswith("OTP (klucz QKD"))
    series = [("OTP (klucz QKD 1:1)", [otp2["volume_B"]] * 3, OTP_COL)]
    if _lev(res, "Hybryda 1", "64 MiB"):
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
    a.set_yticks([1024 ** k for k in range(1, 6)], ["1 KiB", "1 MiB", "1 GiB", "1 TiB", "1 PiB"])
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
            prefix = "SKR urządzenia" if skr == "urzadzenie" else "SKR_efektywny ="
            nd = 1 if skr == "urzadzenie" else 2
            lab = (f"{prefix} {_pl(skr_bps, nd)} bit/s" +
                   ("" if ud == "1,0" else f", udział puli {_pl(kb['inputs']['udzial_puli'], 3)}"))
            bx.plot(v, rm / 1e9, color=col, ls=ls, lw=1.6 if ud == "1,0" else 1.1, label=lab)
    for g in (1, 10, 100):
        bx.axhline(g, color="#7f8c8d", ls=":", lw=0.9)
        bx.text(curve[0]["period_B"] * 1.1, g * 1.08, f"{g} Gb/s", fontsize=7.5, color="#555555")
    for per, vb in (("64 MiB", 64 * MB), ("1 GiB", GB)):
        r = _rmax(res, per)
        bx.axvline(vb, color=THR_COL, ls="--", lw=1)
        bx.plot([vb], [r["R_max_Gbps"]], "o", color=THR_COL, ms=5)
        offset, align = ((-8, 6), "right") if per == "1 GiB" else ((8, -16), "left")
        bx.annotate(f"V = {per}: {_pl(r['R_max_Gbps'], 3)} Gb/s", (vb, r["R_max_Gbps"]),
                    xytext=offset, textcoords="offset points", ha=align, fontsize=7.5, color=THR_COL,
                    bbox={"boxstyle": "square,pad=0.15", "fc": "white", "ec": "none", "alpha": 0.85}, zorder=4)
    bx.set_xscale("log")
    bx.set_yscale("log")
    xt = [64 * KB, MB, 16 * MB, 256 * MB, 4 * GB]
    bx.set_xticks(xt, [_size_short(t) for t in xt])
    bx.minorticks_off()
    _comma_axes(plt, bx, x=False)
    bx.set_xlabel("Okres wymiany klucza V (skala log.)")
    bx.set_ylabel("Maks. szybkość łącza R_max, przy której QKD nadąża [Gb/s] (log.)")
    bx.set_title("(b) R_max(V) = SKR · 8V / 256")
    leg = bx.legend(frameon=True, facecolor="white", framealpha=0.92, edgecolor="#cccccc",
                    loc="lower right", fontsize=7.4)
    leg.set_zorder(5)
    fig.tight_layout()
    fig.savefig(path, dpi=DPI)
    plt.close(fig)


def fig5_session_cpu(res: dict, path: Path) -> None:
    """Wysokosc slupka = mediana total_ns, was = p95 total_ns. Bez sumy median faz."""
    plt = _setup_mpl()
    colors = {
        "A2": "#95a5a6", "H1-MLKEM-L3": "#27ae60", "H1-MLKEM-L5": "#1e8449", "H2-QKD": H2_COL,
        "H2-HYB-L3": "#1a5276", "H2-HYB-L5": "#154360", "H2-HYB-L3+DSA": "#7d3c98", "H2-HYB-L5+DSA": "#6c3483",
    }
    rows = [row for suite in SESSION_ORDER if (row := _hs_row(res, suite))]
    x = np.arange(len(rows))
    fig, ax = plt.subplots(figsize=(12.2, 5.6))
    med = np.array([row["median_us"] for row in rows])
    p95 = np.array([row["p95_us"] for row in rows])
    ax.bar(x, med, 0.72, color=[colors.get(row["suite"], H2_COL) for row in rows])
    ax.errorbar(x, med, yerr=[np.zeros_like(med), np.maximum(p95 - med, 0)], fmt="none", ecolor="black",
                capsize=4, lw=1, label="wąs: 95. percentyl (p95) czasu pojedynczej próby")
    for xi, row in enumerate(rows):
        ax.text(xi, row["p95_us"] * 1.03, f"{_pl(row['median_us'], 1)} µs\n(p95 {_pl(row['p95_us'], 1)})",
                ha="center", va="bottom", fontsize=7.2)
    labels = [row["suite"].replace("+", "\n+") for row in rows]
    ax.set_xticks(x, labels, fontsize=8)
    ax.set_ylabel("Czas CPU nawiązania sesji [µs]")
    ax.set_title("Mediana całkowitego czasu pojedynczej próby (wąs: p95). A2, H1 i H2-HYB zmierzone w tym samym przebiegu")
    ax.set_ylim(0, float(p95.max()) * 1.28)
    _comma_axes(plt, ax, x=False)
    ax.legend(frameon=False, loc="upper left")
    fig.tight_layout()
    fig.savefig(path, dpi=DPI)
    plt.close(fig)


def fig6_initial_stock(res: dict, path: Path) -> None:
    plt = _setup_mpl()
    stock = res["kms_dynamics"]["initial_stock"]
    trace = res["clavis"]["trace"]
    fig, (a, bx) = plt.subplots(1, 2, figsize=(14.0, 5.6))
    colors = {"100": H2_COL, "50": "#c0392b"}
    box = {"boxstyle": "round,pad=0.18", "fc": "white", "ec": "none", "alpha": 0.85}
    for pct, share in (("100", 1.0), ("50", 0.5)):
        times, saldo, min_s, min_t, end = qkd_balance_curve(
            trace, share, stock["session_s"], stock["R_bps"], stock["V_B"])
        expect_min = -stock["shares"][pct]["initial_stock"]
        expect_end = stock["shares"][pct]["end_saldo"]
        if min_s != expect_min or end != expect_end:
            raise RuntimeError(f"krzywa salda {pct}%: min {min_s} / koniec {end}, "
                               f"oczekiwano {expect_min} / {expect_end}")
        a.plot(times, saldo, color=colors[pct], lw=1.5, label=f"{pct}% materiału QKD")
        a.scatter([min_t, times[-1]], [min_s, end], color=colors[pct], zorder=4, s=28)
        if pct == "100":
            a.annotate(f"min {_pl(min_s, 0)}\nt = {_pl(min_t, 0)} s", (min_t, min_s),
                       textcoords="offset points", xytext=(10, -8), ha="left", va="top",
                       fontsize=7.4, color=colors[pct], bbox=box, zorder=5)
            a.annotate(f"koniec {_signed_text(end)}", (times[-1], end),
                       textcoords="offset points", xytext=(-10, 6), ha="right", va="bottom",
                       fontsize=7.4, color=colors[pct], bbox=box, zorder=5)
        else:
            a.annotate(f"min {_pl(min_s, 0)}\nt = {_pl(min_t, 0)} s", (min_t, min_s),
                       textcoords="offset points", xytext=(-24, -4), ha="right", va="center",
                       fontsize=7.4, color=colors[pct], bbox=box, zorder=5,
                       arrowprops={"arrowstyle": "-", "color": colors[pct], "lw": 0.65})
            a.annotate(f"koniec {_signed_text(end)}", (times[-1], end),
                       textcoords="offset points", xytext=(-20, 32), ha="right", va="bottom",
                       fontsize=7.4, color=colors[pct], bbox=box, zorder=5,
                       arrowprops={"arrowstyle": "-", "color": colors[pct], "lw": 0.65})
    a.axhline(0, color="#7f8c8d", lw=0.8)
    a.set_xlim(0, stock["session_s"] * 1.02)
    a.set_ylim(-2380, 3450)
    _comma_axes(plt, a)
    a.set_xlabel("Czas sesji Clavis II [s]")
    a.set_ylabel("Saldo porcji QKD (dostawy − pobrania)")
    a.set_title("(a) 10 Gb/s, 1 GiB, bez zapasu początkowego")
    a.legend(frameon=False, loc="upper left")

    ref = res["key_budget"]["integrated"]["reference_10g_1gib"]
    odra = res["key_budget"]["integrated"]["odra_b5q"]
    clavis = res["key_budget"]["integrated"]["clavis"]
    labels = [
        "zapotrzebowanie\nQKD", "zapotrzebowanie\nML-KEM", "Clavis II\n100%", "Clavis II\n50%",
        "Odra 5\nczas rzeczywisty", "Odra 5\nserwer", "Odra 5\ntylko EQ, rzecz.", "Odra 5\ntylko EQ, serwer",
    ]
    values = [
        ref["qkd_demand_bps"], ref["mlkem_demand_bps"], clavis["supply_100_bps"], clavis["supply_50_bps"],
        odra["wall_bps"], odra["server_bps"], odra["eq_only_wall_bps"], odra["eq_only_server_bps"],
    ]
    bar_colors = ["#c0392b", "#e74c3c", H2_COL, "#5dade2", "#196f3d", "#1e8449", "#27ae60", "#7dcea0"]
    ypos = np.arange(len(labels))
    bx.barh(ypos, values, color=bar_colors)
    for y, value in zip(ypos, values):
        bx.text(value * 1.01, y, _pl(value, 2), va="center", fontsize=7.4)
    bx.set_yticks(ypos, labels)
    bx.invert_yaxis()
    bx.set_xlim(0, max(values) * 1.22)
    _comma_axes(plt, bx, y=False)
    bx.set_xlabel("Przepływność [bit/s]")
    bx.set_title("(b) Zapotrzebowanie i podaż przy 10 Gb/s, 1 GiB")
    fig.tight_layout()
    fig.subplots_adjust(wspace=0.35)
    fig.savefig(path, dpi=DPI)
    plt.close(fig)


# Liczby do tekstu

def _nonce_duplicates(res: dict):
    audit = res.get("verification", {}).get("nonce_audit")
    extra = int(audit["duplicates"]) if isinstance(audit, dict) and "duplicates" in audit else 0
    for row in res.get("verification", {}).get("checks", []):
        if row.get("no") != 24:
            continue
        detail = row.get("detail") or ""
        if "duplicates=" not in detail:
            return None
        return int(detail.split("duplicates=", 1)[1].split(",", 1)[0]) + extra
    return extra if isinstance(audit, dict) and "duplicates" in audit else None


def _reset_summary(res: dict) -> dict:
    bench = res["benchmarks"]
    blocks = (("kms", bench.get("kms_link") or {}), ("otp_qkd", bench.get("otp_pool") or {}),
              ("eqrng", bench.get("eqrng_pool") or {}))
    return {name: {"liczba": block.get("reset_count"), "powody": block.get("reset_reasons") or {},
                   "zrodlo": "zmierzone"} for name, block in blocks}


def _regime_summary(res: dict) -> dict:
    samples = []
    for link in res["network"]["links"]:
        name = link["name"]
        for size, lab in ((KB, "1 KiB"), (MB, "1 MiB"), (100 * MB, "100 MiB")):
            row = _net(res, "H2-HYB-L3", size, "I", name)
            if row is None:
                continue
            share = 100.0 * row["t_handshake_ms"] / row["ttlb_ms"]
            samples.append({
                "zestaw": "H2-HYB-L3", "lacze": name, "rozmiar": lab,
                "udzial_handshake_w_TTLB_pct": share,
                "rezim": "uzgadnianie klucza i siec" if share >= 50.0 else "transfer danych",
                "zrodlo": "model",
            })
    integ = res["key_budget"]["integrated"]
    stock = res["kms_dynamics"]["initial_stock"]
    ref = integ["reference_10g_1gib"]
    s100, s50 = stock["shares"]["100"], stock["shares"]["50"]
    gardla = [{
        "lacze": g["link"], "V": g["period"], "gardlo_100": g["bottleneck_100"], "gardlo_50": g["bottleneck_50"],
        "qkd_bit_s": g["qkd_demand_bps"], "mlkem_bit_s": g["eqrng_demand_bps"], "zrodlo": "model",
    } for g in integ["grid"]]

    def sample(size, link_prefix):
        return next((item for item in samples if item["rozmiar"] == size and item["lacze"].startswith(link_prefix)),
                    None)

    def pct(item):
        return "brak" if item is None else _pl(item["udzial_handshake_w_TTLB_pct"], 1)

    small, big = sample("1 KiB", "1 Gb/s"), sample("100 MiB", "1 Gb/s")
    odpowiedz = (
        f"Koszt uzgadniania klucza i narzut sieci decydują przy krótkich transferach. Dla H2-HYB-L3 na łączu "
        f"1 Gb/s (RTT 2 ms) udział handshake w TTLB wynosi {pct(small)}% przy 1 KiB i {pct(big)}% przy 100 MiB: "
        f"przy 1 KiB o czasie decyduje zestaw i RTT, przy 100 MiB czas przesyłu danych. Dostępność materiału "
        f"kluczowego i odstępy między dostawami decydują, gdy każda epoka bierze 32 B QKD i 96 B ML-KEM. "
        f"Przy 10 Gb/s i 1 GiB zapotrzebowanie QKD to {_pl(ref['qkd_demand_bps'], 2)} bit/s wobec SKR_efektywny "
        f"{_pl(integ['clavis']['supply_100_bps'], 2)} bit/s (100%, gardło {ref['bottleneck_100']}) oraz "
        f"{_pl(integ['clavis']['supply_50_bps'], 2)} bit/s (50%, gardło {ref['bottleneck_50']}). "
        f"Nawet gdy średnia 100% nadąża, saldo bez zapasu schodzi do {_pl(-s100['initial_stock'], 0)} porcji "
        f"w t = 1 188 s i kończy się na {_signed_text(s100['end_saldo'])}; przy 50% minimum to "
        f"{_pl(-s50['initial_stock'], 0)}, koniec {_signed_text(s50['end_saldo'])}. "
        f"ML-KEM ({_pl(ref['mlkem_demand_bps'], 2)} bit/s) pokrywa Odra 5 B_5q w czasie rzeczywistym "
        f"({_pl(integ['odra_b5q']['wall_bps'], 2)} bit/s, {_pl(integ['odra_b5q']['coverage_wall'], 3)}×)."
    )
    return {
        "pytanie": "Dla jakich rozmiarów transferu i parametrów łącza decyduje koszt uzgadniania klucza i sieci, "
                   "a dla jakich dostępność materiału kluczowego i odstępy między dostawami.",
        "odpowiedz": odpowiedz,
        "przyklady_ttlb": samples,
        "waskie_gardla": gardla,
        "zrodlo": "model",
    }


def build_headline(res: dict) -> dict:
    out: dict[str, dict] = {}

    def put(key, value, unit, zrodlo, opis):
        out[key] = {"wartosc": None if value is None else float(value), "jednostka": unit, "zrodlo": zrodlo,
                    "opis": opis}

    b, h1 = res["benchmarks"], _h1(res)
    base = _dp_h2(res, None)
    put("aes_bez_rotacji_Gbps", base["throughput_Gbps"], "Gb/s", "zmierzone", "AES-256-GCM bez rotacji")
    for p, nm in ((64 * MB, "64MiB"), (16 * MB, "16MiB"), (MB, "1MiB"), (256 * KB, "256KiB"), (64 * KB, "64KiB")):
        r = _dp_h2(res, p)
        put(f"aes_co_{nm}_Gbps", r and r["throughput_Gbps"], "Gb/s", "zmierzone",
            f"AES-256-GCM, klucz QKD co {_size_short(p)}")
        if nm in ("64MiB", "1MiB"):
            put(f"spadek_co_{nm}_pct", r and 100 * (1 - r["throughput_Gbps"] / base["throughput_Gbps"]), "%",
                "zmierzone", f"spadek przepustowosci przy wymianie co {_size_short(p)} wzgledem braku rotacji")
            hyb = _dp(res, p, "hybrid", "ML-KEM-768")
            put(f"aes_hyb768_co_{nm}_Gbps", hyb and hyb["throughput_Gbps"], "Gb/s", "zmierzone",
                f"AES-256-GCM, QKD + ML-KEM-768 co {_size_short(p)}")
    h1base = _dp_h1(res, None, None)
    put("aes_H1_bez_rotacji_Gbps", h1base and h1base["throughput_Gbps"], "Gb/s", "zmierzone (Hybryda 1)",
        "AES-256-GCM H1 bez rotacji (ten sam laptop)")
    s = _hs_row(res, "H2-QKD") or b["session"]
    put("sesja_H2_mediana_us", s["median_us"], "us", "zmierzone", "nawiazanie sesji TLS 1.3 PSK z kluczem QKD")
    put("sesja_H2_QKD_mediana_us", s["median_us"], "us", "zmierzone", "H2-QKD, mediana total_ns")
    hyb_l3 = _hs_row(res, "H2-HYB-L3")
    put("sesja_H2_HYB_L3_mediana_us", hyb_l3 and hyb_l3["median_us"], "us", "zmierzone",
        "H2-HYB-L3, mediana total_ns")
    for sid in ("A2", "D1", "D2"):
        h = next((x for x in h1.get("handshake", []) if x["suite"] == sid), None)
        put(f"sesja_{sid}_vs_H2_x", h and h["median_us"] / s["median_us"], "x", "zmierzone",
            f"ile razy handshake {sid} (H1) jest wolniejszy od sesji H2 (mediany)")
    put("rekey_from_qkd_us", b["elementary"][0]["median_us"], "us", "zmierzone",
        "wymiana klucza z bufora KMS (obie strony)")
    otp = next(r for r in b["otp"] if str(r["cipher"]).startswith("OTP") and r["message_B"] == 131264)
    put("otp_Gbps", otp["throughput_Gbps"], "Gb/s", "zmierzone", "OTP XOR numpy na pelnej puli QKD")
    hs2, hsa2 = _net_hs(res, "H2"), _net_hs(res, "A2")
    put("start_H2_B", hs2["total_B"], "B", "model", "rozmiar nawiazania sesji H2 (psk_ke)")
    put("start_A2_B", hsa2 and hsa2["total_B"], "B", "model (Hybryda 1)", "rozmiar handshake A2, scenariusz I")
    g2, ga = _net(res, "H2", 100 * MB), _net(res, "A2", 100 * MB)
    put("goodput_100MB_H2_Mbps", g2["goodput_Mbps"], "Mb/s", "model", "goodput 100 MiB, 1 Gb/s, RTT 2 ms, H2-QKD")
    put("goodput_100MB_A2_Mbps", ga and ga["goodput_Mbps"], "Mb/s", "model",
        "goodput 100 MiB, 1 Gb/s, RTT 2 ms, A2 z tego przebiegu")
    put("narzut_100MB_vs_A2_pct", g2["overhead_vs_A2_pct"], "%", "model", "narzut TTLB H2-QKD wzgledem A2 dla 100 MiB")
    ghyb = _net(res, "H2-HYB-L3", 100 * MB)
    hhyb = _net_hs(res, "H2-HYB-L3")
    put("start_H2_HYB_L3_B", hhyb and hhyb["total_B"], "B", "model", "rozmiar handshake H2-HYB-L3, scenariusz I")
    put("goodput_100MiB_H2HYB_Mbps", ghyb and ghyb["goodput_Mbps"], "Mb/s", "model",
        "goodput 100 MiB, 1 Gb/s, RTT 2 ms, H2-HYB-L3")
    put("narzut_100MiB_H2HYB_vs_A2_pct", ghyb and ghyb["overhead_vs_A2_pct"], "%", "model",
        "narzut TTLB H2-HYB-L3 wzgledem A2 dla 100 MiB")
    kb = res["key_budget"]
    for per, nm in (("64 MiB", "64MiB"), ("1 GiB", "1GiB")):
        put(f"KLR_{nm}", _lev(res, "Hybryda 2", per)["klr"], ":1", "model", f"dzwignia klucza przy wymianie co {per}")
        put(f"R_max_{nm}_Gbps", _rmax(res, per)["R_max_Gbps"], "Gb/s", "model",
            f"maks. szybkosc lacza, przy ktorej QKD nadaza (V = {per}, SKR urzadzenia)")
    put("wolumen_1GiB_B", _lev(res, "Hybryda 2", "1 GiB")["volume_B"], "B", "model",
        "wolumen chroniony 4102 kluczami przy wymianie co 1 GiB")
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
    put("sredni_odstep_cykli_min", e["detection_delay_max_s"] / 60, "min", "zmierzone",
        "sredni odstep miedzy cyklami; maksymalnego czasu wykrycia nie ustalono")
    for name, nm in (("1 Gb/s, 1 GiB", "1Gbps_1GiB"), ("10 Gb/s, 1 GiB", "10Gbps_1GiB"),
                     ("1 Gb/s, 64 MiB", "1Gbps_64MiB"), ("10 Gb/s, 64 MiB", "10Gbps_64MiB")):
        sc = _scen(res, name)
        if sc is None:
            continue
        put(f"T_wyczerp_{nm}_od_startu_h", sc["t_exhaust_h"], "h", "symulacja",
            f"wyczerpanie bufora KMS ({name}, atak w {res['kms_dynamics']['attack_h']} h); brak = nie w horyzoncie")
        put(f"T_wyczerp_{nm}_od_ataku_min",
            None if sc["t_exhaust_from_attack_s"] is None or sc["exhausted_before_attack"]
            else sc["t_exhaust_from_attack_s"] / 60, "min", "symulacja",
            f"czas pracy na zapasie po ataku ({name}); brak = przed atakiem lub nie w horyzoncie")
    shares = res["kms_dynamics"]["initial_stock"]["shares"]
    odra = kb["integrated"]["odra_b5q"]
    put("zapas_100", shares["100"]["initial_stock"], "porcji", "model", "zapas poczatkowy QKD przy 100% materialu")
    put("saldo_100", shares["100"]["end_saldo"], "porcji", "model", "saldo koncowe QKD przy 100% materialu")
    put("zapas_50", shares["50"]["initial_stock"], "porcji", "model", "zapas poczatkowy QKD przy 50% materialu")
    put("saldo_50", shares["50"]["end_saldo"], "porcji", "model", "saldo koncowe QKD przy 50% materialu")
    put("odra_wall_bps", odra["wall_bps"], "bit/s", "zmierzone", "Odra 5 B_5q, czas rzeczywisty kampanii")
    put("odra_pokrycie", odra["coverage_wall"], "x", "model", "pokrycie 894,07 bit/s przez czas rzeczywisty B_5q")
    put("nonce_duplicates", _nonce_duplicates(res), "", "weryfikacja",
        "NonceAuditLog.duplicates (test 24 oraz audyt M2+M4)")
    nonce_audit = res.get("verification", {}).get("nonce_audit")
    if isinstance(nonce_audit, dict):
        put("nonce_audit_m2_m4_pairs", nonce_audit.get("pairs_total"), "par", "audyt",
            "liczba par (SHA-256(klucz), nonce) zaudytowanych w calym M2 i M4")
        put("nonce_audit_m2_m4_duplicates", nonce_audit.get("duplicates"), "par", "audyt",
            "liczba powtorzen par (SHA-256(klucz), nonce) w M2 i M4")
    out["regime_summary"] = _regime_summary(res)
    out["resety"] = _reset_summary(res)
    out["zastrzezenia_metodyczne"] = list(METHOD_CAVEATS)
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
    regime = headline.get("regime_summary") or {}
    if regime.get("odpowiedz"):
        log.info("  reżim: %s", regime["odpowiedz"])


def _initial_stock_rows(stock: dict) -> list[dict]:
    shares = stock["shares"]
    rows = []
    for row in stock["deliveries"] + stock["deliveries_without_remainder"]:
        share = shares[str(row["share_pct"])]
        summary = share if row["remainder_accumulation"] else share["without_remainder"]
        item = _present(row)
        item["initial_stock"] = summary["initial_stock"]
        item["end_saldo"] = summary["end_saldo"]
        item["session_s"] = stock["session_s"]
        item["N_req"] = stock["N_req"]
        item["qkd_demand_bps"] = stock["qkd_demand_bps"]
        item["mlkem_demand_bps"] = stock["mlkem_demand_bps"]
        item["zrodlo"] = stock.get("zrodlo") or "model"
        rows.append(item)
    return rows


def _integrated_rows(integ: dict) -> list[dict]:
    rows = []
    for grid in integ["grid"]:
        item = _present(grid)
        item["sekcja"] = "siatka"
        rows.append(item)
    cpu = integ["cpu_ready_pool"]
    odra = integ["odra_b5q"]
    clavis = integ["clavis"]
    ref = integ["reference_10g_1gib"]
    cond = integ.get("sha256_conditioning") or {}
    rows.append({
        "sekcja": "zestawienie",
        "zrodlo": "model",
        "reference": ref["label"],
        "cpu_epochs_per_s": cpu.get("epochs_per_s"),
        "cpu_sessions_per_s": cpu.get("sessions_per_s"),
        "cpu_zrodlo": cpu.get("zrodlo"),
        "cpu_epoch_op": cpu.get("epoch_op"),
        "cpu_session_op": cpu.get("session_op"),
        "odra_pool_B": odra["pool_B"],
        "odra_wall_bps": odra["wall_bps"],
        "odra_server_bps": odra["server_bps"],
        "odra_eq_only_wall_bps": odra["eq_only_wall_bps"],
        "odra_eq_only_server_bps": odra["eq_only_server_bps"],
        "odra_surplus_wall_bps": odra["surplus_wall_bps"],
        "odra_coverage_wall": odra["coverage_wall"],
        "sha256_n_blocks": cond.get("n_blocks"),
        "sha256_input_block_B": cond.get("input_block_B"),
        "sha256_output_B": cond.get("output_B"),
        "sha256_duration_us": cond.get("duration_us"),
        "sha256_zrodlo": cond.get("zrodlo"),
        "clavis_supply_100_bps": clavis["supply_100_bps"],
        "clavis_supply_50_bps": clavis["supply_50_bps"],
        "qkd_demand_bps": ref["qkd_demand_bps"],
        "mlkem_demand_bps": ref["mlkem_demand_bps"],
        "bottleneck_100": ref["bottleneck_100"],
        "bottleneck_50": ref["bottleneck_50"],
    })
    return rows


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
        cpu_rows = [_with_total_ns(row, "handshake") for row in b["handshakes"]]
        cpu_rows += [_with_total_ns(row, "rotacja") for row in b["elementary"]]
        write_csv(cpu_rows, target("benchmark_cpu_session.csv"))
        write_csv([_present(dict(row, cipher="AES-256-GCM"), ("rekey_period_MB", "stream_MB"))
                   for row in b["dataplane"]], target("benchmark_dataplane_rekeying.csv"))
        write_csv([_present(row) for row in b["otp"]], target("benchmark_otp.csv"))
        write_csv([_present(row) for row in b["smart_grid"]], target("benchmark_smart_grid.csv"))
    if "network" in results:
        net_rows = []
        for row in results["network"]["rows"]:
            if row.get("suite") not in LOCAL_NET_SUITES or row.get("zrodlo") != "model":
                continue
            item = _present(row)
            item["zrodlo"] = "model"
            net_rows.append(item)
        write_csv(net_rows, target("network_goodput_ttlb.csv"))
    if "key_budget" in results:
        kb = results["key_budget"]
        write_csv([_present(row) for row in kb["leverage"] + kb["R_max"] + kb["V_min"]]
                  + [{"quantity": "delta_T_min_s", "skr": k, "value": v, "zrodlo": "model"}
                     for k, v in kb["delta_T_min_s"].items()], target("key_budget_qkd.csv"))
        write_csv([_present(row) for row in kb["grid"]], target("key_sustainability_grid.csv"))
        write_csv(_integrated_rows(kb["integrated"]), target("integrated_resource_budget.csv"))
    if "eve" in results:
        write_csv(results["eve"]["rows"], target("eve_qber_skr.csv"))
        write_csv(results["eve"]["mc"], target("eve_mc.csv"))
    if "kms_dynamics" in results:
        kd = results["kms_dynamics"]
        write_csv(kd["timeline"], target("kms_buffer_timeline.csv"))
        write_csv([_present(row) for row in kd["scenarios"]], target("kms_scenarios.csv"))
        write_csv(_initial_stock_rows(kd["initial_stock"]), target("kms_initial_stock.csv"))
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
        fig6_initial_stock(results, target("fig6_h2_zapas_poczatkowy.png"))
    for p in files:
        log.info("  zapisano %s", p.name)
    if complete:
        log_headline(headline)
    return files
