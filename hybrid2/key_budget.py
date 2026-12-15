"""Budzet klucza QKD i wspolny bilans QKD + EQRNG (jeden kierunek, bez kosztu podpisu).

Glowna podstawa doplywu QKD to SKR_efektywny. SKR urzadzenia i SKR probki sa liczone obok.
Etykiety okresow sa binarne (MiB/GiB). Stare klucze MB/GB mapuje canon_size_label przy odczycie.
"""

from __future__ import annotations

import logging

from .h1_common import AES_GCM_KEY_LIMIT_RECORDS, GB, MB, RECORD_16K

log = logging.getLogger("hybrid2.budget")

ROTATION_PERIODS = (("64 MiB", 64 * MB), ("256 MiB", 256 * MB), ("1 GiB", GB))
INTEGRATED_PERIODS = ROTATION_PERIODS
QKD_EPOCH_B = 32
EQRNG_EPOCH_B = 96
# Hybryda 1 v2 names the same binary sizes MiB/GiB in entropy_budget keys.
_H1_PERIOD_KEY = {
    "64 MiB": "64 MiB", "256 MiB": "256 MiB", "1 GiB": "1 GiB",
    "64 MB": "64 MiB", "256 MB": "256 MiB", "1 GB": "1 GiB",
}
LINK_RATES_VMIN = (("1 Mb/s", 1e6), ("100 Mb/s", 1e8), ("1 Gb/s", 1e9), ("10 Gb/s", 1e10), ("100 Gb/s", 1e11))
GRID_RATES = (("1 Gb/s", 1e9), ("10 Gb/s", 1e10), ("100 Gb/s", 1e11))
GRID_PERIODS = (("1 MiB", MB), ("16 MiB", 16 * MB), ("64 MiB", 64 * MB), ("256 MiB", 256 * MB), ("1 GiB", GB))
RMAX_CURVE_PERIODS = tuple(int(2 ** k) for k in range(16, 33))  # 64 KiB ... 4 GiB


def _bottleneck(demand_qkd: float, demand_eq: float, supply_qkd: float, supply_eq: float) -> str:
    qkd_short = demand_qkd > supply_qkd
    eq_short = demand_eq > supply_eq
    if qkd_short and eq_short:
        return "OBA"
    if qkd_short:
        return "QKD"
    if eq_short:
        return "EQRNG"
    return "BRAK"


def integrated_budget(stats: dict, data_dir=None, cpu_epochs_per_s: float | None = None,
                       cpu_sessions_per_s: float | None = None) -> dict:
    """One-direction hybrid epoch budget: 32 B QKD + 96 B EQRNG, no ML-DSA cost.

    QKD supply is SKR_efektywny (100% and 50%). EQRNG supply is the B_5q wall-clock rate.
    CPU epochs/s and sessions/s are filled from M1 when the caller passes them.
    """
    from .pqc_kem import CAMPAIGN_RATES_BPS, EQRNGPool, POOL_BYTES, measure_sha256_conditioning

    skr_e = float(stats["SKR_efektywny_bps"])
    skr_d = float(stats["SKR_urzadzenie_bps"])
    skr_p = float(stats["SKR_probka_plik_bps"])
    wall = CAMPAIGN_RATES_BPS["wall"]
    server = CAMPAIGN_RATES_BPS["server"]
    eq_wall = CAMPAIGN_RATES_BPS["eq_only_wall"]
    eq_server = CAMPAIGN_RATES_BPS["eq_only_server"]
    pool_B = POOL_BYTES
    epochs_96 = pool_B // EQRNG_EPOCH_B
    sessions_128, rem_128 = divmod(pool_B, QKD_EPOCH_B + EQRNG_EPOCH_B)
    ref_r, ref_v = 10e9, GB
    qkd_ref = QKD_EPOCH_B * ref_r / ref_v
    eq_ref = EQRNG_EPOCH_B * ref_r / ref_v
    grid = []
    for rname, rate in GRID_RATES:
        for vname, vbytes in INTEGRATED_PERIODS:
            qkd_bps = QKD_EPOCH_B * rate / vbytes
            eq_bps = EQRNG_EPOCH_B * rate / vbytes
            grid.append({
                "link": rname, "R_bps": rate, "period": vname, "period_B": vbytes,
                "qkd_demand_bps": qkd_bps, "eqrng_demand_bps": eq_bps,
                "supply_qkd_100_bps": skr_e, "supply_qkd_50_bps": skr_e / 2,
                "supply_eqrng_wall_bps": wall,
                "bottleneck_100": _bottleneck(qkd_bps, eq_bps, skr_e, wall),
                "bottleneck_50": _bottleneck(qkd_bps, eq_bps, skr_e / 2, wall),
                "zrodlo": "model",
            })
    conditioning = None
    try:
        pool = EQRNGPool(data_dir)
        conditioning = measure_sha256_conditioning(pool)
    except (OSError, ValueError) as exc:
        log.warning("  brak pomiaru SHA-256 puli EQRNG: %s", exc)
    reference = {
        "R_bps": ref_r, "V_B": ref_v, "label": "10 Gb/s, 1 GiB",
        "qkd_demand_bps": qkd_ref, "mlkem_demand_bps": eq_ref,
        "coverage_qkd_100": skr_e / qkd_ref, "coverage_qkd_50": (skr_e / 2) / qkd_ref,
        "coverage_eqrng_wall": wall / eq_ref, "surplus_eqrng_wall_bps": wall - eq_ref,
        "coverage_eqrng_server": server / eq_ref,
        "coverage_eqrng_eq_only_wall": eq_wall / eq_ref,
        "coverage_eqrng_eq_only_server": eq_server / eq_ref,
        "bottleneck_100": _bottleneck(qkd_ref, eq_ref, skr_e, wall),
        "bottleneck_50": _bottleneck(qkd_ref, eq_ref, skr_e / 2, wall),
    }
    for g in grid:
        if g["R_bps"] == ref_r and g["period_B"] == ref_v:
            log.info("  bilans 10 Gb/s, 1 GiB: QKD %.2f bit/s vs %.2f, ML-KEM %.2f bit/s vs %.2f -> %s (100%%) / %s (50%%)",
                     qkd_ref, skr_e, eq_ref, wall, g["bottleneck_100"], g["bottleneck_50"])
    return {
        "zrodlo": "model",
        "direction": "jeden kierunek, bez kosztu podpisu ML-DSA",
        "epoch_qkd_B": QKD_EPOCH_B, "epoch_eqrng_B": EQRNG_EPOCH_B,
        "basis": "SKR_efektywny",
        "clavis": {
            "skr_efektywny_bps": skr_e, "skr_urzadzenie_bps": skr_d, "skr_probka_bps": skr_p,
            "supply_100_bps": skr_e, "supply_50_bps": skr_e / 2,
            "keys_per_s_32B": skr_e / (8 * QKD_EPOCH_B),
        },
        "odra_b5q": {
            "pool_B": pool_B, "epochs_96": epochs_96, "epoch_B": EQRNG_EPOCH_B,
            "sessions_128": sessions_128, "session_B": QKD_EPOCH_B + EQRNG_EPOCH_B, "remainder_B": rem_128,
            "wall_bps": wall, "server_bps": server, "eq_only_wall_bps": eq_wall, "eq_only_server_bps": eq_server,
            "surplus_wall_bps": wall - eq_ref, "coverage_wall": wall / eq_ref,
        },
        "reference_10g_1gib": reference,
        "grid": grid,
        "sha256_conditioning": conditioning,
        "cpu_ready_pool": {
            "epochs_per_s": cpu_epochs_per_s, "sessions_per_s": cpu_sessions_per_s,
            "zrodlo": None if cpu_epochs_per_s is None else "zmierzone",
            "epoch_op": "rekey_hybrid_qkd_pqc ML-KEM-768", "session_op": "H2-HYB-L3",
            "note": ("Uzupelnienie z M1 w Etapie 5 (wydajnosc CPU na gotowej puli)." if cpu_epochs_per_s is None else
                     "Wydajnosc CPU na gotowej puli z M1, jeden rdzen P. epok/s = srednia rekey_hybrid "
                     "ML-KEM-768 bez ML-DSA; sesji/s = srednia handshake H2-HYB-L3."),
        },
    }


def key_budget(stats: dict, h1: dict, n_keys: int, key_B: int, cpu_epochs_per_s: float | None = None,
                cpu_sessions_per_s: float | None = None) -> dict:
    key_bits = 8 * key_B
    skr = {"urzadzenie": stats["SKR_urzadzenie_bps"], "efektywny": stats["SKR_efektywny_bps"],
           "probka": stats["SKR_probka_plik_bps"]}
    shares = {"1,0": 1.0, "udzial_puli": stats["udzial_puli"]}
    stock_B = n_keys * key_B
    aes_limit_B = AES_GCM_KEY_LIMIT_RECORDS * RECORD_16K
    h1_row = h1.get("entropy_5q_l3") if h1.get("available") else None

    # 1. Dzwignia klucza i wolumen
    leverage = [{"scheme": "OTP (klucz QKD 1:1)", "period": "-", "period_B": None, "keys": None,
                 "key_per_rotation_B": None, "volume_B": stock_B, "klr": 1.0, "zrodlo": "model"}]
    for label, period in ROTATION_PERIODS:
        leverage.append({"scheme": "Hybryda 2 (QKD, 32 B / wymiane)", "period": label, "period_B": period,
                         "keys": n_keys, "key_per_rotation_B": key_B, "volume_B": n_keys * period,
                         "klr": period / key_B, "within_aes_gcm_limit": period <= aes_limit_B, "zrodlo": "model"})
        if h1_row is not None:
            h1_key = _H1_PERIOD_KEY[label]
            leverage.append({"scheme": "Hybryda 1 (pula 5Q, L3, PFS 96 B / rotacje)", "period": label,
                             "period_B": period, "keys": h1_row["rotations_pfs"],
                             "key_per_rotation_B": h1_row["pfs_rotation_B"],
                             "volume_B": h1_row[f"volume_pfs_{h1_key}_B"], "klr": h1_row[f"klr_pfs_{h1_key}"],
                             "acquisition_B": h1_row["acquisition_B"], "zrodlo": "model (Hybryda 1)"})
    if h1_row is not None:
        leverage.insert(1, {"scheme": "OTP Hybryda 1 (pula 5Q 1:1)", "period": "-", "period_B": None, "keys": None,
                            "key_per_rotation_B": None, "volume_B": h1_row["otp_volume_B"], "klr": 1.0,
                            "zrodlo": "model (Hybryda 1)"})

    # 2-3. Minimalny odstep wymiany i maksymalna szybkosc lacza
    dt_min = {k: key_bits / v for k, v in skr.items()}
    rmax = []
    for sk, sv in skr.items():
        for sh, frac in shares.items():
            for label, period in ROTATION_PERIODS:
                rmax.append({"skr": sk, "skr_bps": sv, "udzial": sh, "udzial_value": frac, "period": label,
                             "period_B": period, "R_max_bps": sv * frac * period * 8 / key_bits,
                             "R_max_Gbps": sv * frac * period * 8 / key_bits / 1e9, "zrodlo": "model"})
    rmax_curve = [{"period_B": v, "skr": sk, "udzial": sh, "R_max_bps": sv * frac * v * 8 / key_bits}
                  for v in RMAX_CURVE_PERIODS for sk, sv in skr.items() for sh, frac in shares.items()]

    # 4. Minimalny okres wymiany dla lacza R
    vmin = [{"link": name, "R_bps": r, "skr": sk, "V_min_B": key_bits * r / (8 * sv),
             "V_min_MiB": key_bits * r / (8 * sv) / MB, "zrodlo": "model"}
            for name, r in LINK_RATES_VMIN for sk, sv in skr.items()]

    # 5. Bilans dla siatki R x V
    inflow = skr["urzadzenie"] / key_bits
    grid = []
    for rname, r in GRID_RATES:
        for vname, v in GRID_PERIODS:
            use = r / (8 * v)
            keeps = use <= inflow
            grid.append({
                "link": rname, "R_bps": r, "period": vname, "period_B": v,
                "zuzycie_kluczy_s": use, "doplyw_kluczy_s": inflow, "nadaza": keeps,
                "T_wyczerp_s": None if keeps else n_keys / (use - inflow),
                "T_wyczerp_bez_QKD_s": n_keys / use,
                "T_wyczerp_h": None if keeps else n_keys / (use - inflow) / 3600,
                "T_wyczerp_bez_QKD_h": n_keys / use / 3600, "T_wyczerp_bez_QKD_min": n_keys / use / 60,
                "skr": "urzadzenie", "skr_bps": skr["urzadzenie"], "zrodlo": "model",
            })

    # 6. OTP
    otp = {"max_data_rate_bps": dict(skr), "stock_B": stock_B,
           "T_wyczerp_1Gbps_s": stock_B * 8 / 1e9, "zrodlo": "model"}

    for r in leverage:
        log.info("  %-46s %-7s wolumen %14.4g B  KLR %12.0f", r["scheme"], r["period"], r["volume_B"], r["klr"])
    log.info("  dT_min = %.3f s (SKR urzadzenia) / %.3f s (SKR efektywny)", dt_min["urzadzenie"], dt_min["efektywny"])
    for r in rmax:
        if r["udzial"] == "1,0":
            log.info("  R_max(%-6s, SKR %-10s) = %7.3f Gb/s", r["period"], r["skr"], r["R_max_Gbps"])
    for g in grid:
        log.info("  %-8s co %-6s zuzycie %8.4f kl./s vs doplyw %.4f -> %-3s  T_wyczerp %s  bez QKD %.2f h",
                 g["link"], g["period"], g["zuzycie_kluczy_s"], g["doplyw_kluczy_s"], "TAK" if g["nadaza"] else "NIE",
                 "-" if g["T_wyczerp_s"] is None else f"{g['T_wyczerp_h']:.2f} h", g["T_wyczerp_bez_QKD_h"])
    return {
        "zrodlo": "model",
        "inputs": {"n_keys": n_keys, "key_B": key_B, "stock_B": stock_B, "skr_bps": skr, "udzial_puli": stats["udzial_puli"]},
        "leverage": leverage,
        "aes_gcm_key_limit": {"records": AES_GCM_KEY_LIMIT_RECORDS, "bytes_16KB_records": aes_limit_B,
                              "note": "RFC 8446 5.5: maks. 2^24.5 rekordow pelnej dlugosci na klucz AES-GCM."},
        "delta_T_min_s": dt_min,
        "R_max": rmax,
        "R_max_curve": rmax_curve,
        "V_min": vmin,
        "grid": grid,
        "otp": otp,
        "integrated": integrated_budget(stats, cpu_epochs_per_s=cpu_epochs_per_s,
                                       cpu_sessions_per_s=cpu_sessions_per_s),
    }
