"""Budzet klucza QKD: dzwignia klucza (KLR), wolumen, nadazanie QKD za lacza Gb/s i czasy wyczerpania zapasu."""

from __future__ import annotations

import logging

from .h1_common import AES_GCM_KEY_LIMIT_RECORDS, GB, MB, RECORD_16K

log = logging.getLogger("hybrid2.budget")

ROTATION_PERIODS = (("64 MB", 64 * MB), ("256 MB", 256 * MB), ("1 GB", GB))
LINK_RATES_VMIN = (("1 Mb/s", 1e6), ("100 Mb/s", 1e8), ("1 Gb/s", 1e9), ("10 Gb/s", 1e10), ("100 Gb/s", 1e11))
GRID_RATES = (("1 Gb/s", 1e9), ("10 Gb/s", 1e10), ("100 Gb/s", 1e11))
GRID_PERIODS = (("1 MB", MB), ("16 MB", 16 * MB), ("64 MB", 64 * MB), ("256 MB", 256 * MB), ("1 GB", GB))
RMAX_CURVE_PERIODS = tuple(int(2 ** k) for k in range(16, 33))  # 64 KB ... 4 GB


def key_budget(stats: dict, h1: dict, n_keys: int, key_B: int) -> dict:
    key_bits = 8 * key_B
    skr = {"urzadzenie": stats["SKR_urzadzenie_bps"], "efektywny": stats["SKR_efektywny_bps"]}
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
            leverage.append({"scheme": "Hybryda 1 (pula 5Q, L3, PFS 96 B / rotacje)", "period": label,
                             "period_B": period, "keys": h1_row["rotations_pfs"],
                             "key_per_rotation_B": h1_row["pfs_rotation_B"],
                             "volume_B": h1_row[f"volume_pfs_{label}_B"], "klr": h1_row[f"klr_pfs_{label}"],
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
             "V_min_MB": key_bits * r / (8 * sv) / MB, "zrodlo": "model"}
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
    }
