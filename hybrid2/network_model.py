"""Narzut sieciowy handshake'u TLS 1.3 z zewnetrznym PSK z QKD (metoda identyczna jak w Hybrydzie 1)."""

from __future__ import annotations

import logging

from .h1_common import (DATA_SIZES, LINKS, LOSS_RATES, RTO_MIN_S, TCPIP_HDR, TLS_ASSUMPTIONS, _records_overhead, p_loss,
                        tcp_profile, transfer_time_s)

log = logging.getLogger("hybrid2.network")

H1_SUITES = ("A2", "D1", "D2")

PSK_ASSUMPTIONS = {
    "psk_key_exchange_modes_ext_B": 6,
    "psk_ext_header_B": 4,
    "psk_identities_list_len_B": 2,
    "psk_identity_len_B": 2,
    "psk_identity_B": 36,
    "obfuscated_ticket_age_B": 4,
    "psk_binders_list_len_B": 2,
    "psk_binder_len_B": 1,
    "psk_binder_B": 32,
    "server_pre_shared_key_ext_B": 6,
    "notes": [
        "Tryb psk_ke (RFC 8446 4.2.9): zewnetrzny PSK z QKD, bez (EC)DHE, bez Certificate i CertificateVerify.",
        "psk_key_exchange_modes: 2 B typ + 2 B dlugosc + 1 B dlugosc listy + 1 B tryb = 6 B.",
        "pre_shared_key (ClientHello): 4 B naglowek rozszerzenia; identities: 2 B dlugosc listy + 2 B dlugosc "
        "identyfikatora + 36 B key_ID (UUID ASCII z ETSI GS QKD 014) + 4 B obfuscated_ticket_age (0 dla "
        "zewnetrznego PSK); binders: 2 B dlugosc listy + 1 B dlugosc bindera + 32 B HMAC-SHA256.",
        "pre_shared_key (ServerHello): 2 B typ + 2 B dlugosc + 2 B selected_identity = 6 B.",
        "client_hello_base_B i server_hello_base_B przejete bez zmian z TLS_ASSUMPTIONS Hybrydy 1 (bez udzialu "
        "KEM); w trybie psk_ke rozszerzenia supported_groups/key_share nie sa potrzebne, wiec oszacowanie "
        "jest zachowawcze (gorne).",
        "ChangeCipherSpec, EncryptedExtensions i Finished x2 - jak w Hybrydzie 1.",
        "Scenariusze I i II sa dla PSK identyczne (brak certyfikatow); oba liczone dla porownania z A2/D1/D2.",
        "Dostep do KME jest w procesie; rzeczywisty interfejs REST ETSI GS QKD 014 po mTLS dodalby opoznienie "
        "sieciowe zapytan do KME (po obu stronach), ktorego tu nie modelujemy.",
    ],
}


def psk_message_sizes() -> dict:
    """Dlugosci komunikatow handshake'u PSK (bez naglowka rekordu), wspolne dla session.py i modelu sieci."""
    a, p = TLS_ASSUMPTIONS, PSK_ASSUMPTIONS
    binders = p["psk_binders_list_len_B"] + p["psk_binder_len_B"] + p["psk_binder_B"]
    psk_ext = (p["psk_ext_header_B"] + p["psk_identities_list_len_B"] + p["psk_identity_len_B"]
               + p["psk_identity_B"] + p["obfuscated_ticket_age_B"] + binders)
    ch = a["handshake_header_B"] + a["client_hello_base_B"] + p["psk_key_exchange_modes_ext_B"] + psk_ext
    sh = a["handshake_header_B"] + a["server_hello_base_B"] + p["server_pre_shared_key_ext_B"]
    return {
        "client_hello_msg_B": ch, "client_hello_truncated_B": ch - binders, "binders_B": binders,
        "pre_shared_key_ext_B": psk_ext, "server_hello_msg_B": sh,
        "encrypted_extensions_msg_B": a["encrypted_extensions_B"],
        "finished_msg_B": a["handshake_header_B"] + a["finished_body_B"],
    }


def psk_handshake_bytes() -> dict:
    """Odpowiednik handshake_bytes() z Hybrydy 1 dla trybu psk_ke."""
    a = TLS_ASSUMPTIONS
    m = psk_message_sizes()
    ch = a["record_header_B"] + m["client_hello_msg_B"]
    sh = a["record_header_B"] + m["server_hello_msg_B"]
    fin = m["finished_msg_B"]
    enc_plain = m["encrypted_extensions_msg_B"] + fin
    server = sh + a["change_cipher_spec_B"] + enc_plain + _records_overhead(enc_plain)
    client2 = a["change_cipher_spec_B"] + fin + _records_overhead(fin)
    total = ch + server + client2
    return {"client_hello_B": ch, "server_flight_B": server, "client_finished_B": client2,
            "total_B": total, "signatures_in_handshake": 0, "public_keys_in_handshake": 0}


def _key(link: str, scen: str, loss_pct: float, size: int, suite: str) -> tuple:
    return link, scen, round(float(loss_pct), 6), int(size), suite


def network_model(cpu_session_us: float, h1: dict) -> dict:
    """TTLB i goodput jak network_model() w Hybrydzie 1; wiersze A2/D1/D2 dolaczone z results.json Hybrydy 1."""
    hb = psk_handshake_bytes()
    tcp = tcp_profile(hb)
    handshakes = [{"suite": "H2", "label": "TLS 1.3 PSK (psk_ke) z kluczem QKD", "scenario": scen, **hb, **tcp,
                   "cpu_handshake_us": cpu_session_us, "cpu_chain_verify_us": 0.0,
                   **{f"P_loss_{int(p * 100)}pct": p_loss(tcp["segments_total"], p) for p in LOSS_RATES},
                   "zrodlo": "model"} for scen in ("I", "II")]
    h1_rows = {}
    h1_hs = []
    if h1.get("available"):
        for r in h1["network_rows"]:
            h1_rows[_key(r["link"], r["scenario"], r["loss_pct"], r["data_B"], r["suite"])] = r
        h1_hs = [dict(h, zrodlo="model (Hybryda 1)") for h in h1["network_handshakes"]]

    rows, tdata_diff = [], []
    for link in LINKS:
        bw, rtt = link["bw_bps"], link["rtt_s"]
        for scen in ("I", "II"):
            h = handshakes[0 if scen == "I" else 1]
            for p in LOSS_RATES:
                for size in DATA_SIZES:
                    t_data = transfer_time_s(size, bw, rtt)
                    wire = h["total_B"] + h["segments_total"] * TCPIP_HDR
                    t_hs = (2 + h["extra_rtt"]) * rtt + wire * 8 / bw \
                        + (h["cpu_handshake_us"] + h["cpu_chain_verify_us"]) / 1e6 \
                        + p_loss(h["segments_total"], p) * max(RTO_MIN_S, 2 * rtt)
                    total = t_hs + t_data
                    ref = {s: h1_rows.get(_key(link["name"], scen, p * 100, size, s)) for s in H1_SUITES}
                    if ref["A2"] is not None:
                        tdata_diff.append(abs(ref["A2"]["t_data_ms"] - t_data * 1e3))

                    def ovh(s):
                        return None if ref[s] is None else 100 * (total * 1e3 - ref[s]["ttlb_ms"]) / ref[s]["ttlb_ms"]
                    rows.append({
                        "link": link["name"], "bandwidth_Mbps": bw / 1e6, "rtt_ms": rtt * 1e3,
                        "scenario": scen, "loss_pct": p * 100, "data_B": size, "suite": "H2",
                        "handshake_B": h["total_B"], "segments": h["segments_total"],
                        "t_handshake_ms": t_hs * 1e3, "t_data_ms": t_data * 1e3, "ttlb_ms": total * 1e3,
                        "goodput_Mbps": size * 8 / total / 1e6,
                        "overhead_vs_A2_pct": ovh("A2"), "overhead_vs_D1_pct": ovh("D1"),
                        "zrodlo": "model",
                    })
                    for s in H1_SUITES:
                        if ref[s] is not None:
                            rows.append({k: ref[s][k] for k in (
                                "link", "bandwidth_Mbps", "rtt_ms", "scenario", "loss_pct", "data_B", "suite",
                                "handshake_B", "segments", "t_handshake_ms", "t_data_ms", "ttlb_ms", "goodput_Mbps",
                                "overhead_vs_A2_pct")} | {"overhead_vs_D1_pct": None, "zrodlo": "model (Hybryda 1)"})
    for h in handshakes:
        log.info("  H2 scen. %-2s handshake %5.0f B  segm. %d  initcwnd %s (+%d RTT)  CPU %.1f us",
                 h["scenario"], h["total_B"], h["segments_total"], "PRZEKROCZONE" if h["exceeds_initcwnd"] else "ok",
                 h["extra_rtt"], h["cpu_handshake_us"])
    for h in h1_hs:
        log.info("  %-2s scen. %-2s handshake %5.0f B  segm. %d  (z results.json Hybrydy 1)",
                 h["suite"], h["scenario"], h["total_B"], h["segments_total"])
    max_diff = max(tdata_diff) if tdata_diff else None
    if max_diff is not None:
        log.info("  kontrola t_data H2 vs H1 (ta sama funkcja transfer_time_s): maks. roznica %.3g ms", max_diff)
    return {"assumptions": TLS_ASSUMPTIONS, "psk_assumptions": PSK_ASSUMPTIONS, "links": list(LINKS),
            "loss_rates": list(LOSS_RATES), "data_sizes_B": list(DATA_SIZES), "psk_message_sizes": psk_message_sizes(),
            "handshakes": handshakes + h1_hs, "rows": rows, "h1_available": bool(h1.get("available")),
            "h1_tdata_max_abs_diff_ms": max_diff, "zrodlo": "model"}
