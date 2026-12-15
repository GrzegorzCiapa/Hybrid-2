"""Narzut sieciowy handshake TLS 1.3: PSK z QKD, psk_dhe_ke (H2-HYB) oraz zestawy A2 i H1-MLKEM.

Rozmiary udzialow KEM i podpisow ML-DSA sa stalymi FIPS 203/204. Rozmiary A2 i lancuchow X.509
sa zmierzonymi wartosciami Hybrydy 1 v2.0.0. Czas CPU wstawiany do TTLB pochodzi z M1.
"""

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
    "server_pre_shared_key_ext_B": 6,
    "notes": [
        "Tryb psk_ke (RFC 8446 4.2.9): zewnetrzny PSK z QKD, bez (EC)DHE, bez Certificate i CertificateVerify.",
        "psk_key_exchange_modes: 2 B typ + 2 B dlugosc + 1 B dlugosc listy + 1 B tryb = 6 B.",
        "pre_shared_key (ClientHello): 4 B naglowek rozszerzenia; identities: 2 B dlugosc listy + 2 B dlugosc "
        "identyfikatora + 36 B key_ID (UUID ASCII z ETSI GS QKD 014) + 4 B obfuscated_ticket_age (0 dla "
        "zewnetrznego PSK); binders: 2 B dlugosc listy + 1 B dlugosc bindera + L B HMAC. "
        "L = 48 dla SHA-384 (domyslnie, TLS_AES_256_GCM_SHA384) i L = 32 dla SHA-256.",
        "pre_shared_key (ServerHello): 2 B typ + 2 B dlugosc + 2 B selected_identity = 6 B.",
        "client_hello_base_B i server_hello_base_B przejete bez zmian z TLS_ASSUMPTIONS Hybrydy 1 (bez udzialu "
        "KEM); w trybie psk_ke rozszerzenia supported_groups/key_share nie sa potrzebne, wiec oszacowanie "
        "jest zachowawcze (gorne).",
        "ChangeCipherSpec, EncryptedExtensions i Finished x2. Cialo Finished ma L B, tak jak binder.",
        "Handshake H2-QKD na laczu: 568 B przy SHA-384 i 520 B przy SHA-256.",
        "Scenariusze I i II sa dla PSK identyczne (brak certyfikatow); oba liczone dla porownania z A2/D1/D2.",
        "Dostep do KME jest w procesie; rzeczywisty interfejs REST ETSI GS QKD 014 po mTLS dodalby opoznienie "
        "sieciowe zapytan do KME (po obu stronach), ktorego tu nie modelujemy.",
    ],
}

HASH_DIGEST_B = {"sha384": 48, "sha256": 32}


def normalize_hash_name(hash_alg: str = "sha384") -> str:
    name = str(hash_alg).lower().replace("-", "").replace("_", "")
    if name not in HASH_DIGEST_B:
        raise ValueError(f"nieobslugiwany skrot: {hash_alg}")
    return name


def psk_message_sizes(hash_alg: str = "sha384") -> dict:
    """PSK handshake message lengths (without the record header), shared by session.py and the network model."""
    name = normalize_hash_name(hash_alg)
    length = HASH_DIGEST_B[name]
    a, p = TLS_ASSUMPTIONS, PSK_ASSUMPTIONS
    binders = p["psk_binders_list_len_B"] + p["psk_binder_len_B"] + length
    psk_ext = (p["psk_ext_header_B"] + p["psk_identities_list_len_B"] + p["psk_identity_len_B"]
               + p["psk_identity_B"] + p["obfuscated_ticket_age_B"] + binders)
    ch = a["handshake_header_B"] + a["client_hello_base_B"] + p["psk_key_exchange_modes_ext_B"] + psk_ext
    sh = a["handshake_header_B"] + a["server_hello_base_B"] + p["server_pre_shared_key_ext_B"]
    return {
        "hash_alg": name, "digest_B": length,
        "client_hello_msg_B": ch, "client_hello_truncated_B": ch - binders, "binders_B": binders,
        "pre_shared_key_ext_B": psk_ext, "server_hello_msg_B": sh,
        "encrypted_extensions_msg_B": a["encrypted_extensions_B"],
        "finished_msg_B": a["handshake_header_B"] + length,
    }


def psk_handshake_bytes(hash_alg: str = "sha384") -> dict:
    """handshake_bytes() equivalent from Hybryda 1 for psk_ke. SHA-384 is 568 B, SHA-256 is 520 B."""
    a = TLS_ASSUMPTIONS
    m = psk_message_sizes(hash_alg)
    ch = a["record_header_B"] + m["client_hello_msg_B"]
    sh = a["record_header_B"] + m["server_hello_msg_B"]
    fin = m["finished_msg_B"]
    enc_plain = m["encrypted_extensions_msg_B"] + fin
    server = sh + a["change_cipher_spec_B"] + enc_plain + _records_overhead(enc_plain)
    client2 = a["change_cipher_spec_B"] + fin + _records_overhead(fin)
    total = ch + server + client2
    return {"hash_alg": m["hash_alg"], "digest_B": m["digest_B"],
            "client_hello_B": ch, "server_flight_B": server, "client_finished_B": client2,
            "total_B": total, "signatures_in_handshake": 0, "public_keys_in_handshake": 0}


# Udzialy KEM: FIPS 203 (length_public_key, length_ciphertext). Podpisy ML-DSA: FIPS 204.
KEM_SHARE_B = {"ML-KEM-768": (1184, 1088), "ML-KEM-1024": (1568, 1568)}
SIG_WIRE_B = {
    "ML-DSA-65": {"signature_B": 3309, "spki_B": 1974, "cert_chain_der_B": 11320},
    "ML-DSA-87": {"signature_B": 4627, "spki_B": 2614, "cert_chain_der_B": 15236},
}
# A2 z pelnego przebiegu Hybrydy 1 v2.0.0 (signature_mean_B, bo DER ECDSA ma zmienna dlugosc).
A2_WIRE = {"client_share_B": 65, "server_share_B": 65, "signature_B": 70.998, "spki_B": 91,
           "cert_chain_der_B": 1078}

HYBRID_PSK_DHE_ASSUMPTIONS = {
    "mode": "psk_dhe_ke",
    "kem_share_B": {k: {"ek_B": v[0], "ct_B": v[1]} for k, v in KEM_SHARE_B.items()},
    "notes": [
        "H2-HYB to psk_dhe_ke: ClientHello niesie key_share (ek ML-KEM) oraz pre_shared_key (key_ID QKD, binder L B).",
        "ServerHello niesie key_share (ct ML-KEM) i selected_identity. Bez sig_alg lot serwera to EE + Finished.",
        "Z sig_alg dochodzi Certificate i CertificateVerify. Scenariusz I: odwolanie RFC 7924 (40 B). "
        "Scenariusz II: lancuch X.509 v3 DER zmierzony w Hybrydzie 1 dla tego samego ML-DSA.",
        "L = 48 B dla SHA-384 i 32 B dla SHA-256. Binder i cialo Finished maja L B, nie stala finished_body_B.",
        "Udzial KEM jest dodawany tak jak w handshake_bytes Hybrydy 1 (surowe ek/ct na client_hello_base / "
        "server_hello_base). Rozszerzenie PSK jest doliczane z PSK_ASSUMPTIONS.",
        "Czas sieciowy TTLB i goodput ma zrodlo model. cpu_handshake_us oraz cpu_chain_verify_us (2x verify w "
        "scenariuszu II) maja zrodlo zmierzone (mediana M1).",
    ],
}


def _psk_client_ext_B(digest_B: int) -> int:
    p = PSK_ASSUMPTIONS
    binders = p["psk_binders_list_len_B"] + p["psk_binder_len_B"] + digest_B
    return (p["psk_ext_header_B"] + p["psk_identities_list_len_B"] + p["psk_identity_len_B"]
            + p["psk_identity_B"] + p["obfuscated_ticket_age_B"] + binders)


def _assemble_handshake(client_share_B: float, server_share_B: float, digest_B: int, *, psk: bool,
                        signature_B: float | None, spki_B: int | None, cert_chain_der_B: int | None,
                        scenario: str) -> dict:
    """Ta sama skladanka lotow co handshake_bytes w Hybrydzie 1, z L zaleznym od hash_alg."""
    if scenario not in ("I", "II"):
        raise ValueError(f"scenariusz {scenario}")
    a = TLS_ASSUMPTIONS
    hs = a["handshake_header_B"]
    ch_body = client_share_B + (_psk_client_ext_B(digest_B) + a_psk_modes() if psk else 0)
    sh_body = server_share_B + (PSK_ASSUMPTIONS["server_pre_shared_key_ext_B"] if psk else 0)
    ch = a["record_header_B"] + hs + a["client_hello_base_B"] + ch_body
    sh = a["record_header_B"] + hs + a["server_hello_base_B"] + sh_body
    fin = hs + digest_B
    if signature_B is None:
        cert, cv, x509_mode = 0, 0, "brak"
        signatures = public_keys = 0
    else:
        cv = hs + a["certificate_verify_framing_B"] + signature_B
        signatures = 1 if scenario == "I" else 3
        if scenario == "I":
            cert, x509_mode, public_keys = a["cached_certificate_ref_B"], "rfc7924_cached_ref", 0
        elif cert_chain_der_B is not None:
            cert = hs + a["certificate_msg_framing_B"] + 2 * a["certificate_entry_framing_B"] + cert_chain_der_B
            x509_mode, public_keys = "real_der_x509v3", 2
        else:
            leaf = a["x509_leaf_tbs_base_B"] + spki_B + a["x509_sigalg_and_der_framing_B"] + signature_B
            inter = a["x509_intermediate_tbs_base_B"] + spki_B + a["x509_sigalg_and_der_framing_B"] + signature_B
            cert = hs + a["certificate_msg_framing_B"] + 2 * a["certificate_entry_framing_B"] + leaf + inter
            x509_mode, public_keys = "analytical_model", 2
    enc_plain = a["encrypted_extensions_B"] + cert + cv + fin
    server = sh + a["change_cipher_spec_B"] + enc_plain + _records_overhead(enc_plain)
    client2 = a["change_cipher_spec_B"] + fin + _records_overhead(fin)
    return {
        "client_hello_B": ch, "server_flight_B": server, "client_finished_B": client2,
        "total_B": ch + server + client2, "cert_payload_B": cert, "x509_mode": x509_mode,
        "signatures_in_handshake": signatures, "public_keys_in_handshake": public_keys,
        "digest_B": digest_B, "scenario": scenario,
    }


def a_psk_modes() -> int:
    return PSK_ASSUMPTIONS["psk_key_exchange_modes_ext_B"]


def hybrid_handshake_bytes(kem_alg: str, sig_alg: str | None = None, hash_alg: str = "sha384",
                           scenario: str = "I") -> dict:
    """Rozmiar handshake psk_dhe_ke. L wynika z hash_alg (48 B SHA-384, 32 B SHA-256)."""
    if kem_alg not in KEM_SHARE_B:
        raise ValueError(f"nieobslugiwany KEM: {kem_alg}")
    name = normalize_hash_name(hash_alg)
    ek, ct = KEM_SHARE_B[kem_alg]
    sig = spki = chain = None
    if sig_alg is not None:
        if sig_alg not in SIG_WIRE_B:
            raise ValueError(f"nieobslugiwany podpis: {sig_alg}")
        wire = SIG_WIRE_B[sig_alg]
        sig, spki, chain = wire["signature_B"], wire["spki_B"], wire["cert_chain_der_B"]
    flight = _assemble_handshake(ek, ct, HASH_DIGEST_B[name], psk=True, signature_B=sig, spki_B=spki,
                                 cert_chain_der_B=chain, scenario=scenario)
    return {"suite_kind": "H2-HYB", "kem_alg": kem_alg, "sig_alg": sig_alg, "hash_alg": name,
            "client_share_B": ek, "server_share_B": ct, "signature_B": sig, "zrodlo_rozmiaru": "model",
            **flight}


def kem_only_handshake_bytes(kem_alg: str, sig_alg: str, hash_alg: str = "sha384", scenario: str = "I") -> dict:
    """H1-MLKEM: sam ML-KEM + ML-DSA, bez PSK. Ta sama skladanka co D1/D2 w Hybrydzie 1."""
    if kem_alg not in KEM_SHARE_B or sig_alg not in SIG_WIRE_B:
        raise ValueError(f"zestaw {kem_alg}+{sig_alg} nie jest H1-MLKEM")
    name = normalize_hash_name(hash_alg)
    ek, ct = KEM_SHARE_B[kem_alg]
    wire = SIG_WIRE_B[sig_alg]
    flight = _assemble_handshake(ek, ct, HASH_DIGEST_B[name], psk=False, signature_B=wire["signature_B"],
                                 spki_B=wire["spki_B"], cert_chain_der_B=wire["cert_chain_der_B"], scenario=scenario)
    return {"suite_kind": "H1-MLKEM", "kem_alg": kem_alg, "sig_alg": sig_alg, "hash_alg": name,
            "client_share_B": ek, "server_share_B": ct, "signature_B": wire["signature_B"],
            "zrodlo_rozmiaru": "model", **flight}


def classical_a2_handshake_bytes(hash_alg: str = "sha384", scenario: str = "I") -> dict:
    """A2: ECDH P-256 + ECDSA P-256. Udzialy i lancuch z pomiaru Hybrydy 1, L z hash_alg."""
    name = normalize_hash_name(hash_alg)
    w = A2_WIRE
    flight = _assemble_handshake(w["client_share_B"], w["server_share_B"], HASH_DIGEST_B[name], psk=False,
                                 signature_B=w["signature_B"], spki_B=w["spki_B"],
                                 cert_chain_der_B=w["cert_chain_der_B"], scenario=scenario)
    return {"suite_kind": "A2", "kem_alg": None, "sig_alg": "ECDSA P-256", "hash_alg": name,
            "client_share_B": w["client_share_B"], "server_share_B": w["server_share_B"],
            "signature_B": w["signature_B"], "zrodlo_rozmiaru": "zmierzone (Hybryda 1 v2.0.0)", **flight}


def _assert_sha384_wire() -> None:
    """Kontrola: SHA-384 odtwarza rozmiary D1/D2/A2 z results.json Hybrydy 1."""
    expect = (
        (classical_a2_handshake_bytes()["total_B"], 705.998),
        (kem_only_handshake_bytes("ML-KEM-768", "ML-DSA-65")["total_B"], 6086),
        (kem_only_handshake_bytes("ML-KEM-1024", "ML-DSA-87")["total_B"], 8268),
        (psk_handshake_bytes("sha384")["total_B"], 568),
    )
    for got, want in expect:
        if abs(got - want) > 1e-6:
            raise RuntimeError(f"rozmiar handshake {got} B != kontrola Hybrydy 1 {want} B")
    plain = hybrid_handshake_bytes("ML-KEM-768")
    other = hybrid_handshake_bytes("ML-KEM-768", scenario="II")
    if plain["total_B"] != other["total_B"]:
        raise RuntimeError("H2-HYB bez certyfikatu: scenariusz I i II musza miec ten sam rozmiar")


def _key(link: str, scen: str, loss_pct: float, size: int, suite: str) -> tuple:
    return link, scen, round(float(loss_pct), 6), int(size), suite


def _cpu(cpu_us: dict, suite: str) -> float:
    if suite not in cpu_us:
        raise KeyError(f"brak mediany M1 dla zestawu {suite}")
    return float(cpu_us[suite])


def network_model(cpu_us: dict, h1: dict, hash_alg: str = "sha384", chain_verify_us: dict | None = None) -> dict:
    """TTLB i goodput dla zestawow M1. Czas sieci jest modelem, cpu_handshake_us i cpu_chain_verify_us sa zmierzone."""
    name = normalize_hash_name(hash_alg)
    if name == "sha384":
        _assert_sha384_wire()
    specs = [
        ("A2", "ECDH P-256 + ECDSA P-256", lambda scen: classical_a2_handshake_bytes(name, scen)),
        ("H1-MLKEM-L3", "ML-KEM-768 + ML-DSA-65",
         lambda scen: kem_only_handshake_bytes("ML-KEM-768", "ML-DSA-65", name, scen)),
        ("H1-MLKEM-L5", "ML-KEM-1024 + ML-DSA-87",
         lambda scen: kem_only_handshake_bytes("ML-KEM-1024", "ML-DSA-87", name, scen)),
        ("H2", "TLS 1.3 PSK (psk_ke) z kluczem QKD", lambda scen: {**psk_handshake_bytes(name), "scenario": scen}),
        ("H2-HYB-L3", "psk_dhe_ke ML-KEM-768", lambda scen: hybrid_handshake_bytes("ML-KEM-768", None, name, scen)),
        ("H2-HYB-L5", "psk_dhe_ke ML-KEM-1024", lambda scen: hybrid_handshake_bytes("ML-KEM-1024", None, name, scen)),
        ("H2-HYB-L3+DSA", "psk_dhe_ke ML-KEM-768 + ML-DSA-65",
         lambda scen: hybrid_handshake_bytes("ML-KEM-768", "ML-DSA-65", name, scen)),
        ("H2-HYB-L5+DSA", "psk_dhe_ke ML-KEM-1024 + ML-DSA-87",
         lambda scen: hybrid_handshake_bytes("ML-KEM-1024", "ML-DSA-87", name, scen)),
    ]
    # Naglowek H2 zostaje pod kluczem "H2" (PSK). Mediana M1 nazywa ten sam pomiar H2-QKD.
    cpu = dict(cpu_us)
    if "H2" not in cpu and "H2-QKD" in cpu:
        cpu["H2"] = cpu["H2-QKD"]
    chain_map = chain_verify_us or {}
    handshakes = []
    by_scen: dict[tuple[str, str], dict] = {}
    for suite, label, build in specs:
        for scen in ("I", "II"):
            hb = build(scen)
            tcp = tcp_profile(hb)
            sig_alg = hb.get("sig_alg")
            if scen == "II" and sig_alg is not None:
                if chain_verify_us is not None and sig_alg not in chain_map:
                    raise KeyError(f"brak czasu 2x verify dla algorytmu podpisu {sig_alg}")
                chain_us = float(chain_map.get(sig_alg, 0.0))
            else:
                chain_us = 0.0
            row = {"suite": suite, "variant": "H2-QKD" if suite == "H2" else suite, "label": label,
                   "scenario": scen, "hash_alg": name, **{k: hb[k] for k in hb if k != "scenario"}, **tcp,
                   "cpu_handshake_us": _cpu(cpu, suite), "cpu_zrodlo": "zmierzone", "cpu_chain_verify_us": chain_us,
                   **{f"P_loss_{int(p * 100)}pct": p_loss(tcp["segments_total"], p) for p in LOSS_RATES},
                   "zrodlo": "model"}
            handshakes.append(row)
            by_scen[(suite, scen)] = row
            log.info("  %-14s scen. %-2s handshake %8.3f B  segm. %d  extra_rtt %d  CPU %.1f + lancuch %.1f us [%s]",
                     suite, scen, row["total_B"], row["segments_total"], row["extra_rtt"],
                     row["cpu_handshake_us"], row["cpu_chain_verify_us"], row["cpu_zrodlo"])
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
            for p in LOSS_RATES:
                for size in DATA_SIZES:
                    t_data = transfer_time_s(size, bw, rtt)
                    cell = []
                    for suite, _, _ in specs:
                        h = by_scen[(suite, scen)]
                        wire = h["total_B"] + h["segments_total"] * TCPIP_HDR
                        t_hs = (2 + h["extra_rtt"]) * rtt + wire * 8 / bw \
                            + (h["cpu_handshake_us"] + h["cpu_chain_verify_us"]) / 1e6 \
                            + p_loss(h["segments_total"], p) * max(RTO_MIN_S, 2 * rtt)
                        total = t_hs + t_data
                        cell.append({
                            "link": link["name"], "bandwidth_Mbps": bw / 1e6, "rtt_ms": rtt * 1e3,
                            "scenario": scen, "loss_pct": p * 100, "data_B": size, "suite": suite,
                            "variant": h["variant"], "handshake_B": h["total_B"], "segments": h["segments_total"],
                            "extra_rtt": h["extra_rtt"], "t_handshake_ms": t_hs * 1e3, "t_data_ms": t_data * 1e3,
                            "ttlb_ms": total * 1e3, "goodput_Mbps": size * 8 / total / 1e6,
                            "cpu_handshake_us": h["cpu_handshake_us"],
                            "cpu_chain_verify_us": h["cpu_chain_verify_us"],
                            "cpu_zrodlo": "zmierzone", "zrodlo": "model",
                        })
                    a2_ttlb = next(r["ttlb_ms"] for r in cell if r["suite"] == "A2")
                    for row in cell:
                        row["overhead_vs_A2_pct"] = 100.0 * (row["ttlb_ms"] - a2_ttlb) / a2_ttlb
                    rows.extend(cell)
                    ref_a2 = h1_rows.get(_key(link["name"], scen, p * 100, size, "A2"))
                    if ref_a2 is not None:
                        tdata_diff.append(abs(ref_a2["t_data_ms"] - t_data * 1e3))
                    for s in H1_SUITES:
                        ref = h1_rows.get(_key(link["name"], scen, p * 100, size, s))
                        if ref is not None:
                            rows.append({k: ref[k] for k in (
                                "link", "bandwidth_Mbps", "rtt_ms", "scenario", "loss_pct", "data_B", "suite",
                                "handshake_B", "segments", "t_handshake_ms", "t_data_ms", "ttlb_ms", "goodput_Mbps",
                                "overhead_vs_A2_pct")} | {"extra_rtt": None, "overhead_vs_D1_pct": None,
                                                         "variant": s, "cpu_zrodlo": "zmierzone (Hybryda 1)",
                                                         "zrodlo": "model (Hybryda 1)"})
    max_diff = max(tdata_diff) if tdata_diff else None
    if max_diff is not None:
        log.info("  kontrola t_data vs H1 (ta sama funkcja transfer_time_s): maks. roznica %.3g ms", max_diff)
    return {"assumptions": TLS_ASSUMPTIONS, "psk_assumptions": PSK_ASSUMPTIONS,
            "hybrid_psk_dhe_assumptions": HYBRID_PSK_DHE_ASSUMPTIONS, "links": list(LINKS),
            "loss_rates": list(LOSS_RATES), "data_sizes_B": list(DATA_SIZES), "hash_alg": name,
            "psk_message_sizes": psk_message_sizes(name),
            "psk_handshake_B": {alg: psk_handshake_bytes(alg)["total_B"] for alg in ("sha384", "sha256")},
            "handshakes": handshakes + h1_hs, "rows": rows, "h1_available": bool(h1.get("available")),
            "h1_tdata_max_abs_diff_ms": max_diff, "zrodlo": "model"}
