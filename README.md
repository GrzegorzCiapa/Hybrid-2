# Hybryda 2 v2: QKD (Clavis II) + ML-KEM (Odra 5) + AES-256-GCM

**[Polski](#polski) | [English](#english)**

---

<a name="polski"></a>

# Wersja polska

Symulacja i pomiary hybrydowej architektury zabezpieczeń łączności krytycznej. **Hybryda 2 v2** zestawia w jednym przebiegu klasyczny `A2`, postkwantowy `H1-MLKEM` oraz dwa warianty z kluczem QKD: sam `H2-QKD` i zintegrowany `H2-HYB` (QKD + ML-KEM, opcjonalnie ML-DSA). Klucz QKD pochodzi z rzeczywistej sesji ID Quantique Clavis II (BB84, światłowód 6,631 km). Entropia ML-KEM i ML-DSA pochodzi z puli EQRNG komputera kwantowego IQM Odra 5 (`B_5q`). Szyfrowanie rekordów to AES-256-GCM.

Pytanie pracy: dla jakich rozmiarów transferu i parametrów łącza decyduje koszt uzgadniania klucza i sieci, a dla jakich dostępność materiału kluczowego i odstępy między dostawami Clavisa.

Pomiary wydajności wykonano na tym samym laptopie co Hybryda 1, z procesem przypiętym do rdzenia wydajnościowego. Liczby poniżej pochodzą z pełnego przebiegu `python run_hybrid2.py` zapisanego w `hybrid2_results/headline.json` (N = 1000, rozgrzewka 50, strumień 256 MiB, 5 powtórzeń (`--reps 5`), 4 000 000 impulsów Monte Carlo, SHA-384, oba KEM). M2 i M4 zmierzono ponownie 18.12.2026 po rozdzieleniu kluczy i IV między seriami (`pomiar_m2_m4.py`, wszystkie próby w `hybrid2_results/proby_m2_m4.json`, opis w `ZMIANY_SMARTGRID.md`).

## Najważniejsze wyniki

| Wielkość | Wynik | Pochodzenie |
|---|---|---|
| Nawiązanie `H2-QKD` (mediana czasu próby, 1 rdzeń) | **158,60 µs** | zmierzone |
| Nawiązanie `H2-HYB-L3` (mediana czasu próby) | **330,25 µs** | zmierzone |
| A2 / D1 / D2 z Hybrydy 1 wobec `H2-QKD` | **2,41× / 3,45× / 4,35×** wolniej | zmierzone (Hybryda 1) |
| Wymiana klucza QKD z bufora KMS (obie strony) | **44,2 µs** | zmierzone |
| AES-256-GCM bez rotacji / klucz QKD co 64 MiB | **49,57 / 48,20 Gb/s** (spadek 2,78%) | zmierzone |
| AES-256-GCM, klucz QKD co 16 MiB / 1 MiB / 256 KiB | **47,48 / 38,26 / 23,43 Gb/s** | zmierzone |
| AES-256-GCM, QKD + ML-KEM-768 co 64 MiB / 1 MiB | **46,86 / 20,79 Gb/s** | zmierzone |
| AES-256-GCM bez rotacji w Hybrydzie 1 (ten sam laptop) | **49,16 Gb/s** | zmierzone (Hybryda 1) |
| OTP na puli QKD 131 264 B | **22,98 Gb/s** | zmierzone |
| Start sesji `H2-QKD` / `H2-HYB-L3` (scenariusz I) | **568 B / 2 840 B** | model |
| Goodput 100 MiB, 1 Gb/s, RTT 2 ms: `H2-QKD` / `A2` / `H2-HYB-L3` | **958,21 / 957,93 / 958,00 Mb/s** | model |
| `R_max` przy SKR urządzenia, wymiana co 64 MiB / 1 GiB | **0,887 / 14,20 Gb/s** | model |
| SKR urządzenia / SKR efektywny | **423,11 / 450,68 bit/s** | zmierzone |
| Zapas początkowy i saldo, 10 Gb/s, 1 GiB, 100% / 50% | **1009 / +3056** oraz **2061 / −1457** porcji | model |
| Odra 5 `B_5q`, czas rzeczywisty / pokrycie 894,07 bit/s | **1 505,82 bit/s / 1,684×** | zmierzone / model |
| `NonceAuditLog.duplicates` | **0** | weryfikacja |
| Podsłuch wykrywany w jednym cyklu z P = 0,99 | **f = 0,0164** | model |
| Koniec skalibrowanego SKR | QBER **4,931%** (f = 0,141) | model |
| Praca na zapasie po ataku (10 Gb/s, 1 GiB) | **112,3 min** | symulacja |

**Wniosek (`regime_summary`).** Przy `H2-HYB-L3` na łączu 1 Gb/s (RTT 2 ms) udział handshake w TTLB wynosi 68,4% dla 1 KiB i 0,5% dla 100 MiB: krótki transfer rozstrzyga zestaw i RTT, a około 100 MiB czas przesyłu danych. Przy 10 Gb/s i rotacji co 1 GiB zapotrzebowanie QKD to 298,02 bit/s wobec SKR efektywnego 450,68 bit/s (100%, gardło BRAK) i 225,34 bit/s (50%, gardło QKD). Średnia 100% nadąża, ale przerwy między dostawami schodzą saldem do −1 009 porcji w t = 1 188 s; przy 50% koniec sesji to −1 457. ML-KEM (894,07 bit/s) pokrywa Odra 5 `B_5q` w czasie rzeczywistym (1 505,82 bit/s, 1,684×).

## Architektura

```
 Clavis II (BB84, 6,631 km)          Odra 5, pula EQRNG B_5q (216 384 B)
        │  4102 × 256 bit                      │  ML-KEM / ML-DSA
        ▼                                      ▼
 KME-A ◄── QKDLink ──► KME-B            EQRNGPool (fail-closed, liboqs RNG)
 get_key / get_key_with_key_ids         OQS_randombytes_custom_algorithm
        │                                      │
        └──────────────┬───────────────────────┘
                       ▼
 A2            ECDH P-256 + ECDSA P-256
 H1-MLKEM-L3   ML-KEM-768 + ML-DSA-65
 H1-MLKEM-L5   ML-KEM-1024 + ML-DSA-87
 H2-QKD        TLS 1.3 psk_ke, PSK = klucz QKD, HKDF-SHA-384
 H2-HYB-L3/L5  TLS 1.3 psk_dhe_ke: PSK QKD + ML-KEM-768/1024
               opcjonalnie ML-DSA-65/87 (CertificateVerify)
                       │
                       ▼
 Rotacja epoki (to nie jest TLS 1.3 KeyUpdate)
   IKM = SS_QKD || SS_MLKEM, potem HKDF-Extract
   combiner wg ETSI TS 104 146 §7.1.2 i NIST SP 800-227 §4.6.3
   etykieta H2-HYB-REKEY-v1, potwierdzenie KeyConfirm, chain secret
                       │
                       ▼
 AES-256-GCM, rekordy 16 KiB, nonce = IV ⊕ seq
   FAIL_CLOSED: brak świeżego klucza QKD zatrzymuje epokę
   FALLBACK_PQC: etykieta H2-PQC-FALLBACK-v1, samo SS_MLKEM, bez key_ID
   utrata synchronizacji key_ID: pominięcie nieznanego identyfikatora i ponowienie
```

Domyślny skrót harmonogramu to SHA-384 (`TLS_AES_256_GCM_SHA384`, L = 48 B), także dla `A2`. ECDSA P-256 podpisuje SHA-256. `H2-QKD` na drucie ma 568 B (SHA-384) albo 520 B (SHA-256). Wiadomości są modelem kosztu inspirowanym RFC 8446: właściwa kolejność i transkrypt, bez walidacji łańcucha X.509.

## Dane wejściowe (`Data/`)

| Plik | Zawartość |
|---|---|
| `klucz_qkd_1M.bin` | 131 264 B = 4102 klucze po 32 B. SHA-256: `66256bfa57ea35631d6d928bf5219374ea43a21914d2ac32553064777d29d8d1` (sprawdzana przy każdym uruchomieniu). |
| `klucz_qkd_1M_ids.txt` | 4102 identyfikatorów KeyID. Wiersz *i* odpowiada kluczowi *i*. |
| `rawlogs_20261204_klucz` | Telemetria stacji Boba. Sesja z 8 cyklami (2026-12-04, 5127 s). |
| `pool_5q.bin` | Pula EQRNG Odry 5, kampania `B_5q`, 216 384 B. SHA-256: `68d69eba8779f154f19d03fac05ca8173ca148ecc144fec83cb09d9267499f01`. |
| `pool_5q_manifest.json`, `eqrng_5q_analysis.json` | Geometria 3 × 2254 bloków SHA-256 i prędkości kampanii. |

Dane QKD pochodzą z repozytorium [QKD-BB84-ID-Quantique-Clavis-II-](https://github.com/GrzegorzCiapa/QKD-BB84-ID-Quantique-Clavis-II-). Plik klucza zawiera tylko klucze zarezerwowane po stronie Boba. W symulacji obie strony używają tej samej kopii. Klucze Clavisa i pula Odry są w tym badaniu jawnymi danymi testowymi.

## Pliki w repozytorium

```
├── README.md
├── run_hybrid2.py
├── .gitignore
├── .vscode/
├── Data/
├── hybrid2/
└── hybrid2_results/
```

| Plik | Opis |
|---|---|
| `run_hybrid2.py` | argumenty CLI, kolejność etapów, logowanie |
| `hybrid2/__init__.py` | wersja pakietu 1.0.0 |
| `hybrid2/h1_common.py` | `perf_counter_ns`, harmonogram HKDF, rekordy, model TCP, wyciszenie logu w oknie pomiaru |
| `hybrid2/clavis_log.py` | parser telemetrii, statystyki 8 cykli, ślad dostaw |
| `hybrid2/qkd_kms.py` | KME w stylu ETSI GS QKD 014, fail-closed, pula OTP |
| `hybrid2/pqc_kem.py` | ML-KEM, ML-DSA, A2, pula EQRNG i hak RNG liboqs |
| `hybrid2/session.py` | `A2`, `H1-MLKEM`, `H2-QKD`, `H2-HYB`, rotacja epok, `FAIL_CLOSED` / `FALLBACK_PQC` |
| `hybrid2/verification.py` | 27 testów przed pomiarami |
| `hybrid2/benchmarks.py` | M1–M4 |
| `hybrid2/network_model.py` | TTLB i goodput |
| `hybrid2/key_budget.py` | dźwignia QKD i bilans zintegrowany R × V |
| `hybrid2/eve_sim.py` | QBER, SKR, Monte Carlo |
| `hybrid2/kms_dynamics.py` | bufor KMS i zapas początkowy |
| `hybrid2/reporting.py` | JSON, 16 CSV, 8 tabel LaTeX, 6 PNG, `headline.json` |
| `hybrid2_results/` | wyniki pełnego przebiegu |

## Jak to działa

1. **Kontrola danych.** SHA-256 i rozmiar pliku klucza oraz spójność KeyID. Pula `pool_5q.bin` musi istnieć.
2. **Parser Clavis II.** Osiem cykli, QBER ważony 1,5155%, SKR urządzenia 423,11 bit/s, SKR efektywny 450,68 bit/s, sesja 5127 s.
3. **Testy** (`verification.py`). 27 testów przed benchmarkami, w tym handshake hybrydowy, flip jednego bitu, `NonceAuditLog.duplicates = 0`, polityki `FAIL_CLOSED` i `FALLBACK_PQC`, resynchronizacja `key_ID` oraz zapas 1009 / 2061. Niezaliczony test przerywa program. **Wynik tego przebiegu: 27/27.**
4. **Pomiary** (`benchmarks.py`). Rdzeń P, GC wyłączony w oknie `perf_counter_ns`, poziom pliku `run.log` podniesiony do `WARNING` tylko na czas stopera. Resety buforów przed stoperem zostają w logu. N = 1000, rozgrzewka 50.
   - **M1:** osiem wariantów handshake (`A2` ze wstępnie wygenerowanym kluczem długoterminowym ECDSA P-256 symetrycznie do ML-DSA, `H1-MLKEM-L3/L5`, `H2-QKD`, `H2-HYB-L3/L5` bez ML-DSA i z ML-DSA), pięć rotacji oraz koszt podwójnej weryfikacji podpisu (`2 × verify` dla `ECDSA P-256`, `ML-DSA-65`, `ML-DSA-87`) do scenariusza II. Mediana, p95, p99, p99,9 i max biorą się z rozkładu całkowitego czasu pojedynczej próby (`total_ns`), nie z sumy median faz.
   - **M2:** strumień 256 MiB, rekordy 16 KiB, mediana z 5 powtórzeń. Okresy: brak, 64 MiB, 16 MiB, 1 MiB, 256 KiB. Źródła klucza: sam QKD, sam ML-KEM-768 oraz QKD + ML-KEM-768/1024.
   - **M3:** OTP i AES na równych buforach 131 264 B (QKD) i 216 384 B (Odra 5). Jeden klucz AES na cały pomiar, `seq` nie wraca do zera.
   - **M4:** ramka 160 B, limit 3 ms, 1000 ramek/s. Sześć wariantów, w tym sesja `H2-HYB` i nowy klucz QKD + ML-KEM-768 na ramkę (czas życia zapasu wyznaczany jako minimum z aktywnych pul QKD i EQRNG: 2,25 s wobec 4,10 s QKD).
5. **Model sieci.** Te same łącza i funkcja czasu transferu co w Hybrydzie 1. Osiem lokalnych zestawów. Czas CPU to zmierzona mediana M1 (w scenariuszu II z certyfikatem 3 podpisy na łączu oraz doliczony zmierzony czas weryfikacji 2 certyfikatów `cpu_chain_verify_us`: 125,2 µs dla `ECDSA P-256`, 156,6 µs dla `ML-DSA-65`, 245,6 µs dla `ML-DSA-87`), czas sieci jest modelem.
6. **Budżet.** Dźwignia `V / 32 B`, `R_max = SKR · 8V / 256` oraz siatka zintegrowana: 32 B QKD + 96 B ML-KEM na epokę, jeden kierunek, bez kosztu podpisu. Podaż QKD to SKR efektywny (100% i 50%). Podaż EQRNG to czas rzeczywisty kampanii `B_5q`.
7. **Ewa.** `Q(f) = Q0 + (1 − 2Q0) · f / 4`, Monte Carlo 4 000 000 impulsów na punkt (seed 2026), próg `Q0 + 3σ`.
8. **Bufor KMS.** Krok 1 s, horyzont 6 h, atak w 2 h, zapas startowy 4102 kluczy QKD (oraz rzeczywista pula `pool_5q.bin` = 216 384 B = 2 254 epoki po 96 B dla bufora EQRNG w scenariuszach `H2-HYB`) oraz osobna krzywa zapasu początkowego dla sesji 5127 s (10 Gb/s, 1 GiB).
9. **Raport.** `results.json` (z pełną metryczką `environment`, w tym wersją `liboqs 0.16.0` / `liboqs-python 0.16.0.2`), 16 CSV (`control_checks.csv`: **69/69 OK**), `tables_latex.tex`, 6 PNG, `headline.json`. Każda liczba ma pochodzenie: `zmierzone`, `model`, `symulacja` albo `weryfikacja`.

## Wymagania i uruchomienie

- Python 3.14, `cryptography`, `numpy`, `scipy`, `matplotlib`, `liboqs` (pakiet `liboqs-python`; ML-KEM i ML-DSA)
- Windows 11, Intel Core Ultra 5 335, proces przypięty do rdzenia P
- dokładne wersje bibliotek z przebiegu są w `hybrid2_results/results.json` (`environment`)

```bash
pip install cryptography numpy scipy matplotlib liboqs-python

python run_hybrid2.py --quick --out hybrid2_results_quick
python run_hybrid2.py
python run_hybrid2.py --report-only --out hybrid2_results
```

| Flaga | Domyślnie | Znaczenie |
|---|---|---|
| `--data-dir` | `Data` | katalog danych Clavis II i puli Odry |
| `--h1-results` | `../Hybryda 1/hybrid1_results/results.json` | wyniki Hybrydy 1 do porównań |
| `--out` | `hybrid2_results` | katalog wyników |
| `--n`, `--warmup` | 1000, 50 | iteracje pomiarowe i rozgrzewkowe |
| `--dataplane-mb`, `--reps` | 256, 5 | strumień w MiB (1024² B) i liczba powtórzeń M2 |
| `--seed` | 2026 | ziarno symulacji |
| `--mc-pulses` | 4 000 000 | impulsy Monte Carlo na punkt |
| `--horizon-h`, `--attack-h` | 6, 2 | horyzont bufora i chwila ataku |
| `--hash` | `sha384` | skrót harmonogramu TLS: `sha384` albo `sha256` |
| `--kem` | `both` | `ML-KEM-768`, `ML-KEM-1024` albo `both` w rotacji M2 |
| `--eqrng-pool` | `Data/pool_5q.bin` | pula EQRNG Odry 5 (216 384 B) |
| `--quick` | – | N = 30, 128 MiB, 1 powtórzenie, 400 000 impulsów |
| `--no-pin` | – | bez przypinania do rdzenia P |
| `--only` | – | tylko wybrane benchmarki, np. `m2,m4`, reszta z `results.json` |
| `--report-only` | – | odtworzenie CSV, LaTeX i PNG z istniejącego `results.json` |

Rozmiary danych są binarne (`KiB`, `MiB`, `GiB`, `TiB`). Przepływności są dziesiętne (`Mb/s`, `Gb/s`, `bit/s`).

## Wyniki

### Sesja i sieć

| Parametr | Wartość | Pochodzenie |
|---|---|---|
| Mediana `H2-QKD` | 158,60 µs | zmierzone |
| Mediana `H2-HYB-L3` | 330,25 µs | zmierzone |
| Mediana `A2` (lokalny przebieg) | 414,8 µs | zmierzone |
| A2 / D1 / D2 (Hybryda 1) / mediana `H2-QKD` | 2,41× / 3,45× / 4,35× | zmierzone (Hybryda 1) |
| Rozmiar startu `H2-QKD` / `A2` / `H2-HYB-L3` (scenariusz I) | 568 B / 706 B / 2 840 B | model |
| Goodput 100 MiB, 1 Gb/s, RTT 2 ms (`H2-QKD` / `A2` / `H2-HYB-L3`) | 958,21 / 957,93 / 958,00 Mb/s | model |
| Narzut TTLB wobec A2, 100 MiB | −0,029% (`H2-QKD`), −0,008% (`H2-HYB-L3`) | model |

Wykres `fig5` pokazuje wszystkie osiem wariantów zmierzonych w tym przebiegu. Wysokość słupka to mediana całkowitego czasu pojedynczej próby, wąs to p95.

![Nawiązanie sesji](hybrid2_results/fig5_h2_sesja_cpu.png)

### Warstwa danych (256 MiB, rekordy 16 KiB, mediana z 5 powtórzeń)

| Okres | QKD | ML-KEM-768 | QKD + ML-KEM-768 |
|---|---|---|---|
| brak rotacji | 49,57 Gb/s | – | – |
| co 64 MiB | 48,20 Gb/s (spadek 2,78%) | 46,73 Gb/s | 46,86 Gb/s |
| co 16 MiB | 47,48 Gb/s | 44,19 Gb/s | 44,16 Gb/s |
| co 1 MiB | 38,26 Gb/s (spadek 22,83%) | 21,68 Gb/s | 20,79 Gb/s |
| co 256 KiB | 23,43 Gb/s | 8,17 Gb/s | 7,87 Gb/s |

AES bez rotacji w Hybrydzie 1 na tym laptopie: 49,16 Gb/s. OTP na puli QKD: 22,98 Gb/s. Pojedyncza wymiana z KMS: 44,2 µs.

W ochronie ramki Smart Grid 160 B (IEC 61850, limit 3 ms) szyfrowanie kluczem sesji `H2-HYB` mieści się w limicie nawet w maksimum (`36,1 µs` tx, `69,9 µs` tx+rx). Nowy klucz PQC na każdą ramkę w tym przebiegu też mieści się w 3 ms (`max = 829,8 µs` dla `ML-KEM-768` i `1 572,9 µs` dla `QKD + ML-KEM-768`), ale maksimum zależy od obciążenia systemu: we wcześniejszym przebiegu wyniosło `5 991,8 µs` i `20 028,3 µs`. Ciągłą pracę wyklucza czas życia puli EQRNG `2,25 s`.

![Warstwa danych i Smart Grid](hybrid2_results/fig1_h2_dataplane_smartgrid.png)

### Budżet QKD i materiał zintegrowany

| V | KLR | `R_max` przy SKR urządzenia 423,11 bit/s |
|---|---|---|
| 64 MiB | 2 097 152 : 1 | 0,887 Gb/s |
| 1 GiB | 33 554 432 : 1 | 14,20 Gb/s |

Minimalny odstęp wymian przy SKR urządzenia: 0,605 s. Wolumen 4102 kluczy przy wymianie co 1 GiB: 4 404 488 962 048 B.

Dla 10 Gb/s i 1 GiB zapas początkowy QKD (bez przenoszenia braku między dostawami, z resztą bitów między cyklami) wynosi 1009 porcji przy 100% materiału i 2061 przy 50%. Saldo na końcu sesji 5127 s: +3056 i −1457. Odra 5 `B_5q` w czasie rzeczywistym daje 1 505,82 bit/s, czyli 1,684× zapotrzebowania ML-KEM 894,07 bit/s.

![Zapas początkowy i podaż](hybrid2_results/fig6_h2_zapas_poczatkowy.png)

![Dźwignia klucza](hybrid2_results/fig4_h2_dzwignia_nadazanie.png)

### Podsłuch

| Wielkość | Wartość |
|---|---|
| Q0 (średnia ważona) | 1,5155% |
| Próg `Q0 + 3σ` | 1,739% |
| `f` wykrywane w jednym cyklu z P = 0,99 | 0,0164 |
| Średni odstęp między cyklami (maks. czasu wykrycia nie ustalono) | 11,1 min |
| Koniec skalibrowanego SKR | QBER 4,931% (f = 0,141) |
| Koniec SKR Shora–Preskilla | f = 0,391 |

![Podsłuch Ewy](hybrid2_results/fig2_h2_ewa.png)

### Bufor KMS (atak w 2 h, obciążenie 100%)

| Łącze, V | Wyczerpanie |
|---|---|
| 1 Gb/s, 1 GiB | brak w horyzoncie 6 h |
| 10 Gb/s, 1 GiB | 112,3 min po ataku |
| 1 Gb/s, 64 MiB | 25,2 min po ataku |
| 10 Gb/s, 64 MiB | przed atakiem (0,061 h od startu) |

![Bufor KMS](hybrid2_results/fig3_h2_bufor_kms.png)

## Pliki wynikowe (`hybrid2_results/`)

16 CSV, 8 tabel LaTeX, 6 wykresów PNG, `results.json`, `headline.json` i `run.log`.

| Plik | Zawartość |
|---|---|
| `results.json` | komplet wyników, w tym `assumptions` i sześć zastrzeżeń |
| `headline.json` | metryki z jednostką i pochodzeniem, `regime_summary`, resety, zastrzeżenia |
| `verification.csv` | 27 testów |
| `control_checks.csv` | porównanie z wartościami kontrolnymi sekcji 5 (69/69 OK) |
| `clavis_session_cycles.csv` | 8 cykli destylacji |
| `benchmark_cpu_session.csv` | 8 handshake’ów i 5 rotacji, percentyle z `total_ns` |
| `benchmark_dataplane_rekeying.csv` | M2, w tym `qkd_key_B_used` i `eqrng_B_used` |
| `benchmark_otp.csv` | OTP i AES na 131 264 B i 216 384 B |
| `benchmark_smart_grid.csv` | 6 wariantów, `max_us`, `meets_limit_max` |
| `network_goodput_ttlb.csv` | 8 lokalnych zestawów, pole `zrodlo` |
| `key_budget_qkd.csv`, `key_sustainability_grid.csv` | dźwignia QKD i siatka nadążania |
| `integrated_resource_budget.csv` | siatka R × V, CPU, Odra 5, Clavis, SHA-256 |
| `kms_initial_stock.csv` | 8 dostaw przy 100% i 50% oraz wariant bez reszt |
| `kms_scenarios.csv`, `kms_buffer_timeline.csv` | scenariusze bufora, w tym `FALLBACK_PQC` |
| `eve_qber_skr.csv`, `eve_mc.csv` | model Ewy i Monte Carlo |
| `tables_latex.tex` | `tab:h2_clavis`, `tab:h2_sesja`, `tab:h2_dataplane`, `tab:h2_budzet`, `tab:h2_nadazanie`, `tab:h2_ewa`, `tab:h2_smartgrid`, `tab:h2_zapas_bilans` |
| `fig1_h2_dataplane_smartgrid.png` | warstwa danych i Smart Grid |
| `fig2_h2_ewa.png` | QBER, SKR i wykrywalność; linia SKR efektywnego |
| `fig3_h2_bufor_kms.png` | bufor KMS i przebieg `FALLBACK_PQC` |
| `fig4_h2_dzwignia_nadazanie.png` | dźwignia i `R_max` |
| `fig5_h2_sesja_cpu.png` | mediana i p95 całkowitego czasu pojedynczej próby |
| `fig6_h2_zapas_poczatkowy.png` | saldo porcji QKD oraz zapotrzebowanie i podaż |
| `run.log` | log przebiegu; `DEBUG` w oknie stopera jest wyłączone |

## Zastrzeżenia metodyczne

1. Bilans 10 Gb/s / 1 GiB (298,02 i 894,07 bit/s) dotyczy modelu jednego kierunku bez kosztu podpisu (pełna sesja z ML-DSA lub łącze dwukierunkowe wymaga większego poboru).
2. Zapas początkowy (1009 / 2061) zakłada dostępność materiału z chwilą destylacji (dziennik Clavisa nie rejestruje czasu udostępnienia w KMS).
3. `session.py` to model kosztu operacji inspirowany TLS 1.3 (RFC 8446) z uproszczonym zapisem komunikatów i bez walidacji łańcucha certyfikatów X.509; rotacja epok nie jest standardowym KeyUpdate TLS 1.3.
4. Pomiar Smart Grid bada wyłącznie koszt lokalny (całą drogę ramki w sieci należy zbadać osobno).
5. Kolejność czasów CPU (na przykład A2 wobec H1 i H2-HYB) zależy od środowiska uruchomieniowego (system operacyjny, kompilacja bibliotek).
6. Zapisane klucze z Clavisa II i pule z Odry 5 są w tym badaniu traktowane wyłącznie jako jawne dane testowe.

Do tego dochodzą ograniczenia modelu zapisane w `assumptions`: kopia klucza tylko ze strony Boba, KME w jednym procesie bez mTLS, wyłącznie atak przechwyć-i-wyślij, kalibracja SKR na ośmiu cyklach o QBER 1,4–1,6% oraz sieć liczona analitycznie ze zmierzonym CPU.

## Powiązane repozytorium

- [QKD-BB84-ID-Quantique-Clavis-II-](https://github.com/GrzegorzCiapa/QKD-BB84-ID-Quantique-Clavis-II-): pomiar QKD BB84 na Clavis II i analiza klucza

Autor: Grzegorz Ciapa, 2026.

---

<a name="english"></a>

# English version

Simulation and measurements of a hybrid security architecture for critical communications. **Hybrid 2 v2** measures, in one run, classical `A2`, post-quantum `H1-MLKEM`, QKD-only `H2-QKD`, and integrated `H2-HYB` (QKD + ML-KEM, with optional ML-DSA). The QKD key comes from a real ID Quantique Clavis II session (BB84, 6.631 km fibre). ML-KEM and ML-DSA entropy comes from the EQRNG pool of the IQM Odra 5 quantum computer (`B_5q`). Records are encrypted with AES-256-GCM.

The thesis question is for which transfer sizes and link parameters the handshake and network cost dominate, and for which key-material availability and the gaps between Clavis deliveries dominate.

Performance was measured on the same laptop as Hybrid 1, with the process pinned to a performance core. The figures below are the full `python run_hybrid2.py` run recorded in `hybrid2_results/headline.json` (N = 1000, warm-up 50, 256 MiB stream, 5 repetitions (`--reps 5`), 4,000,000 Monte Carlo pulses, SHA-384, both KEMs). M2 and M4 were re-measured on 18 December 2026 after separating keys and IVs between series (`pomiar_m2_m4.py`, all attempts in `hybrid2_results/proby_m2_m4.json`, details in `ZMIANY_SMARTGRID.md`).

## Key results

| Quantity | Result | Source |
|---|---|---|
| `H2-QKD` setup (median trial time, 1 core) | **158.60 µs** | measured |
| `H2-HYB-L3` setup (median trial time) | **330.25 µs** | measured |
| Hybrid 1 A2 / D1 / D2 versus `H2-QKD` | **2.41× / 3.45× / 4.35×** slower | measured (Hybrid 1) |
| QKD rekey from the KMS buffer (both sides) | **44.2 µs** | measured |
| AES-256-GCM, no rotation / QKD key every 64 MiB | **49.57 / 48.20 Gb/s** (2.78% drop) | measured |
| AES-256-GCM, QKD key every 16 MiB / 1 MiB / 256 KiB | **47.48 / 38.26 / 23.43 Gb/s** | measured |
| AES-256-GCM, QKD + ML-KEM-768 every 64 MiB / 1 MiB | **46.86 / 20.79 Gb/s** | measured |
| AES-256-GCM without rotation in Hybrid 1 (same laptop) | **49.16 Gb/s** | measured (Hybrid 1) |
| OTP on the 131,264 B QKD pool | **22.98 Gb/s** | measured |
| Session start `H2-QKD` / `H2-HYB-L3` (scenario I) | **568 B / 2,840 B** | model |
| Goodput, 100 MiB, 1 Gb/s, RTT 2 ms: `H2-QKD` / `A2` / `H2-HYB-L3` | **958.21 / 957.93 / 958.00 Mb/s** | model |
| `R_max` at device SKR, rekey every 64 MiB / 1 GiB | **0.887 / 14.20 Gb/s** | model |
| Device SKR / effective SKR | **423.11 / 450.68 bit/s** | measured |
| Initial stock and end balance, 10 Gb/s, 1 GiB, 100% / 50% | **1009 / +3056** and **2061 / −1457** portions | model |
| Odra 5 `B_5q` wall-clock / coverage of 894.07 bit/s | **1,505.82 bit/s / 1.684×** | measured / model |
| `NonceAuditLog.duplicates` | **0** | verification |
| Eavesdropping detected in one cycle with P = 0.99 | **f = 0.0164** | model |
| Calibrated SKR reaches zero | QBER **4.931%** (f = 0.141) | model |
| Operation on the reserve after the attack (10 Gb/s, 1 GiB) | **112.3 min** | simulation |

**Conclusion (`regime_summary`).** For `H2-HYB-L3` on a 1 Gb/s link (RTT 2 ms) the handshake is 68.4% of TTLB at 1 KiB and 0.5% at 100 MiB: a short transfer is decided by the suite and the RTT, and about 100 MiB is decided by the data transfer. At 10 Gb/s and a 1 GiB rotation, QKD demand is 298.02 bit/s against an effective SKR of 450.68 bit/s (100%, bottleneck none) and 225.34 bit/s (50%, bottleneck QKD). The 100% average keeps up, but gaps between deliveries drive the balance to −1,009 portions at t = 1,188 s; at 50% the session ends at −1,457. ML-KEM (894.07 bit/s) is covered by Odra 5 `B_5q` wall-clock production (1,505.82 bit/s, 1.684×).

## Architecture

```
 Clavis II (BB84, 6.631 km)         Odra 5 EQRNG pool B_5q (216,384 B)
        │  4102 × 256 bit                     │  ML-KEM / ML-DSA
        ▼                                     ▼
 KME-A ◄── QKDLink ──► KME-B           EQRNGPool (fail-closed, liboqs RNG)
 get_key / get_key_with_key_ids        OQS_randombytes_custom_algorithm
        │                                     │
        └──────────────┬──────────────────────┘
                       ▼
 A2            ECDH P-256 + ECDSA P-256
 H1-MLKEM-L3   ML-KEM-768 + ML-DSA-65
 H1-MLKEM-L5   ML-KEM-1024 + ML-DSA-87
 H2-QKD        TLS 1.3 psk_ke, PSK = QKD key, HKDF-SHA-384
 H2-HYB-L3/L5  TLS 1.3 psk_dhe_ke: QKD PSK + ML-KEM-768/1024
               optional ML-DSA-65/87 (CertificateVerify)
                       │
                       ▼
 Epoch rotation (this is not TLS 1.3 KeyUpdate)
   IKM = SS_QKD || SS_MLKEM, then HKDF-Extract
   combiner per ETSI TS 104 146 §7.1.2 and NIST SP 800-227 §4.6.3
   label H2-HYB-REKEY-v1, KeyConfirm, chain secret
                       │
                       ▼
 AES-256-GCM, 16 KiB records, nonce = IV ⊕ seq
   FAIL_CLOSED: a missing fresh QKD key stops the epoch
   FALLBACK_PQC: label H2-PQC-FALLBACK-v1, SS_MLKEM only, no key_ID
   key_ID desynchronisation: skip the unknown identifier and retry
```

The default schedule hash is SHA-384 (`TLS_AES_256_GCM_SHA384`, L = 48 B), including `A2`. ECDSA P-256 signs with SHA-256. `H2-QKD` is 568 B on the wire with SHA-384 and 520 B with SHA-256. Messages are an RFC 8446 cost model: the order and the transcript are kept, and X.509 chain validation is not performed.

## Input data (`Data/`)

| File | Contents |
|---|---|
| `klucz_qkd_1M.bin` | 131,264 B = 4102 keys of 32 B. SHA-256: `66256bfa57ea35631d6d928bf5219374ea43a21914d2ac32553064777d29d8d1` (checked on every run). |
| `klucz_qkd_1M_ids.txt` | 4102 KeyIDs. Line *i* is key *i*. |
| `rawlogs_20261204_klucz` | Bob's station telemetry. The 8-cycle session (2026-12-04, 5127 s). |
| `pool_5q.bin` | Odra 5 EQRNG pool, campaign `B_5q`, 216,384 B. SHA-256: `68d69eba8779f154f19d03fac05ca8173ca148ecc144fec83cb09d9267499f01`. |
| `pool_5q_manifest.json`, `eqrng_5q_analysis.json` | Geometry of 3 × 2254 SHA-256 blocks and the campaign rates. |

The QKD data come from [QKD-BB84-ID-Quantique-Clavis-II-](https://github.com/GrzegorzCiapa/QKD-BB84-ID-Quantique-Clavis-II-). The key file holds only keys reserved on Bob's side. Both sides of the simulation use that same copy. The Clavis keys and the Odra pool are explicit test data in this study.

## Files in the repository

```
├── README.md
├── run_hybrid2.py
├── .gitignore
├── .vscode/
├── Data/
├── hybrid2/
└── hybrid2_results/
```

| File | Description |
|---|---|
| `run_hybrid2.py` | CLI, stage order, logging |
| `hybrid2/__init__.py` | package version 1.0.0 |
| `hybrid2/h1_common.py` | `perf_counter_ns`, HKDF schedule, records, TCP model, log quieting inside the timed window |
| `hybrid2/clavis_log.py` | telemetry parser, 8-cycle statistics, delivery trace |
| `hybrid2/qkd_kms.py` | ETSI GS QKD 014-style KME, fail-closed, OTP pool |
| `hybrid2/pqc_kem.py` | ML-KEM, ML-DSA, A2, EQRNG pool and the liboqs RNG hook |
| `hybrid2/session.py` | `A2`, `H1-MLKEM`, `H2-QKD`, `H2-HYB`, epoch rotation, `FAIL_CLOSED` / `FALLBACK_PQC` |
| `hybrid2/verification.py` | 27 tests run before measurements |
| `hybrid2/benchmarks.py` | M1–M4 |
| `hybrid2/network_model.py` | TTLB and goodput |
| `hybrid2/key_budget.py` | QKD leverage and the integrated R × V budget |
| `hybrid2/eve_sim.py` | QBER, SKR, Monte Carlo |
| `hybrid2/kms_dynamics.py` | KMS buffer and the initial stock |
| `hybrid2/reporting.py` | JSON, 16 CSV files, 8 LaTeX tables, 6 PNGs, `headline.json` |
| `hybrid2_results/` | full-run output |

## How it works

1. **Data check.** SHA-256 and size of the key file, KeyID consistency, and the presence of `pool_5q.bin`.
2. **Clavis II parser.** Eight cycles, weighted QBER 1.5155%, device SKR 423.11 bit/s, effective SKR 450.68 bit/s, session 5127 s.
3. **Tests** (`verification.py`). 27 tests before the benchmarks, including the hybrid handshake, a one-bit flip, `NonceAuditLog.duplicates = 0`, `FAIL_CLOSED` and `FALLBACK_PQC`, `key_ID` resynchronisation, and the stocks 1009 / 2061. A failed test stops the program. **This run: 27/27.**
4. **Measurements** (`benchmarks.py`). Performance core, GC off inside the `perf_counter_ns` window, `run.log` file level raised to `WARNING` only while the timer runs. Buffer resets before the timer stay in the log. N = 1000, warm-up 50.
   - **M1:** eight handshakes (`A2` with a pre-generated long-term ECDSA P-256 server key symmetrical to ML-DSA, `H1-MLKEM-L3/L5`, `H2-QKD`, `H2-HYB-L3/L5` without and with ML-DSA), five rotations, and double signature verification (`2 × verify` for `ECDSA P-256`, `ML-DSA-65`, `ML-DSA-87`) for Scenario II. Median, p95, p99, p99.9 and max come from the single-trial total-time distribution (`total_ns`), not from a sum of phase medians.
   - **M2:** 256 MiB stream, 16 KiB records, median of 5 repetitions. Periods: none, 64 MiB, 16 MiB, 1 MiB, 256 KiB. Key sources: QKD only, ML-KEM-768 only, and QKD + ML-KEM-768/1024.
   - **M3:** OTP and AES on equal buffers of 131,264 B (QKD) and 216,384 B (Odra 5). One AES key for the whole measurement; `seq` is not reset.
   - **M4:** 160 B frame, 3 ms limit, 1000 frames/s. Six variants, including an `H2-HYB` session and a fresh QKD + ML-KEM-768 key per frame (reserve lifetime taken as the minimum across active QKD and EQRNG pools: 2.25 s limited by EQRNG versus 4.10 s QKD).
5. **Network model.** The same links and transfer-time function as Hybrid 1. Eight local suites. CPU time is the measured M1 median (in Scenario II with a certificate chain: 3 signatures on the wire plus the measured 2-certificate verification time `cpu_chain_verify_us`: 125.2 µs for `ECDSA P-256`, 156.6 µs for `ML-DSA-65`, 245.6 µs for `ML-DSA-87`); network time is a model.
6. **Budget.** Leverage `V / 32 B`, `R_max = SKR · 8V / 256`, and the integrated grid: 32 B QKD + 96 B ML-KEM per epoch, one direction, no signature cost. QKD supply is the effective SKR (100% and 50%). EQRNG supply is the `B_5q` wall-clock rate.
7. **Eve.** `Q(f) = Q0 + (1 − 2Q0) · f / 4`, Monte Carlo of 4,000,000 pulses per point (seed 2026), threshold `Q0 + 3σ`.
8. **KMS buffer.** 1 s step, 6 h horizon, attack at 2 h, starting stock of 4102 QKD keys (plus the real `pool_5q.bin` pool = 216,384 B = 2,254 epochs of 96 B for the EQRNG buffer in `H2-HYB` scenarios), plus a separate initial-stock curve for the 5127 s session (10 Gb/s, 1 GiB).
9. **Report.** `results.json` (with full `environment` metadata including `liboqs 0.16.0` / `liboqs-python 0.16.0.2`), 16 CSV files (`control_checks.csv`: **69/69 OK**), `tables_latex.tex`, 6 PNGs, `headline.json`. Every number is tagged `zmierzone` (measured), `model`, `symulacja` (simulation) or `weryfikacja` (verification).

## Requirements and usage

- Python 3.14, `cryptography`, `numpy`, `scipy`, `matplotlib`, `liboqs` (`liboqs-python`; ML-KEM and ML-DSA)
- Windows 11, Intel Core Ultra 5 335, process pinned to a P-core
- the exact library versions of the run are in `hybrid2_results/results.json` (`environment`)

```bash
pip install cryptography numpy scipy matplotlib liboqs-python

python run_hybrid2.py --quick --out hybrid2_results_quick
python run_hybrid2.py
python run_hybrid2.py --report-only --out hybrid2_results
```

| Flag | Default | Meaning |
|---|---|---|
| `--data-dir` | `Data` | Clavis II and Odra pool directory |
| `--h1-results` | `../Hybryda 1/hybrid1_results/results.json` | Hybrid 1 results used for comparison |
| `--out` | `hybrid2_results` | output directory |
| `--n`, `--warmup` | 1000, 50 | measured and warm-up iterations |
| `--dataplane-mb`, `--reps` | 256, 5 | M2 stream in MiB (1024² B) and number of repetitions |
| `--seed` | 2026 | simulation seed |
| `--mc-pulses` | 4,000,000 | Monte Carlo pulses per point |
| `--horizon-h`, `--attack-h` | 6, 2 | buffer horizon and attack time |
| `--hash` | `sha384` | TLS schedule hash: `sha384` or `sha256` |
| `--kem` | `both` | `ML-KEM-768`, `ML-KEM-1024` or `both` in M2 rotation |
| `--eqrng-pool` | `Data/pool_5q.bin` | Odra 5 EQRNG pool (216,384 B) |
| `--quick` | – | N = 30, 128 MiB, 1 repetition, 400,000 pulses |
| `--no-pin` | – | do not pin the process to a P-core |
| `--only` | – | selected benchmarks only, e.g. `m2,m4`; the rest is read from `results.json` |
| `--report-only` | – | rebuild CSV, LaTeX and PNG from an existing `results.json` |

Data sizes are binary (`KiB`, `MiB`, `GiB`, `TiB`). Rates are decimal (`Mb/s`, `Gb/s`, `bit/s`).

## Results

### Session and network

| Parameter | Value | Source |
|---|---|---|
| `H2-QKD` median | 158.60 µs | measured |
| `H2-HYB-L3` median | 330.25 µs | measured |
| `A2` median (local run) | 414.8 µs | measured |
| Hybrid 1 A2 / D1 / D2 over the `H2-QKD` median | 2.41× / 3.45× / 4.35× | measured (Hybrid 1) |
| Start size `H2-QKD` / `A2` / `H2-HYB-L3` (scenario I) | 568 B / 706 B / 2,840 B | model |
| Goodput, 100 MiB, 1 Gb/s, RTT 2 ms (`H2-QKD` / `A2` / `H2-HYB-L3`) | 958.21 / 957.93 / 958.00 Mb/s | model |
| TTLB overhead versus A2, 100 MiB | −0.029% (`H2-QKD`), −0.008% (`H2-HYB-L3`) | model |

`fig5` shows all eight variants measured in this run. Bar height is the median total time of a single trial and the whisker is p95.

![Session setup](hybrid2_results/fig5_h2_sesja_cpu.png)

### Data plane (256 MiB, 16 KiB records, median of 5 repetitions)

| Period | QKD | ML-KEM-768 | QKD + ML-KEM-768 |
|---|---|---|---|
| no rotation | 49.57 Gb/s | – | – |
| every 64 MiB | 48.20 Gb/s (2.78% drop) | 46.73 Gb/s | 46.86 Gb/s |
| every 16 MiB | 47.48 Gb/s | 44.19 Gb/s | 44.16 Gb/s |
| every 1 MiB | 38.26 Gb/s (22.83% drop) | 21.68 Gb/s | 20.79 Gb/s |
| every 256 KiB | 23.43 Gb/s | 8.17 Gb/s | 7.87 Gb/s |

AES without rotation in Hybrid 1 on this laptop: 49.16 Gb/s. OTP on the QKD pool: 22.98 Gb/s. A single KMS rekey: 44.2 µs.

For 160 B Smart Grid frame protection (IEC 61850, 3 ms limit), encryption with the `H2-HYB` session key stays within the limit even at the maximum (`36.1 µs` tx, `69.9 µs` tx+rx). A fresh PQC key per frame also stays below 3 ms in this run (`max = 829.8 µs` for `ML-KEM-768` and `1,572.9 µs` for `QKD + ML-KEM-768`), but the maximum depends on system load: an earlier run reached `5,991.8 µs` and `20,028.3 µs`. Continuous operation is ruled out by the EQRNG pool lifetime of `2.25 s`.

![Data plane and Smart Grid](hybrid2_results/fig1_h2_dataplane_smartgrid.png)

### QKD budget and the integrated material

| V | KLR | `R_max` at device SKR 423.11 bit/s |
|---|---|---|
| 64 MiB | 2,097,152 : 1 | 0.887 Gb/s |
| 1 GiB | 33,554,432 : 1 | 14.20 Gb/s |

Minimum rekey interval at the device SKR: 0.605 s. Volume protected by 4102 keys at a 1 GiB rotation: 4,404,488,962,048 B.

At 10 Gb/s and 1 GiB the initial QKD stock (bit remainders carried between cycles) is 1009 portions at 100% of the material and 2061 at 50%. Balance at the end of the 5127 s session: +3056 and −1457. Odra 5 `B_5q` wall-clock production is 1,505.82 bit/s, which is 1.684× the ML-KEM demand of 894.07 bit/s.

![Initial stock and supply](hybrid2_results/fig6_h2_zapas_poczatkowy.png)

![Key leverage](hybrid2_results/fig4_h2_dzwignia_nadazanie.png)

### Eavesdropping

| Quantity | Value |
|---|---|
| Q0 (weighted mean) | 1.5155% |
| Threshold `Q0 + 3σ` | 1.739% |
| `f` detected in one cycle with P = 0.99 | 0.0164 |
| Mean interval between cycles (maximum detection time not determined) | 11.1 min |
| Calibrated SKR reaches zero | QBER 4.931% (f = 0.141) |
| Shor–Preskill SKR reaches zero | f = 0.391 |

![Eavesdropper Eve](hybrid2_results/fig2_h2_ewa.png)

### KMS buffer (attack at 2 h, 100% load)

| Link, V | Exhaustion |
|---|---|
| 1 Gb/s, 1 GiB | none within the 6 h horizon |
| 10 Gb/s, 1 GiB | 112.3 min after the attack |
| 1 Gb/s, 64 MiB | 25.2 min after the attack |
| 10 Gb/s, 64 MiB | before the attack (0.061 h from the start) |

![KMS buffer](hybrid2_results/fig3_h2_bufor_kms.png)

## Output files (`hybrid2_results/`)

16 CSV files, 8 LaTeX tables, 6 PNG figures, `results.json`, `headline.json` and `run.log`.

| File | Contents |
|---|---|
| `results.json` | all results, including `assumptions` and the six caveats |
| `headline.json` | metrics with unit and source, `regime_summary`, resets, caveats |
| `verification.csv` | 27 tests |
| `control_checks.csv` | comparison with the section 5 control values (69/69 OK) |
| `clavis_session_cycles.csv` | 8 distillation cycles |
| `benchmark_cpu_session.csv` | 8 handshakes and 5 rotations, percentiles of `total_ns` |
| `benchmark_dataplane_rekeying.csv` | M2, including `qkd_key_B_used` and `eqrng_B_used` |
| `benchmark_otp.csv` | OTP and AES on 131,264 B and 216,384 B |
| `benchmark_smart_grid.csv` | 6 variants, `max_us`, `meets_limit_max` |
| `network_goodput_ttlb.csv` | 8 local suites, field `zrodlo` |
| `key_budget_qkd.csv`, `key_sustainability_grid.csv` | QKD leverage and the sustainability grid |
| `integrated_resource_budget.csv` | R × V grid, CPU, Odra 5, Clavis, SHA-256 |
| `kms_initial_stock.csv` | 8 deliveries at 100% and 50%, plus the no-remainder variant |
| `kms_scenarios.csv`, `kms_buffer_timeline.csv` | buffer scenarios, including `FALLBACK_PQC` |
| `eve_qber_skr.csv`, `eve_mc.csv` | Eve model and Monte Carlo |
| `tables_latex.tex` | `tab:h2_clavis`, `tab:h2_sesja`, `tab:h2_dataplane`, `tab:h2_budzet`, `tab:h2_nadazanie`, `tab:h2_ewa`, `tab:h2_smartgrid`, `tab:h2_zapas_bilans` |
| `fig1_h2_dataplane_smartgrid.png` | data plane and Smart Grid |
| `fig2_h2_ewa.png` | QBER, SKR and detectability; effective-SKR line |
| `fig3_h2_bufor_kms.png` | KMS buffer and the `FALLBACK_PQC` trace |
| `fig4_h2_dzwignia_nadazanie.png` | leverage and `R_max` |
| `fig5_h2_sesja_cpu.png` | single-trial total-time median and p95 |
| `fig6_h2_zapas_poczatkowy.png` | QKD portion balance, demand and supply |
| `run.log` | run log; `DEBUG` is off inside the timed window |

## Methodological caveats

1. The 10 Gb/s / 1 GiB balance (298.02 and 894.07 bit/s) is a one-direction model with no signature cost (a full session with ML-DSA, or a bidirectional link, draws more material).
2. The initial stock (1009 / 2061) assumes the material is available at the moment of distillation (the Clavis log does not record the KMS release time).
3. `session.py` is an operation-cost model inspired by TLS 1.3 (RFC 8446), with simplified messages and no X.509 chain validation; epoch rotation is not standard TLS 1.3 KeyUpdate.
4. The Smart Grid measurement covers only the local cost (the frame's path across the network has to be studied separately).
5. The ordering of CPU times (for example A2 against H1 and H2-HYB) depends on the runtime environment (operating system and library builds).
6. The stored Clavis II keys and the Odra 5 pools are treated in this study only as explicit test data.

The `assumptions` object also records the model limits: the key copy is Bob's side only, the KMEs run in one process without mTLS, only intercept-resend is simulated, the SKR fit uses eight cycles in the QBER band 1.4–1.6%, and the network is analytic with a measured CPU time.

## Related repository

- [QKD-BB84-ID-Quantique-Clavis-II-](https://github.com/GrzegorzCiapa/QKD-BB84-ID-Quantique-Clavis-II-): BB84 QKD measurement on Clavis II and the key analysis

Author: Grzegorz Ciapa, 2026.
