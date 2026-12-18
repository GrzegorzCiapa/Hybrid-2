# Poprawka unikalności par (klucz, nonce) AES-256-GCM w M2 i M4 oraz ponowny pomiar

- **Commit przed poprawką (punkt odniesienia):** `acc0ce6` (drzewo z `6b8a2d3`, kopia wyników w `hybrid2_results_przed_18-12/`)
- **Commit po poprawce (kod + testy):** `f7071b0` (`f7071b03786a67d110601d553603835d9a53161e`); wyniki M2 i M4 z tego commita zastąpiono przebiegiem z 18.12.2026 02:47 (punkt 4.1)
- **Zakres ponownego pomiaru:** wyłącznie **M2** (`bench_dataplane`) i **M4** (`bench_smart_grid`), bez modyfikacji `Data/` oraz wyników M1, M3, modelu sieci, budżetu klucza, symulacji Ewy i dynamiki KMS.

---

## 1. Zidentyfikowane miejsca powtórzeń par `(klucz, nonce)` przed poprawką

Dotychczasowy test kontrolny nr 24 w `hybrid2/verification.py` (`0/4010` powtórzeń) badał wyłącznie izolowaną mini-sesję testową, natomiast nie obejmował pętli pomiarowych `bench_dataplane` (M2) i `bench_smart_grid` (M4). Analiza `hybrid2/benchmarks.py`, `hybrid2/session.py`, `hybrid2/qkd_kms.py` oraz `hybrid2/pqc_kem.py` wykazała następujące miejsca powtórzeń par `(klucz, nonce)`:

1. **M4 – Smart Grid (`bench_smart_grid`, serie na kluczu sesji H2-HYB):**
   - Z jednego wywołania `hybrid_qkd_pqc_handshake` pobierano jedną parę `TrafficKeys` (`c_key = hs.client_keys.client_write`) i **trzykrotnie** tworzono na niej nowy `RecordProtector` startujący od `seq = 0`:
     1. ramka kontrolna zamykania (`ct = tx.seal(frame, aad)`, `seq = 0`),
     2. wariant 1 `szyfrowanie + tag (tx)` (`warmup + n_frames = 50 + 10 000 = 10 050` ramek, `seq = 0..10049` → **1 powtórzenie** dla `seq = 0`),
     3. wariant 2 `nadawca + odbiorca (tx + rx)` (`50 + 10 000 = 10 050` ramek, `seq = 0..10049` → **10 050 powtórzeń** względem wariantu 1).
2. **M4 – Smart Grid (`kem_frame`, odtworzenie puli EQRNG przy stałej epoce):**
   - W wariancie `Nowy klucz ML-KEM-768 na ramkę (96 B EQRNG)` wywoływano `rekey_mlkem_only(kem, chain, b"H2-m4", 1, alg)` ze stałym `chain`, stałym `session_id = b"H2-m4"` i stałym numerem `epoch = 1`.
   - Ponieważ `pool_5q.bin` mieści `216 384 / 96 = 2 254` porcje, a pomiar wykonuje `50 + 3 000 = 3 050` prób, po `eq.reset()` kursor wracał na `offset = 0`, deterministyczny `PQC_KEM` odtwarzał te same `(ek, ct, ss)`, a `_finish_epoch` wyprowadzał bitowo identyczny klucz i IV dla **796 kolejnych ramek** (w wariancie hybrydowym `hyb_frame` występował analogiczny stały `epoch = 1`, choć przy niezsynchronizowanych okresach pul `4102` i `2254` nie zdążył się zapętlić w `3050` próbach).
3. **M2 – Warstwa danych (`bench_dataplane` / `_stream`, powtórzenia i `reset()` pul):**
   - **Wariant `kind == "qkd"` (`QKD (Clavis II)`):** we wszystkich okresach rotacji i we wszystkich `dataplane_reps + 1 = 6` przebiegach (1 odrzucany + 5 do mediany) wywoływano `rekey_from_qkd(link, b"m2", alg)` ze stałym kontekstem `b"m2"`. Po `link.reset()` te same klucze QKD (`key_ID`) wracały z bufora KMS, `tls13_traffic_keys(psk, b"m2" + key_id)` wyprowadzało identyczny klucz i IV, a `_stream` startował od `seq = 0` (**59 264 powtórzenia** w serii `co 256 KiB`).
   - **Wariant `kind == "kem"` (`ML-KEM-768`):** `chain = os.urandom(48)` losowano raz przed pętlą `rep = 0..5`, a w każdym `rep` zerowano `epoch = 1`. Dla rotacji `co 256 KiB` (`1 024 × 96 B = 98 304 B` na przebieg) pula EQRNG (`216 384 B`) resetowała się do `offset = 0` co dwa przebiegi, powtarzając wszystkie `1 024` klucze i IV z `seq = 0..15` (**65 536 powtórzeń** w pełnym przebiegu po M1 lub **49 152** ze świeżej puli).
   - **Wariant `kind == "hybrid"` (`QKD + ML-KEM-768` i `QKD + ML-KEM-1024`):** dla `co 256 KiB` co 4 przebiegi (`NWW(4, 2) = 4`) zbiegały się jednocześnie resety `QKDLink` i `EQRNGPool` do `0` przy tym samym `chain` i `epoch = 1..1024` (**po 32 768 powtórzeń** w obu wariantach hybrydowych).
   - **Wariant `kind == "none"` (brak rotacji):** w każdym `rep` losowano osobny sekret `os.urandom(32)`, więc powtórzenia nie występowały (`0`).
4. **`QKDLink.reset()` / `EQRNGPool.reset()`:**
   - Metody `reset()` zwiększały licznik `self.reset_count`, ale wartość ta nie wchodziła do kontekstu HKDF w `rekey_from_qkd`, `rekey_mlkem_only` ani `rekey_hybrid_qkd_pqc`.
5. **M3 – Porównanie OTP vs AES-256-GCM na równych buforach (`bench_otp` / `_aes_seq`):**
   - W części **AES-256-GCM** funkcja `_aes_seq` losuje świeży klucz dla każdego rozmiaru bufora (`131 264 B` i `216 384 B`) i utrzymuje jeden monotonicznie rosnący licznik `seq` przez cały `warmup` i wszystkie `1 000` prób (`seq = 0..9449` oraz `seq = 0..14699`, weryfikowane asercją) – **brak powtórzeń `(klucz, nonce)`**.
   - W części **OTP** wykonywany jest czysty XOR `OTPCipher` (bez AES-GCM i bez nonce) z logowanym resetem offsetu bufora między próbami pomiaru przepustowości XOR.

---

## 2. Opis wprowadzonej poprawki

Wybrano rozwiązanie o pomijalnym narzucie w mierzonych oknach `perf_counter_ns` (w oknie audyt dopisuje tylko odwołanie do klucza; porównanie starego i nowego kodu na osobnej maszynie dało różnice ok. 1% dla wymiany klucza i poniżej 0,5% dla M2), bez żadnej zmiany parametrów eksperymentu (rozmiarów rekordów/ramek, liczby ramek `10 000` / `3 000`, `warmup = 50`, liczby powtórzeń `1 + 5`, okresów rotacji ani zestawu wariantów):

1. **Separacja kluczy i IV na każdą serię, wariant i powtórzenie (poza oknem pomiaru czasu):**
   - **M4 (`bench_smart_grid`):** z sekretu sesji H2-HYB wyprowadzane są przez HKDF (`tls13_traffic_keys`) niezależne pary `(klucz, IV)` z etykietami `b"smartgrid-v0-r0"` (ramka kontrolna `wire`), `b"smartgrid-v1-r0"` (wariant `tx`) oraz `b"smartgrid-v2-r0"` (wariant `tx + rx`). Warianty z rotacją na ramkę otrzymują odrębne etykiety `b"smartgrid-v3-r0"` (`qkd_frame`), `b"smartgrid-v4-r0"` (`kem_frame`) i `b"smartgrid-v5-r0"` (`hyb_frame`) oraz monotonicznie rosnący licznik epoki `epoch = 1, 2, ...` dla każdej ramki.
   - **M2 (`bench_dataplane`):** każde zadanie `job_idx` i każde powtórzenie `rep = 0..reps` (włącznie z odrzucanym `rep = 0`) otrzymuje unikalną etykietę `f"m2-v{job_idx}-r{rep}"` w wyprowadzeniu klucza początkowego / kontekstu `rekey_from_qkd` oraz osobny sekret łańcucha `rep_chain` wyprowadzony przez `hkdf_expand_label` przed startem stopera. Gorąca pętla `_stream` pozostała nienaruszona.
2. **Ochrona po `reset()` pul KMS i EQRNG oraz logowanie odtworzeń:**
   - W `rekey_from_qkd` (`hybrid2/session.py`) kontekst HKDF uzupełniono o 4-bajtowy licznik odtworzeń bufora KMS: `ctx = context + key_id.encode("ascii") + link.reset_count.to_bytes(4, "big")`. Po `link.reset()` żaden klucz QKD nie może wyprowadzić wcześniejszego klucza ruchu ani IV.
   - W `rekey_hybrid_qkd_pqc` i `rekey_mlkem_only` (`hybrid2/session.py`) po odtworzeniu puli (`reset_count > 0`) transkrypt epoki `_T(...)` domieszuje liczniki `link.reset_count` / `kem.pool.reset_count`.
   - `QKDLink.reset()` i `EQRNGPool.reset()` logują łączny numer odtworzenia `#reset_count` oraz powód, a `bench_dataplane`, `bench_smart_grid` i `run_hybrid2.py` raportują liczbę odtworzeń każdego bufora.
3. **Audyt unikalności poza stoperem i testy `pytest`:**
   - `NonceAuditLog` (`hybrid2/h1_common.py`) rozszerzono o `observe_span` i `summary()`. Rejestracja wszystkich par `(SHA-256(klucz), nonce)` w M2 i M4 odbywa się po zatrzymaniu stopera danej serii/powtórzenia, a wynik trafia do `results.json → verification.nonce_audit` (przy `duplicates != 0` przebieg kończy się błędem).
   - Dodano `tests/test_nonce_uniqueness.py` (4 testy `pytest` z przechwytywaniem wywołań `AESGCM.encrypt` i `AESGCM.encrypt_into` oraz wymuszonymi resetami małych pul KMS i EQRNG) i opcję `--only m2,m4` w `run_hybrid2.py`.

---

## 3. Audyt par `(SHA-256(klucz), nonce)` przed i po poprawce

| Zakres audytu | Liczba par `(SHA-256(klucz), nonce)` | Unikalne pary | Powtórzone pary (`duplicates`) | Wynik |
|---|---:|---:|---:|---|
| **Przed poprawką** – pełny przebieg (`acc0ce6`, stan pul po M1) | 1 700 421 | 1 499 238 | **201 183** (M2: 190 336, M4: 10 847) | BŁĄD |
| **Przed poprawką** – sam przebieg M2 + M4 ze świeżych pul (`acc0ce6`) | 1 700 421 | 1 515 622 | **184 799** (M2: 173 952, M4: 10 847) | BŁĄD |
| **Po poprawce** – `results.json → verification.nonce_audit` (`f7071b0`) | **1 700 421** (M2: 1 671 168, M4: 29 253) | **1 700 421** | **0** | **OK (`passed: true`)** |

Rozbicie powtórzeń przed poprawką:
- **M4 (10 847 powtórzeń na 29 253 pary):** `1` w `tx` (`seq = 0` po ramce próbnej) + `10 050` w `tx + rx` (`seq = 0..10049`) + `796` w `ML-KEM-768 na ramkę` (po `EQRNGPool.reset()` przy stałym `epoch = 1`).
- **M2 (190 336 powtórzeń w pełnym przebiegu / 173 952 ze świeżych pul na 1 671 168 par):** wyłącznie przy okresie `co 256 KiB` po resetach pul (`QKD`: `59 264`, `ML-KEM-768`: `65 536` / `49 152`, `QKD + ML-KEM-768`: `32 768`, `QKD + ML-KEM-1024`: `32 768`).
- **Odtworzenia pul zarejestrowane w nowym pomiarze `--only m2,m4`:** KMS `7` (`M2`: 5, `M4`: 2), EQRNG `14` (`M2`: 11, `M4`: 3), OTP QKD `3` (`M4`: 3) – `0` powtórzeń par `(klucz, nonce)`.
- **Weryfikacja `pytest tests/test_nonce_uniqueness.py`:**
  - na starym commicie `acc0ce6`: **4 failed** (`rekey_from_qkd` po resecie KMS: 8 duplikatów; skrócone M2: 64 duplikaty; skrócone M4: 67 duplikatów; łączne M2+M4: 60 duplikatów),
  - na nowym commicie `f7071b0`: **4 passed** (`0` duplikatów, pełna zgodność liczby par `NonceAuditLog` z liczbą wywołań `AESGCM`).

---

## 4. Wyniki: stare → nowe

### 4.1. Przebiegi po poprawce

Regułę ustalono po pierwszym, zakłóconym przebiegu, a przed kolejnymi: przyjmowany jest pierwszy przebieg, w którym w każdej serii M2 najwolniejsza z 5 prób jest najwyżej o 10% wolniejsza od najszybszej. Decyduje rozrzut, nie wartość. Wszystkie próby są w `hybrid2_results/proby_m2_m4.json`.

| Przebieg | Bez rotacji [Gb/s] | Największy rozrzut w serii M2 | Powtórzenia nonce | Decyzja |
|---|---:|---:|---:|---|
| 2026-12-18 01:51:20 | 49,00 | 277,0% | 0 | odrzucony (zakłócenia) |
| 2026-12-18 02:39:23 | 46,25 | 112,0% | 0 | odrzucony (zakłócenia) |
| 2026-12-18 02:47:44 | 49,57 | 5,4% | 0 | **przyjęty** |

Pierwszy przebieg (01:51) jest zapisany w commicie `f7071b0`. Dwa pierwsze uruchomiono bez rozgrzewki procesora. Przyjęty wykonał skrypt `pomiar_m2_m4.py`, który przed M2 obciąża procesor przez 20 s (w pełnym przebiegu M2 też rusza po obciążeniu, bo poprzedza je M1). Kod pomiaru jest ten sam.

### 4.2. M2, przepustowość AES-256-GCM [Gb/s]

| Okres | Źródło klucza | Stare | Nowe | Różnica | Spadek wzgl. braku rotacji (nowe) |
|---|---|---:|---:|---:|---:|
| brak rotacji | – | 48,75 | **49,57** | +1,69% | – |
| co 64 MiB | QKD (Clavis II) | 46,42 | **48,20** | +3,83% | 2,78% |
| co 64 MiB | ML-KEM-768 | 46,93 | **46,73** | −0,44% | 5,74% |
| co 64 MiB | QKD + ML-KEM-768 | 47,35 | **46,86** | −1,04% | 5,47% |
| co 64 MiB | QKD + ML-KEM-1024 | 47,16 | **46,97** | −0,40% | 5,26% |
| co 16 MiB | QKD (Clavis II) | 47,10 | **47,48** | +0,82% | 4,22% |
| co 16 MiB | ML-KEM-768 | 44,74 | **44,19** | −1,23% | 10,87% |
| co 16 MiB | QKD + ML-KEM-768 | 44,39 | **44,16** | −0,52% | 10,92% |
| co 16 MiB | QKD + ML-KEM-1024 | 43,77 | **43,72** | −0,12% | 11,82% |
| co 1 MiB | QKD (Clavis II) | 37,78 | **38,26** | +1,26% | 22,83% |
| co 1 MiB | ML-KEM-768 | 22,10 | **21,68** | −1,90% | 56,28% |
| co 1 MiB | QKD + ML-KEM-768 | 21,53 | **20,79** | −3,43% | 58,07% |
| co 1 MiB | QKD + ML-KEM-1024 | 19,51 | **18,75** | −3,87% | 62,17% |
| co 256 KiB | QKD (Clavis II) | 23,63 | **23,43** | −0,86% | 52,75% |
| co 256 KiB | ML-KEM-768 | 8,41 | **8,17** | −2,84% | 83,53% |
| co 256 KiB | QKD + ML-KEM-768 | 8,09 | **7,87** | −2,66% | 84,12% |
| co 256 KiB | QKD + ML-KEM-1024 | 6,92 | **6,70** | −3,25% | 86,49% |

### 4.3. M4, ramka 160 B [µs]

| Wariant | Mediana | p99 | Maksimum | max < 3 ms |
|---|---:|---:|---:|---|
| AES-256-GCM (H2-HYB): szyfrowanie + tag (tx) | 1,10 → **1,00** | 1,30 → **2,20** | 65,0 → **36,1** | tak → tak |
| AES-256-GCM (H2-HYB): nadawca + odbiorca (tx + rx) | 2,00 → **1,90** | 2,50 → **3,20** | 2 178,2 → **69,9** | tak → tak |
| Nowy klucz QKD na ramkę (32 B QKD) | 45,50 → **46,40** | 67,13 → **59,50** | 1 063,4 → **239,2** | tak → tak |
| Nowy klucz ML-KEM-768 na ramkę (96 B EQRNG) | 205,50 → **218,00** | 274,41 → **262,20** | 5 991,8 → **829,8** | nie → tak |
| Nowy klucz QKD + ML-KEM-768 na ramkę (32 B QKD + 96 B EQRNG) | 217,50 → **226,40** | 308,62 → **266,51** | 20 028,3 → **1 572,9** | nie → tak |
| OTP na ramkę (160 B QKD) | 2,60 → **2,50** | 2,90 → **4,00** | 32,0 → **29,0** | tak → tak |

Maksimum to pojedyncza próba zależna od obciążenia systemu, więc wynik `tak` dla wariantów z ML-KEM nie jest gwarancją limitu 3 ms. Ciągłą pracę tych wariantów wyklucza wyczerpanie puli EQRNG po 2,25 s.

Bez zmian pozostały wielkości modelowe (256 i 1280 kbit/s, 605 × SKR, zapas 4,10 s, 2,25 s i 0,82 s) oraz M1 i M3.

---

## 5. Komendy uruchomienia i zmienione pliki

### Komendy użyte do weryfikacji, pomiaru i odświeżenia raportów
```powershell
pytest -v tests/test_nonce_uniqueness.py
python pomiar_m2_m4.py            # powtarza run_hybrid2.py --only m2,m4 wg reguły z punktu 4.1
python run_hybrid2.py --report-only
```

### Zmienione i dodane pliki
- Kod pakietu i skrypt uruchomieniowy:
  - `hybrid2/benchmarks.py` – separacja kluczy i IV w M2 i M4 (HKDF z etykietami serii/powtórzeń, rosnące `epoch` w M4), rejestracja audytu poza oknem pomiaru czasu, logowanie odtworzeń pul.
  - `hybrid2/session.py` – domieszanie `link.reset_count` w `rekey_from_qkd` oraz liczników odtworzeń pul w `_T` / `rekey_hybrid_qkd_pqc` / `rekey_mlkem_only`.
  - `hybrid2/h1_common.py` – `NonceAuditLog.observe_span()` i `NonceAuditLog.summary()`.
  - `hybrid2/qkd_kms.py`, `hybrid2/pqc_kem.py` – logowanie łącznego numeru odtworzenia puli `#reset_count`.
  - `hybrid2/verification.py`, `hybrid2/reporting.py` – uwzględnienie `verification.nonce_audit` w kontrolach i `headline.json`.
  - `run_hybrid2.py` – opcja `--only` (np. `--only m2,m4`) wczytująca pozostałe sekcje z poprzedniego `results.json` oraz zapis `results.json → verification.nonce_audit`.
- Testy:
  - `pomiar_m2_m4.py` – powtarzanie pomiaru M2 i M4 według reguły z punktu 4.1.
  - `tests/test_nonce_uniqueness.py` – testy `pytest` dla `rekey_from_qkd` po `reset()` oraz skróconych M2 i M4.
- Odświeżone wyniki (wyłącznie M2, M4 i powiązane zestawienia):
  - `hybrid2_results/results.json`
  - `hybrid2_results/benchmark_dataplane_rekeying.csv`
  - `hybrid2_results/benchmark_smart_grid.csv`
  - `hybrid2_results/tables_latex.tex` (wyłącznie `tab:h2_dataplane` i `tab:h2_smartgrid`)
  - `hybrid2_results/headline.json`
  - `hybrid2_results/control_checks.csv`
  - `hybrid2_results/fig1_h2_dataplane_smartgrid.png`
  - `hybrid2_results/run.log`
- Dokumentacja i konfiguracja Git:
  - `ZMIANY_SMARTGRID.md`
  - `.gitignore` (ignorowanie lokalnej kopii `hybrid2_results_przed_18-12/`)
