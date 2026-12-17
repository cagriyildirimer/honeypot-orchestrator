# Test Durumu ve Test Stratejisi İncelemesi

Hazırlayan: Selin (Test ve Kalite Mühendisi)
Tarih: 2026-12-09
Dal: `fix/audit-hardening` (HEAD `e04475f`)
Kapsam: Go backend, Python test betiği, frontend. Proje kodu değiştirilmedi. Deneme amaçlı fuzz/race testleri yalnızca `$TMPDIR` altındaki geçici bir kopyada çalıştırıldı ve sonra silindi.

---

## 1. Komut çıktılarının özeti

Ortam: go1.25.0 linux/amd64, `CGO_ENABLED=1` (gcc mevcut). `-race` çalıştı, race'siz moda düşmeye gerek kalmadı. Docker ve Postgres yok.

| Komut | Sonuç |
|---|---|
| `go build ./...` | Başarılı (rc=0) |
| `go vet ./...` | Başarılı, **uyarı yok** (rc=0) |
| `go test -race -count=1 -coverprofile=... ./...` | **Tümü geçti** (rc=0), race uyarısı yok |
| `gofmt -l .` (ek kontrol) | **17 dosya formatlı değil** (çoğu `services/tcp/*`, ayrıca `services/udp/llmnr.go`, `nbtnns.go`, `siem/forwarder.go`, `web/analyze_handlers.go`, `web/server.go`) |

Not: Testi olmayan paketlerde `-coverprofile`, `go` ikilisini `PATH` üzerinde arıyor. İlk denemede `exec: "go": executable file not found in $PATH` hatası alındı. Go `bin` dizini `PATH`'e eklenince sorun çözüldü. CI'da da Go `PATH`'te olmalı.

Test sayısı: 8 pakette 40 üst seviye test fonksiyonu vardı, alt testlerle birlikte 48 PASS sonucu alındı. FAIL veya SKIP yok. Yöneticinin listesinde olmayan ama repoda bulunan test dosyaları da var: `services/orchestrator_test.go`, `logger/logger_test.go`, `ti/enricher_test.go`, `ti/ti_test.go`, `config/config_test.go`, `defense/defense_test.go`, `system/blacklist_fw_test.go`. Bunların çoğu son "audit-hardening" commit'leriyle gelmiş.

Geçen testler: TestLoadConfig, TestNormalizeTarget, TestOnlySuspiciousEventsCount, TestAutoBanDisabledWhitelistAndLoopback, TestBanExpiresAndWindowSlides, TestCIDRAndMappedLookup, TestSanitizeText, TestLogProducesPostgresSafeEvent, TestWriteBatchFallsBackToSingleInserts, TestStopDoesNotDeadlockWithSyncLoop, TestServicesOutliveTheRequestContext, TestSyncDoesNotRevertRemoteProfileChange, TestStartWithTransientDBErrorKeepsStoredProfile, TestFirstStartSeedsConfigProfile, TestBaseTCPStopClosesActiveConnections, TestTarpitEndsOnStop, TestResolveWindowsPath, TestResolveLinuxPath, TestGetMockFileContent, TestIsPublicAddr, TestFetchPayloadBlocksLoopback, TestFetchPayloadRejectsSchemes, TestFetchPayloadDisabled, TestSanitizeFilename, TestParseDownloadArgs, TestRunDownloadCommandNeverEchoesRealContent, TestValidateActiveModeTarget, TestBlacklistFirewallDiffSync, TestBlacklistFirewallWithoutIPv6, TestNoKeysMeansUnknownNotMalicious, TestProviderErrorsAreUnknown, TestProviderRealAnswers, TestEnrichedAbuseScoreSerializesNullWhenUnknown, TestNeedsRefresh, TestIsPrivateIP, TestMatchCloudProvider, TestResolveClientIP, TestParseProxyListNoneAndCustom, TestPruneLoginAttempts, TestAbuseScoreOfOnlyTrustsCheckedScores.

### 1.1 Ek deneme: kısa fuzz ve race (yalnızca `$TMPDIR` kopyasında)

Parser'lar için geçici `FuzzXxx` harness'leri yazıldı ve her hedef yaklaşık 20 saniye çalıştırıldı:

| Hedef | Sonuç |
|---|---|
| `parseSmb1SessionSetupIdentity` | **PANIC** (`index out of range [32] with length 32`, smb.go:704) |
| SMB2 parser'ları (`parseSmb2Header`, `extractSmb2Dialects`, `extractSessionSetupSecurityBlob`, `parseNtlmAuthenticate`, `parseSmb2TreeConnectPath`, `parseSmb2CreateFilename`) | 1,8 milyon çalıştırma, temiz |
| LDAP (`parseLdapMessage` → `readTLV`, `parseBindRequest`, `parseSearchRequest`) | **PANIC** (`slice bounds out of range [:-4908...]`, ldap.go:204) |
| MSSQL (`usesTds72Plus`, `skipAllHeaders`, `extractLogin7String`, `extractLogin7Password`) | 2,1 milyon çalıştırma, temiz |
| RDP cookie, NetBIOS session, SMB1 header, TLS version | temiz |
| DNS (`parseDNSQuery`, `buildDNSResponse`), LLMNR, NBNS (handler'daki `len>=48` korumasıyla) | temiz |

Elle hazırlanmış girdilerle doğrulama:
- SMB1: 32 baytlık geçerli `\xffSMB` başlığı panic veriyor (`packet[32]` okunuyor ama sadece `len<32` kontrol ediliyor). OEM password length `0xFFFF` olduğunda `slice bounds out of range [65594:63]` alınıyor (smb.go:713). Ayrıca `wordCount` küçük, paket 35–60 bayt olduğunda smb.go:710-711'deki `packet[59:63]` dilimlemesi `len` sınırını aşıyor. Bu durumda dilimin `cap` değerine göre ya panic oluşuyor ya da sessizce sınır dışı okunuyor.
- LDAP: `30 88 ff ff ff ff ff ff ff ff` girdisinde uzun form BER uzunluğu (8 bayt) taşıp negatif oluyor. `end > len(data)` kontrolü bunu yakalamıyor ve ldap.go:204 panic veriyor.

`services/base.go:169` ve `:436`'da `recover()` olduğu için süreç çökmüyor. Ancak bağlantı sessizce düşüyor ve olay kaydı kayboluyor. Saldırgan bu davranışı honeypot'u parmak izinden tanımak (fingerprinting) için kullanabilir.

Race denemesi: SMB servisi loopback'te başlatıldı. 20 eşzamanlı bağlantıyla birlikte `SetProfile` çağrıldı. `go test -race` **DATA RACE** bildirdi: yazma smb.go:62'de, okuma smb.go:95 ve :106'da. Orchestrator `applyState` çalışan servislere de `SetProfile` çağırıyor (orchestrator.go:349-354), bu yüzden profil değişimi canlı trafikte yarış koşulu üretiyor.

---

## 2. Paket bazlı kapsam tablosu

Kaynak: `go tool cover -func` ve coverprofile üzerinden statement toplamları. **Toplam: %12.5** (5755 statement'ın 717'si).

| Paket | Satır (test dahil) | Statement | Kapsanan | Kapsam | Test dosyası |
|---|---:|---:|---:|---:|---|
| cmd/honeypot-daemon | 114 | 48 | 0 | %0.0 | yok |
| internal/config | 236 | 59 | 40 | %67.8 | var |
| internal/database | 400 | 132 | 0 | %0.0 | yok |
| internal/defense | 620 | 233 | 75 | %32.2 | var |
| internal/logger | 380 | 121 | 77 | %63.6 | var |
| internal/profiles | 187 | 4 | 0 | %0.0 | yok |
| internal/services | 1530 | 512 | 208 | %40.6 | var |
| internal/services/tcp | 5344 | 2349 | 137 | %5.8 | var |
| internal/services/udp | 602 | 252 | 0 | %0.0 | yok |
| internal/siem | 291 | 150 | 0 | %0.0 | yok |
| internal/system | 475 | 168 | 57 | %33.9 | var |
| internal/ti | 843 | 258 | 73 | %28.3 | var |
| internal/web | 3308 | 1469 | 50 | %3.4 | var |

Fonksiyon düzeyinde dikkat çeken %0'lar:
- web: `HandleLogin`, `HandleLogout`, `HandleSession`, `CSRFMiddleware`, `SessionMiddleware`, `AdminMiddleware`, `NewServer`, `getClientIP`
- defense: `StartSync`, `syncOnce`, `persistAutoBan`, `pruneHits` ve tüm whitelist/blacklist CRUD fonksiyonları
- logger: `run`, `Close`, `NewEventLogger` (batch döngüsü ve kapanışta kuyruk boşaltma test edilmiyor)
- services: `ToggleService`, `GetServicesStatus`, `readRunningServices`
- system: `SetupFirewall`, `ApplyFingerprintMangle`, `CleanupFirewall`, `ApplyProfileNetworkSettings`, `removeLegacyNFQueueRule`

Mevcut testlerin güçlü yanları: orchestrator stale-state/deadlock regresyonları, logger fallback, defense auto-ban penceresi ve TTL, blacklist firewall diff sync, payload fetch SSRF korumaları, TI "skor uydurmama" regresyonları.

---

## 3. Python testi (`backend/tests/test_threat_intel.py`)

- **Ne yapıyor:** pytest testi değil, canlı sisteme karşı çalışan bir E2E duman (smoke) betiği. Üç aşaması var: (1) 13 decoy portuna ham TCP/HTTP probe gönderiyor, (2) psycopg2 ile Postgres'e doğrudan sahte saldırgan olayı ekliyor, (3) `/api/login`, `/api/threat-intel` ve `/api/overview` cevaplarının yapısını kontrol ediyor.
- **Hâlâ geçerli mi:** API sözleşmesi açısından büyük ölçüde evet. Go backend'de `/api/login` (CSRF'siz), `session` cookie'si, `ok` alanı, `summary.tor_count/cloud_count/avg_abuse_score`, `stats.total_recent_events/by_service`, `events` şeması ve `threat_intel_cache` tablosu duruyor. Varsayılan web portu (8000) ve decoy portları `config.yaml` ile uyumlu. Yani bu bir FastAPI kalıntısı değil, Go backend'e karşı da çalışır. Yine de dikkat edilmesi gereken noktalar var:
  - `pytest --collect-only` sonucu **0 test toplandı**. Dosya adı `test_` ile başlıyor ama `test_*` fonksiyonu yok, bu yüzden bir pytest koşusunda sessizce "geçmiş" görünür.
  - **Yıkıcı:** `DELETE FROM threat_intel_cache;` tüm TI önbelleğini siliyor. Yanlış veritabanına (prod) karşı çalıştırılırsa veri kaybı olur.
  - psycopg2 yoksa çalışma anında `pip install psycopg2-binary` yapıyor. Bu, test ortamında beklenmeyen bir yan etki.
  - Varsayılan kimlik bilgileri `admin/admin123`. Login iki kez yapılıyor ve başarısız denemeler 5/5dk rate-limit'e takılabilir.
  - "Servis yanıt vermedi" durumları FAIL değil WARN sayılıyor. Probe aşaması hiçbir zaman fail etmiyor.
- **Çalıştırma:** `py_compile` OK (Python 3.14). DB'ye dokunmayan modda (`--skip-probes --skip-inject`) çalıştırıldı. Backend ayakta olmadığı için `Connection refused` alındı ve beklendiği gibi `1 FAILED / 1 total`, rc=1 döndü. Inject aşaması bilinçli olarak çalıştırılmadı (yıkıcı ve pip kurulumu yapıyor).
- **Öneri:** Dosya `backend/tests/e2e/smoke_threat_intel.py` olarak yeniden adlandırılmalı, pytest'in yanlışlıkla toplamasının önüne geçilmeli. DELETE yalnızca `service='simulated'` kayıtlarına daraltılmalı ve otomatik pip kurulumu kaldırılmalı. Uzun vadede Go tabanlı E2E testle (bkz. 5.3) değiştirilmeli.

---

## 4. Kritik boşluklar

Önem: Kritik / Yüksek / Orta / Düşük. "Doğrulandı" çalıştırılarak kanıtlanan, "İnceleme" kod okumayla tespit edilen anlamına gelir.

| ID | Önem | Alan | Dosya:satır | Bulgu / boşluk | Durum |
|---|---|---|---|---|---|
| S-01 | Kritik | SMB1 parser | services/tcp/smb.go:704, :710-713 | `parseSmb1SessionSetupIdentity` saldırgan kontrollü uzunluklarla panic veriyor veya `len` dışını okuyor. Fuzz ile bulundu. Test yok. | Doğrulandı |
| S-02 | Kritik | LDAP BER parser | services/tcp/ldap.go:183-204 | `readTLV` uzun form uzunlukta taşma ve negatif uzunluk nedeniyle panic veriyor. `size` sınırı (ör. ≤4) ve `length<0` kontrolü yok. Test yok. | Doğrulandı |
| S-03 | Yüksek | Profil değişimi, yarış koşulu | smb.go:62 (yazma), :95/:106 (okuma). Aynı kalıp ssh.go:141, ldap.go:59 ve diğer `SetProfile` uygulamalarında var. orchestrator.go:349-354 | `SetProfile` alanı kilitsiz/atomiksiz yazıyor, aktif bağlantılar okuyor. `-race` ile yakalandı. | Doğrulandı |
| S-04 | Yüksek | Login rate-limit | web/auth_handlers.go:30-64 | Kontrol (`len>=5`) ile kayıt (`append`) arasında kilit bırakılıyor (TOCTOU). Paralel isteklerle 5 deneme sınırı aşılabilir. `HandleLogin` %0 kapsamda. | İnceleme |
| S-05 | Yüksek | CSRF ve oturum | web/server.go:64-92, web/overview_handlers.go:52-63 | CSRF token oturuma bağlı değil: `/api/csrf` kimlik doğrulamasız token dağıtıyor ve her token her oturumda geçerli. Middleware'lerin (Session/CSRF/Admin) hiç testi yok. Güvenlik bulgusu olduğu için güvenlik incelemesine de iletilmeli. | İnceleme |
| S-06 | Yüksek | Web handler'ları | web/* (%3.4) | Yetki matrisi (anonim/viewer/admin × uç nokta), girdi doğrulama ve JSON şemaları test edilmiyor. `Server` somut `*database.DB`'ye bağlı (server.go:23), bu yüzden httptest yapılamıyor. | İnceleme |
| S-07 | Yüksek | Defense, blacklist senkronu | defense/defense.go:163-244, :268-485 | `StartSync`/`syncOnce` (DB'den yükleme, süresi dolan ban'lar, firewall callback), `persistAutoBan` ve CRUD %0. LAN modunda web/decoy arası ban yayılımı test edilmiyor. | İnceleme |
| S-08 | Orta-Yüksek | Orchestrator rollback | services/orchestrator.go:213-216, :370-375 | `SetProfile` istenen durumu DB'ye **uygulamadan önce** yazıyor. `svc.Start` hatası (port dolu vb.) yalnızca loglanıyor, rollback ya da hata dönüşü yok. Kısmi başarısızlık senaryosu ve `ToggleService` (%0) test edilmiyor. | İnceleme |
| S-09 | Orta | Logger batch döngüsü | logger/logger.go:102-106, :109-151, :201 | `run`/`Close` %0: 100'lük batch eşiği, 500 ms ticker flush, kapanışta kuyruk boşaltma ve kuyruk dolunca olay düşürme test edilmiyor. | İnceleme |
| S-10 | Orta | SIEM forwarder | siem/forwarder.go:160-164, :215, :243 | Her olay × hedef için sınırsız goroutine açılıyor. Hedef erişilemezse her biri yaklaşık 18 sn yaşıyor (3 deneme, 5 sn dial ve uyku). Yük altında goroutine patlaması olabilir. Paket %0. | İnceleme |
| S-11 | Orta | Firewall kural üretimi | system/net_tuner.go:26-54, :82-114 | `SetupFirewall`, `ApplyFingerprintMangle` ve `CleanupFirewall` doğrudan `runCommand` çağırıyor, %0 kapsam. Kural **sırası** güvenlik açısından kritik (lo/ESTABLISHED → web ACCEPT → blacklist → servis ACCEPT → DROP) ama hiçbir test bu sırayı korumuyor. | İnceleme |
| S-12 | Orta | UDP servisleri | services/udp/nbtnns.go:133-134, :175; dns.go, llmnr.go | Paket %0. Fuzz temiz çıktı, ancak `buildNetbiosNs*Response` fonksiyonları `queryData[12:46]` dilimini yalnızca çağıranın `len>=48` kontrolüne (nbtnns.go:60) güvenerek alıyor. Bu gizli bir panic riski. | İnceleme |
| S-13 | Orta | TCP decoy oturumları | services/tcp/* (%5.8) | SSH/Telnet/FTP/HTTP/MSSQL/SMB uçtan uca diyalogları (banner, login olayı, komut emülasyonu) test edilmiyor. | İnceleme |
| S-14 | Orta | Veritabanı katmanı | database/database.go (%0) | Şema oluşturma, COPY batch insert, oturum süresi ve `ANY($1)` sorguları gerçek Postgres olmadan test edilemiyor. | İnceleme |
| S-15 | Düşük-Orta | TI dış servisleri | ti/enricher.go:66, :94, :154, :187; ti/ti.go:169 | URL'ler sabit kodlanmış, httptest sunucusuna yönlendirilemiyor. Worker (`ti/worker.go`) %0. | İnceleme |
| S-16 | Düşük-Orta | IP sınıflandırma tutarlılığı | web/utils.go:188, ti/ti.go:209, services/tcp/payload_fetch.go:51 | "Özel IP" kavramının üç ayrı uygulaması var. Web sürümü string-prefix tabanlı, IPv6 ULA/link-local'i kaçırıyor ve testi yok. | İnceleme |
| S-17 | Düşük | Python E2E betiği | backend/tests/test_threat_intel.py | pytest 0 test topluyor, yıkıcı DELETE içeriyor, otomatik pip kurulumu yapıyor (bkz. Bölüm 3). | Doğrulandı |
| S-18 | Düşük | Frontend | frontend/src/utils.js | Test altyapısı yok. `buildRiskModel`, `buildTimelineBuckets`, `filterLogEvents`, `pathToPage` gibi saf fonksiyonlar vitest için hazır. | İnceleme |
| S-19 | Düşük | Statik kontrol / CI | repo kökü | CI tanımı yok (`.github/workflows` yok). 17 dosya gofmt'siz. staticcheck/golangci-lint yok. | Doğrulandı |
| S-20 | Düşük | Başlatma | cmd/honeypot-daemon/main.go | Başlatma akışının duman testi yok. Varsayılan admin oluşturma ve yapılandırma hata yolları kontrol edilmiyor. | İnceleme |

---

## 5. Test edilebilirliği engelleyen tasarım sorunları

| Tür | Konum | Etki / öneri |
|---|---|---|
| Doğrudan `exec.Command` | system/net_tuner.go:21-24 (`runCommand`), :26-114 tüm çağrılar | `blacklistFirewall` zaten `run` enjeksiyonu kullanıyor (blacklist_fw.go:19, :26), iyi bir örnek. Aynı desen `SetupFirewall` ve diğerlerine uygulanmalı ya da kurallar saf `[]Rule` üreten fonksiyonlara ayrılmalı (`buildSetupRules(ports, webPort) [][]string`). Böylece golden testler yazılabilir. |
| Doğrudan `exec.Command` / `/proc` | web/management_handlers.go:599, :622, :645, :647; web/utils.go:101, :103, :119 | `df`, `uname`, `arp` ve `/proc/*` okumaları handler içinde. Bir `SystemInfo` arayüzü arkasına alınmalı. |
| Doğrudan `/proc/sys` yazımı | system/net_tuner.go:160-178 | Sysctl yolu ve yazıcı enjekte edilebilir olmalı (ör. `procRoot` parametresi ve `t.TempDir()`). |
| Somut DB bağımlılığı | web/server.go:23, :44; defense/defense.go:75; logger/logger.go:18; siem/forwarder.go:31; ti/worker.go:13 | `*database.DB` yerine dar arayüzler kullanılmalı. Orchestrator (`settingsStore`, orchestrator.go:26) ve logger'daki `eventInserter` (logger.go:156) bunun doğru yapılmış örnekleri; logger alanı yine de somut tipte. Bu değişiklik web httptest ve defense sync testlerinin önündeki ana engeli kaldırır. |
| Global değiştirilebilir durum | services/base.go:17 (`Registry`, `init()` ile dolduruluyor); profiles/profiles.go:55 (`Profiles` map); web/utils.go:82-86 (`arpCache`), :183 (`geoCache`); ti/ti.go:42-45 (`cloudOnce`), :153-157 (`torExitNodes`); ti/enricher.go:146 (`tiHTTPClient`), :221 (`inFlightEnrichments`); services/tcp/payload_fetch.go:79 (`payloadHTTPClient`) | Testler arası sızıntı riski var ve `t.Parallel()` güvensiz. Önbellekler struct alanına taşınmalı, HTTP client/base URL enjekte edilmeli. |
| `sync.Once` ile ortam değişkeni | web/client_ip.go:20-30 (`HONEYPOT_TRUSTED_PROXIES`); ti/cache.go:24-27; defense/defense.go:37, :90 (`AutoBanConfigFromEnv` constructor içinde) | Süreç başına bir kez okunduğu için farklı yapılandırmalar aynı test ikilisinde denenemiyor. Yapılandırma constructor parametresi olmalı. |
| Sabit kodlanmış dış URL'ler | ti/enricher.go:66, :94, :154, :187; ti/ti.go:169 | Base URL yapılandırılabilir olmalı. |
| Saat bağımlılığı | web, ti ve defense'te 24 adet `time.Now()`; siem/forwarder.go:243 `time.Sleep` | TTL, rate-limit ve backoff testleri ya gerçek zamanda bekliyor ya da yazılamıyor. Bir `clock` arayüzü ya da `now func() time.Time` alanı eklenmeli (defense'te `banFn` için yapıldığı gibi). |
| Kilitsiz paylaşılan alan | `SetProfile` uygulamaları (smb.go:62, ssh.go:141, ldap.go:59 vb.) | `atomic.Pointer[profiles.HoneypotProfile]` kullanılmalı (S-03). |
| Protokol işleyicisi ile G/Ç iç içe | smb.go:65-350 (`handleClient` yaklaşık 285 satır); http.go:73-543 | Durum makinesi `net.Conn`'dan ayrılırsa `net.Pipe` ile deterministik diyalog testleri yazılabilir. |

---

## 6. Önerilen test stratejisi

### 6.1 Birim testler (Go, standart `testing`, tablo güdümlü)
- Parser'lar için her protokolde geçerli/bozuk örnekler ve S-01/S-02 regresyon girdileri (fuzz `testdata/fuzz/...` korpusu olarak commit'lenmeli).
- `defense`: `syncOnce`, sahte store ve sahte `FirewallSyncer` ile (süresi dolan ban'ın firewall'dan düşmesi, CIDR/MAC, whitelist önceliği).
- `orchestrator`: sahte `HoneypotService` (Start hata döndüren), kısmi başarısızlık, `ToggleService` read-modify-write, `applyNetwork`'e giden port listesi.
- `logger`: sahte `eventInserter` ile batch eşiği (100), ticker flush, `Close` sonrası kayıpsız boşaltma, kuyruk dolunca düşürme sayacı.
- `system`: firewall kural dizisi için golden test (sıra dahil), sahte `run` ile.
- `web`: `resolveClientIP`/proxy için mevcut testler korunmalı. Middleware ve handler'lar için arayüz ayrıştırması sonrası `httptest` (bkz. 6.3).

### 6.2 Go native fuzz hedefleri (`FuzzXxx`)
Öncelik sırası:
1. `FuzzParseSmb1SessionSetupIdentity`, `FuzzSmb2Parsers` (header, dialect, security blob, NTLM, tree/create path)
2. `FuzzLdapMessage` (`readTLV`, bind, search)
3. `FuzzMssqlLogin7` (`skipAllHeaders`, `extractLogin7*`, `usesTds72Plus`)
4. `FuzzDNSQuery`, `FuzzLLMNR`, `FuzzNBNS` (build fonksiyonları dahil, çağıran koruması olmadan)
5. `FuzzRdpCookie`/`readTpktFrame`, `FuzzNetbiosSession`, `FuzzHTTPRequest` (http.go istek ayrıştırma), `FuzzSanitizeText`, `FuzzNormalizeTarget`
6. Çerçeve okuyucular (`readNbssFrame`, `readTdsPacket`, `readTpktFrame`) için `bytes.Reader` ile `net.Conn` taklidi yapılmalı. Bunun için imzaların `io.Reader` alması gerekiyor.

CI'da her PR'da `go test` mevcut korpusu otomatik çalıştırır (regresyon). Gecelik işte hedef başına `-fuzztime=5m` çalıştırılmalı, bulunan girdiler PR olarak eklenmeli.

### 6.3 Postgres gerektiren entegrasyon testleri
- Yaklaşım: build tag `//go:build integration` ve `HONEYPOT_TEST_DB_URL` ortam değişkeni. Değişken yoksa `t.Skip`.
- Yerel geliştirmede `testcontainers-go` (postgres modülü), CI'da GitHub Actions `services: postgres:16`. İkisi aynı test kodunu kullanabilir (URL'yi dışarıdan alan bir yardımcı ile).
- Her test kendi şemasında çalışmalı (`CREATE SCHEMA t_<rand>` ve `search_path`) ya da transaction rollback kullanılmalı.
- Kapsam: `database` CRUD ve COPY, `defense` iki örnek (web + decoy) arasında DB üzerinden ban yayılımı, orchestrator LAN modu (iki orchestrator aynı DB), web uçtan uca (`httptest.Server` + gerçek DB): login → csrf → admin uç noktaları → logout, yetki matrisi.
- Bu ortamda Docker ve Postgres olmadığı için entegrasyon testleri yerelde çalıştırılamadı. CI'da kurulmalı.

### 6.4 Yük ve dayanıklılık testleri
- Araç önerisi: HTTP decoy ve panel için `k6` ya da `vegeta`. SSH, Telnet ve ham TCP protokolleri için küçük bir Go yük aracı (`cmd/loadgen`: `golang.org/x/crypto/ssh` istemcisi, N eşzamanlı bağlantı, login denemesi, komut) yazılmalı. Alternatif olarak `ssh-audit`/`hydra` benzeri dış araçlar kullanılabilir.
- Senaryolar:
  1. 5.000 eşzamanlı SSH/TCP bağlantısı. Ölçülecekler: FD/goroutine sayısı, bellek, tarpit davranışı, `Stop` süresi.
  2. Olay seli (>1.000 olay/sn) ile logger kuyruk düşürme oranı ve DB batch gecikmesi.
  3. Erişilemeyen TCP SIEM hedefiyle olay seli. Beklenti: goroutine sayısı sınırlı kalmalı (S-10, şu an kalmıyor).
  4. Yük altında profil değişimi (`-race` ile derlenmiş ikili), S-03 regresyonu için.
  5. Login brute-force paralel burst testi. Beklenti: 5 denemeden sonra 429 (S-04).
- Metrikler `pprof` ve `runtime.NumGoroutine` ile toplanmalı, eşikler CI dışında gecelik işte doğrulanmalı.

### 6.5 Frontend (vitest)
- `vitest`, `@testing-library/react` ve `jsdom` eklenmeli, `package.json`'a `"test": "vitest run"` scripti konmalı.
- İlk hedef `src/utils.js` saf fonksiyonları: `buildRiskModel`, `classifyRisk`, `buildTimelineBuckets`, `alignTimelineWindowStart` (saat dilimi ve sınır durumları), `filterLogEvents`, `pathToPage`, `formatBytes`, `parseEventTime`.
- İkinci hedef `common.js` CSRF fetch sarmalayıcısı (`fetch` mock'u, token yenileme). Sonrasında bileşen duman testleri (Login, Settings yetki görünürlüğü).

### 6.6 Regresyon kontrol listesi (her PR'da)
- [ ] `gofmt -l` boş, `go vet ./...` temiz, (önerilen) `staticcheck ./...` temiz
- [ ] `go test -race -count=1 ./...` geçiyor, fuzz korpusu dahil
- [ ] Kapsam düşmedi (paket bazlı eşik; başlangıçta mevcut değerler taban alınmalı)
- [ ] Parser değiştiyse ilgili `FuzzXxx` en az 60 sn yerelde çalıştırıldı
- [ ] Firewall kuralı değiştiyse golden test güncellendi ve sıra gözden geçirildi
- [ ] Yeni handler eklendiyse yetki matrisi testine satır eklendi (anonim/viewer/admin)
- [ ] Profil/servis yaşam döngüsü değiştiyse orchestrator testleri ve `-race` altında profil değişimi testi geçiyor
- [ ] Gecelik: entegrasyon (Postgres), fuzz 5 dk/hedef, yük senaryoları 1-5

---

## 7. Önceliklendirilmiş yazım sırası

| Sıra | İş | İlgili ID | Gerekçe | Tahmini efor |
|---|---|---|---|---|
| 1 | SMB1 ve LDAP için regresyon ve fuzz testleri (kod düzeltmesiyle birlikte) | S-01, S-02 | Doğrulanmış, saldırgan tetikleyebilir hatalar | 0,5–1 gün |
| 2 | `SetProfile` race regresyon testi (`-race`, eşzamanlı bağlantı ve profil değişimi) | S-03 | Doğrulanmış yarış koşulu | 0,5 gün |
| 3 | CI iskeleti: gofmt, vet, `test -race`, kapsam raporu, fuzz korpusu | S-19 | Sonraki her şeyi korur | 0,5 gün |
| 4 | Tüm protokoller için fuzz hedefleri (6.2 listesi) | S-12, S-13 | Ucuz, yüksek getirili | 1–2 gün |
| 5 | Web arayüz ayrıştırması, ardından auth/session/CSRF/admin middleware httptest ve login paralel burst testi | S-04, S-05, S-06 | Panelin güvenlik sınırı | 2–3 gün |
| 6 | Firewall kural üretimini saf fonksiyona ayırma ve golden testler | S-11 | Yanlış sıra paneli kilitleyebilir ya da ban'ı etkisiz bırakabilir | 1 gün |
| 7 | Defense sync ve orchestrator kısmi başarısızlık/rollback testleri | S-07, S-08 | Dağıtık (LAN) mod doğruluğu | 1–2 gün |
| 8 | Logger `run`/`Close` ve SIEM forwarder (sınırlı eşzamanlılık) testleri | S-09, S-10 | Olay kaybı ve kaynak tüketimi | 1 gün |
| 9 | Postgres entegrasyon paketi (testcontainers ve CI servis konteyneri) | S-14, S-07 | Gerçek SQL davranışı | 2 gün |
| 10 | Yük aracı (`cmd/loadgen`) ve gecelik yük senaryoları | S-10, S-03, S-04 | Kapasite ve dayanıklılık | 2–3 gün |
| 11 | Frontend vitest kurulumu ve `utils.js` testleri | S-18 | Düşük risk, kolay kazanım | 1 gün |
| 12 | Python E2E betiğinin yeniden adlandırılması ve güvenli hale getirilmesi, uzun vadede Go E2E ile değiştirilmesi | S-17 | Yanıltıcı "yeşil" ve veri kaybı riski | 0,5 gün |
| 13 | TI base URL ve saat enjeksiyonu ile worker testleri, IP sınıflandırmanın tek fonksiyonda birleştirilmesi | S-15, S-16 | Bakım ve tutarlılık | 1 gün |

Hedef kapsam (öneri): 1. çeyrek sonunda toplam ≥%40. Parser ve defense/orchestrator/logger paketlerinde ≥%70, web'de ≥%50.
