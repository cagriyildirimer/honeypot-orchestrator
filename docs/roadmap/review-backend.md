# Backend İncelemesi (Go) — Yol Haritası Girdisi

İnceleyen: Kerem (Baş Backend Mühendisi) · Tarih: 2026-12-09 · Dal: `fix/audit-hardening` (HEAD `e04475f`)
Kapsam: `cmd/honeypot-daemon`, `services/orchestrator.go`, `services/base.go`, `database`, `defense`, `system`, `logger`, `web`, `ti`, `siem`, `config`.
Bu aşama yalnızca inceleme; kod dosyalarına dokunulmadı.

## Özet

1. `go build ./...` ve `go vet ./...` temiz, `go test -race ./internal/...` geçiyor. Yani bulgular derleme/vet seviyesinde değil; tasarım, yük altındaki davranış ve yaşam döngüsü kaynaklı.
2. En büyük risk `events` tablosunda: saklama (retention) yok ve `id SERIAL` (int4). 1000 olay/sn hızında yaklaşık 25 günde ID taşar, o andan sonra tüm olay yazımı durur.
3. Yoğun trafikte süreç kararlılığını üç şey tehdit ediyor: TCP accept döngüsünde bağlantı limiti yok ve EMFILE durumunda backoff'suz bir sıcak döngüye giriyor; SIEM forwarder her olay ve her hedef için sınırsız goroutine açıyor; analitik sorgular, olay yazımıyla aynı pgxpool'u `statement_timeout` olmadan paylaşıyor.
4. Web API'de sınırsız sorgular var (`/api/events?limit=-1`), istatistik önbelleği her 10 sn'de tam tablo taraması yapıyor, GeoIP çağrıları context'siz ve sıralı. Yetkilendirmede de bir açık var: rol düşürme, şifre değişikliği ve kullanıcı silme açık oturumları iptal etmiyor.
5. memory.md'deki alanıma ait maddelerin çoğu kapanmış (pool ayarı, oturum temizliği, AbuseScore tipi, audit tablosu). Kalanlar kısmi: indeksler bileşik değil, audit kapsamı eksik. Son commitlerde (e04475f, 8c96856, bdd29b3, d6154d8) yeni kalan sorunlar buldum (K-11, K-13, K-14, K-17, K-10).

## Doğrulama

| Komut | Sonuç |
|---|---|
| `go build ./...` | başarılı, çıktı yok |
| `go vet ./...` | temiz, uyarı yok |
| `go test -race ./internal/...` | tüm paketler `ok` (database, siem, profiles, udp paketlerinde test yok) |

Docker/Postgres erişimi yok. DB davranışıyla ilgili bulgular kod ve şema okumasına dayanıyor; EXPLAIN ile ölçülmedi.

## Önceliğe Göre Bulgu Tablosu

| ID | Önem | Alan | Başlık | Efor |
|---|---|---|---|---|
| K-01 | Kritik | database | `events`: saklama yok, `SERIAL` int4 taşması | M |
| K-02 | Kritik | services/base | TCP: bağlantı limiti yok, EMFILE'da sıcak döngü; UDP: datagram başına goroutine, sessiz ölüm | M |
| K-03 | Kritik | siem | Olay×hedef başına sınırsız goroutine; UDP'de her olayda dial | M |
| K-04 | Yüksek | database | Ingest ile analitik aynı havuzda; `statement_timeout` yok; `MaxConns=50` sabit, node sayısıyla çarpılınca `max_connections` aşılıyor | S |
| K-05 | Yüksek | web | `/api/events?limit=-1` sınırsız, 100000 üst sınır, derin OFFSET | S |
| K-06 | Yüksek | web | İstatistikler tam tablo taraması yapıyor; kilit altında DB ve dış HTTP çağrısı; hatada sıfırlar önbelleğe yazılıyor | M |
| K-07 | Yüksek | web | GeoIP `BulkLookup`: context'siz, sıralı, negatif önbellek yok | M |
| K-08 | Yüksek | web/auth | Rol düşürme, şifre değişikliği ve kullanıcı silme oturumları iptal etmiyor | S |
| K-09 | Yüksek | web/auth | `/api/csrf` kimlik doğrulamasız ve sınırsız map büyümesine açık; token oturuma bağlı değil | S |
| K-10 | Yüksek | logger | DB kesintisinde retry/spool yok; hata türü ayrılmıyor; olay başına senkron stdout | M |
| K-11 | Yüksek | cmd | Graceful shutdown sırası hatalı (orch.Stop, runCancel'dan önce); web Shutdown beklenmiyor | S |
| K-12 | Orta | web/SSE | AlertStreamer: LIMIT'siz sorgu, hatalar yutuluyor, oturum yalnızca bağlanırken kontrol ediliyor | S |
| K-13 | Orta | system | iptables `-w` yok (xtables kilit yarışı), IP başına lineer kural, exec timeout yok | M |
| K-14 | Orta | defense | Whitelist CIDR auto-ban'de dikkate alınmıyor, whitelist banı geçersiz kılmıyor | S |
| K-15 | Orta | web/auth | Login limitinde TOCTOU; PBKDF2 600k kimliksiz CPU DoS; kullanıcı adı zamanlama sızıntısı | S |
| K-16 | Orta | cmd/config | Varsayılan admin her açılışta geri yazılıyor; `admin123` varsayılan; düz metin şifre fallback'i | S |
| K-17 | Orta | ti | Worker'ın 30 sn ctx'i zenginleştirmede bitiyor, sonuçlar kaydedilemiyor; Tor listesi ağ I/O sırasında kilitli | S |
| K-18 | Orta | database | `initSchema` 10 sn içinde, `CONCURRENTLY` olmadan indeks kuruyor; migration versiyonlaması yok | M |
| K-19 | Orta | database | İndeks tasarımı: bileşik indeks yok, trigram yok, `src_ip` VARCHAR | M |
| K-20 | Orta | orchestrator | `applyState` o.mu altında iptables çalıştırıyor; status her poll'da o.mu ve DB'ye gidiyor; README'deki rollback yok | M |
| K-21 | Orta | web/database | Audit log kapsamı eksik (yalnızca 2 aksiyon), hatalar yutuluyor | S |
| K-22 | Orta | web/analyze | "24 saat" timeline son 5000 olaydan çıkarılıyor; IOC export LIMIT'siz; `MAX(service)` "son servis" değil | S |
| K-23 | Düşük | genel | `rows.Err()` kontrolleri eksik, scan hataları yutuluyor | S |
| K-24 | Düşük | web | Viewer rolü SIEM yapılandırmasını ve kullanıcı listesini okuyabiliyor; SIEM HTTP'de auth header desteği yok | S |
| K-25 | Düşük | web | `WriteTimeout=0` tüm API'ye uygulanıyor; JSON body limiti yok; `err.Error()` istemciye dönüyor | S |
| K-26 | Düşük | web | `formatEventMap` saldırgan kontrollü `details` anahtarlarını üst seviyeye yazıyor; satır başına ARP write-lock | S |
| K-27 | Düşük | genel | Ölü kod ve kullanılmayan config (`IsWhitelisted`, `HONEYPOT_LOG_PATH`, `HONEYPOT_SECRET_KEY`, durdurulamayan SIEM sync) | S |

Efor: S ≤ 1 gün, M 2–4 gün, L ≥ 1 hafta.

---

## Bulgu Detayları

### K-01 — Kritik — `events` tablosu: saklama yok, ID int4
- **Konum:** `backend/internal/database/database.go:59-68` (`id SERIAL PRIMARY KEY`). Kodun hiçbir yerinde `DELETE FROM events` yok (yalnızca `tests/test_threat_intel.py:139`).
- **Sorun:** `SERIAL` int4 olduğu için en fazla 2.147.483.647 değer alabilir. 1000 olay/sn'de yaklaşık 24,8 günde, 100 olay/sn'de yaklaşık 8 ayda taşar. Taşmadan sonra her INSERT/COPY `nextval: reached maximum value` hatası verir ve logger (K-10) tüm olayları düşürür. Saklama politikası olmadığından tablo sınırsız büyüyor, K-06'daki tam tablo sorguları da buna bağlı olarak giderek yavaşlıyor.
- **Öneri:** Önce `ALTER TABLE events ALTER COLUMN id TYPE BIGINT` ve `ALTER SEQUENCE events_id_seq AS BIGINT`. Büyük tabloda bu işlem tabloyu yeniden yazar, bakım penceresi veya yeni tabloya geçiş gerekir. Ardından zamana göre partition (`PARTITION BY RANGE (timestamp)`, günlük veya haftalık) ve `HONEYPOT_EVENT_RETENTION_DAYS` ile partition düşüren bir temizlik işi eklenmeli. Partition aşaması L sürerse ilk adım olarak saatlik toplu `DELETE ... WHERE timestamp < now()-interval` ve `LIMIT`'li döngü yeterli olur.
- **Efor:** M (BIGINT + basit retention), L (partitioning).

### K-02 — Kritik — Decoy servislerinde eşzamanlılık limiti yok
- **Konum:** `backend/internal/services/base.go:148-158` (Accept hatasında `continue`, bekleme yok), `:164-178` (bağlantı başına sınırsız goroutine), `:237-287` (tarpit bağlantıları süresiz açık kalıyor), `:418-426` ve `:432-445` (UDP).
- **Sorun:**
  - Bağlantı seli sırasında fd limiti dolunca `Accept` `EMFILE` döner. Döngü uyumadan `log.Printf` + `continue` yaptığı için bir çekirdeği %100 kullanır ve logu doldurur. fd tükenmesi aynı süreçteki pgxpool'un ve web sunucusunun yeni bağlantı açmasını da engeller (standart compose'da web ve decoy aynı süreçte).
  - Global veya IP başına bağlantı limiti yok. Banlı bir IP'den gelen her bağlantı tarpit'te süresiz tutuluyor ve her biri 2 olay yazıyor (`tarpit_hooked`/`released`).
  - UDP tarafında her datagram için ayrı goroutine açılıyor. Kaynak adres sahte olabildiği için bu, sınırsız goroutine'e açık bir yol. `ReadFromUDP` beklenmedik bir hata döndürürse döngü `return` ile çıkıyor ama `isRunning` true kalıyor; servis sessizce ölüyor ve panelde "running" görünmeye devam ediyor.
- **Öneri:** `net/http`'deki gibi geçici hatalarda üstel backoff (5 ms → 1 s). Servis başına semafor (ör. 1024) ve IP başına bağlantı sayacı (ör. 32) eklenmeli; limit aşılınca bağlantı hemen kapatılmalı ve olay örneklenerek loglanmalı. Tarpit'e de global üst sınır konmalı. UDP'de sabit boyutlu worker havuzu ve kanal kullanılmalı, kanal doluysa datagram düşürülmeli; okuma hatasında `isRunning=false` yapılıp olay loglanmalı.
- **Efor:** M

### K-03 — Kritik — SIEM forwarder: sınırsız goroutine
- **Konum:** `backend/internal/siem/forwarder.go:160-164` (her olay ve her hedef için `go ForwardTo`), `:179-187` (UDP'de her olayda yeni soket), `:193-245` (TCP: 3 deneme × (5 sn dial + 5 sn write) + 1 s/2 s uyku, goroutine başına yaklaşık 33 sn).
- **Sorun:** Saldırı seli sırasında SIEM hedefi yavaşlar veya düşerse, saniyede 1000 olayda aynı anda on binlerce goroutine ve eşzamanlı dial oluşur. Bellek ve fd tükenir, decoy süreci çöker. Olay sırası korunmuyor, geri basınç (backpressure) veya düşürme sayacı yok. `Forward` logger goroutine'inden çağrıldığı için sorunsuz görünüyor ama yük tamamen arka plana kayıyor.
- **Öneri:** Her hedef için tek worker ve sınırlı bir kanal (ör. 10k) kullanılmalı. Kanal doluysa olay düşürülüp sayaç artırılmalı. TCP'de tek kalıcı bağlantı ve toplu yazma, HTTP'de toplu POST (HEC uyumlu, yeni satırla ayrılmış), UDP'de tek ve kalıcı `net.Conn` kullanılmalı. Bekleme süresi context ile iptal edilebilir olmalı. `startSyncLoop` (`:285-291`) context almalı ve shutdown'da durmalı.
- **Efor:** M

### K-04 — Yüksek — Tek havuz, statement timeout yok, bağlantı bütçesi aşılıyor
- **Konum:** `backend/internal/database/database.go:34-36`. `docker-compose.yml` iki node çalıştırıyor (`honeypot-web` ve `honeypot-ti`), `docker-compose.lan.yml` üç node (web, decoy, ti).
- **Sorun:**
  - Logger'ın COPY'si, dashboard analitiği, AlertStreamer ve defense sync aynı havuzu kullanıyor. Yavaş analitik sorgular (K-05, K-06, regex araması) 50 bağlantıyı doldurursa logger'ın `Acquire` çağrısı 10 sn bekleyip düşüyor ve olaylar kayboluyor.
  - Hiçbir sorguda sunucu tarafı `statement_timeout` yok. İstemci kopmadığı sürece bir regex araması dakikalarca sürebiliyor.
  - `MaxConns=50` sabit kodlanmış ve URL'deki `pool_max_conns` değerini eziyor. LAN modunda 3×50=150, standart modda 2×50=100 bağlantı ediyor; Postgres'in varsayılan `max_connections=100` (3 tanesi superuser'a ayrılmış) değerini aşıyor ve "too many clients" hatası alınıyor.
- **Öneri:** Havuz boyutunu env veya URL'den okuyun (varsayılan 15–20). Ingest için ayrı küçük bir havuz ya da logger'a ayrılmış bağlantı kullanın. Analitik havuzunda `config.ConnConfig.RuntimeParams["statement_timeout"]="15s"` ayarlanmalı, ingest'te `0` kalabilir. Web handler'larına `context.WithTimeout` eklenmeli.
- **Efor:** S

### K-05 — Yüksek — `/api/events` sınırsız ve derin sayfalama
- **Konum:** `backend/internal/web/overview_handlers.go:630-648`. `limit=-1` geldiğinde LIMIT hiç eklenmiyor; üst sınır 100000; `page` 10.000.000'a kadar çıkabiliyor. `:720-738` (overview, `limit=-1` → 1000).
- **Sorun:** Viewer rolündeki herhangi bir kullanıcı `GET /api/events?limit=-1` ile tablonun tamamını belleğe çekebiliyor. Her satır `map` + `json.Unmarshal(details)` + `ResolveMAC` maliyeti taşıdığı için büyük bir tabloda OOM kaçınılmaz. Derin `OFFSET` Postgres'te bütün atlanan satırları taramak anlamına geliyor. Frontend Dashboard her 5 sn'de `/api/overview?limit=-1` çağırıyor (`frontend/src/components/Dashboard.js:11,16`), yani her poll'da 1000 satır işleniyor.
- **Öneri:** `limit=-1` kaldırılmalı, en fazla 500 olmalı. Keyset sayfalama kullanılmalı (`WHERE (timestamp,id) < ($ts,$id) ORDER BY timestamp DESC, id DESC LIMIT n`) ve yanıt `next_cursor` döndürmeli. Dashboard ham olay listesi yerine sunucu tarafında toplanmış timeline almalı (K-22 ile birlikte).
- **Efor:** S (backend), frontend uyumu ayrıca.

### K-06 — Yüksek — İstatistik sorguları ve önbellek kilidi
- **Konum:** `backend/internal/web/overview_handlers.go:465-624` (`getCachedStats`), `:670-711` (`HandleStats`, önbelleksiz), `:769-905` (filtreli overview, her istekte 6–8 sorgu).
- **Sorun:**
  - Önbellek her 10 sn'de `COUNT(*) FROM events`, iki tam tablo `GROUP BY`, bir şüpheli sayım ve gerekirse tarihsel `GROUP BY src_ip` çalıştırıyor. Bunların hepsi tam tablo taraması.
  - `statsMu`, DB sorguları ve `BulkLookup` (dış HTTP, K-07) boyunca tutuluyor. Bu sürede tüm overview istekleri sıraya giriyor.
  - Önbellek ilk isteğin `ctx`'ini kullanıyor. O istemci koparsa sorgular iptal oluyor, hatalar `_ =` ile yutuluyor ve 10 sn boyunca **sıfır değerler** önbellekte kalıyor.
  - Filtreli dalda top-IP sorgusu (`:819-830`) filtreyi uygulamıyor, panelle tutarsız sonuç veriyor.
- **Öneri:** Toplamları ingest sırasında artan sayaç tablosuna (`event_counters(service,event_type,day)`) ya da 1 dakikada bir yenilenen materialized view'a taşıyın. Toplam sayı için `pg_class.reltuples` tahmini yeterli. Önbelleği arka plandaki tek bir goroutine kendi timeout'lu context'iyle yenilemeli, istekler yalnızca okumalı (stale-while-revalidate). Hata durumunda önceki değer korunmalı. `HandleStats` da aynı önbelleği kullanmalı.
- **Efor:** M

### K-07 — Yüksek — GeoIP `BulkLookup` engelleyici ve sınırsız
- **Konum:** `backend/internal/web/utils.go:201-320` (context yok; her istekte yeni `http.Client`; 100'lük batch'ler sıralı; başarısız her IP için 2 ayrı 5 sn'lik fallback isteği), `:293-296` ve `:310-312` (5000'de tüm önbellek sıfırlanıyor). Çağıranlar: `analyze_handlers.go:154` (5000 olaydan çıkan tüm benzersiz IP'ler), `overview_handlers.go:190` (500 IP), `:578`, `:860`.
- **Sorun:** ip-api.com'un ücretsiz katmanı batch için dakikada 15 istek sınırı koyuyor. Limit aşılınca bütün IP'ler fallback'e düşüyor ve tek bir `/api/analyze` isteği N×10 sn sürebiliyor. "Unknown" sonuçlar önbelleğe alınmadığı için her istek aynı başarısız IP'leri tekrar soruyor. İstemci kopsa da istek iptal edilmiyor. Bunun yanında saldırgan IP listesi açık HTTP üzerinden üçüncü tarafa gidiyor (opsec açısından not).
- **Öneri:** GeoIP'yi TI worker'a veya yerel MaxMind GeoLite2 veritabanına taşıyın; web katmanı yalnızca `threat_intel_cache` ve geo tablosundan okusun. Bu yapılana kadar: `ctx` geçirin, istek başına toplam süreye üst sınır koyun (2 sn), negatif önbellek ekleyin (10 dk), önbelleği toptan sıfırlamak yerine LRU kullanın ve paket düzeyinde tek bir `http.Client` paylaşın.
- **Efor:** M

### K-08 — Yüksek — Oturumlar yetki değişikliğinde iptal edilmiyor
- **Konum:** `backend/internal/database/database.go:79-84` (rol `sessions` tablosunda kopya olarak tutuluyor), `:272-284`; `backend/internal/web/server.go:113-121` (`AdminMiddleware` oturumdaki rolü kullanıyor); `backend/internal/web/management_handlers.go:411-470` (silme), `:472-508` (şifre), `:510-547` (rol).
- **Sorun:** Admin'den viewer'a düşürülen, şifresi değiştirilen ya da silinen bir kullanıcının açık oturumu 24 saate kadar eski yetkilerle çalışmaya devam ediyor. Silinen bir admin hesabı bu süre boyunca yönetim API'sini kullanabiliyor. Şifre değişikliği, ele geçirilmiş bir oturumu sonlandırmıyor. Ek olarak `HandleChangeRole` rolü doğrulamıyor, herhangi bir string kabul ediyor.
- **Öneri:** `SessionMiddleware`, rolü `users` tablosundan JOIN ile okumalı (`SELECT s.*, u.role FROM sessions s JOIN users u USING(username)`). Böylece silinen kullanıcı otomatik olarak düşer. Şifre değişikliği, rol değişikliği ve silme sonrasında `DELETE FROM sessions WHERE username=$1` çalıştırılmalı. Rol `admin|viewer` ile sınırlanmalı. Oturum token'ı DB'de SHA-256 özeti olarak saklanmalı.
- **Efor:** S

### K-09 — Yüksek — CSRF token deposu
- **Konum:** `backend/internal/web/overview_handlers.go:52-66`, `backend/internal/web/server.go:81-90`, `:145` (kimlik doğrulamasız).
- **Sorun:** `GET /api/csrf` kimlik doğrulaması gerektirmiyor ve her çağrıda global map'e bir girdi ekliyor. Girdiler ancak 24 saat sonra siliniyor. Bu, kimliksiz bir bellek tüketme saldırısına açık; ayrıca her çağrı map'i kilit altında baştan sona dolaşıyor (O(n), toplamda O(n²)). Standart compose'da bu süreç decoy servislerini de barındırdığı için çökme honeypot'u da düşürür. Token oturuma bağlı değil, yani herhangi bir istemcinin aldığı token başka bir oturumda geçerli. memory.md'deki "tek kullanımlık CSRF" maddesi Python dönemine ait; Go sürümünde token tek kullanımlık değil.
- **Öneri:** Durumsuz (stateless) çözüm: `token = HMAC(secret, session_id)` ve doğrulama bu değerle karşılaştırılarak yapılır. Map tamamen kalkar. Alternatif olarak token `sessions` tablosunda bir kolonda tutulabilir. `/api/csrf` oturum istemeli. `HONEYPOT_SECRET_KEY` bu iş için kullanılabilir (şu an kullanılmıyor, bkz. K-27).
- **Efor:** S

### K-10 — Yüksek — Logger: dayanıklılık ve geri basınç
- **Konum:** `backend/internal/logger/logger.go:100` (olay başına senkron `log.Printf`), `:102-106` (kuyruk dolunca her düşen olay için bir log satırı, sayaç yok), `:178-199` (batch hata verince 100 olay tek tek ve her biri 10 sn timeout ile deneniyor). Kuyruk boyutu `cmd/honeypot-daemon/main.go:60`'ta 1000 olarak sabit.
- **Sorun:** d6154d8 kötü satırın tüm batch'i düşürmesini engelledi. Ancak bağlantı veya kesinti hataları da aynı yola giriyor: DB yeniden başlarken her batch'teki 100 olay tek tek başarısız olup kalıcı olarak düşüyor. Ağ asılı kalırsa tek bir batch 1000 sn'ye kadar bloke oluyor, kuyruk doluyor ve sonraki her şey düşüyor. Her olay ve her düşüş stdout'a yazılıyor; compose'da `logging` ayarı (max-size) olmadığından docker json logları diski doldurabilir. Düşen olay sayısı hiçbir yerde görünmüyor. `sanitizeValue` (`sanitize.go:70-72`) bilinmeyen tipleri (ör. `[]map[string]string`) temizlemeden geçiriyor; bunların içindeki NUL, satırın tek tek yazımda da düşmesine yol açar.
- **Öneri:** `pgconn.PgError` (veri hatası) ile bağlantı veya timeout hatası ayrılmalı. Bağlantı hatasında batch bellekte sınırlı süre tutulup üstel backoff ile yeniden denenmeli; isteğe bağlı olarak diske (jsonl spool) yazılmalı. Bu, `HONEYPOT_LOG_PATH`'e de gerçek bir anlam kazandırır. Düşen olaylar için atomik sayaç tutulmalı ve dakikada bir özet log basılmalı; değer `/api/status`'ta gösterilmeli. stdout loglaması örneklenmeli veya seviyeli olmalı. Kuyruk boyutu env'den okunmalı.
- **Efor:** M

### K-11 — Yüksek — Graceful shutdown sırası (e04475f sonrası kalan)
- **Konum:** `backend/cmd/honeypot-daemon/main.go:65-66` (`defer runCancel()`), `:80` (`defer orch.Stop()`), `:84-89` (web goroutine'i beklenmiyor); `backend/internal/web/server.go:227-237`.
- **Sorun:** Defer'lar LIFO çalıştığı için sıra `orch.Stop` → `runCancel` → `eventLogger.Close` → `db.Close` oluyor. Bunun sonuçları:
  1. `orch.Stop` içindeki `system.CleanupFirewall()` çalışırken defense sync döngüsü hâlâ aktif ve 15 sn içinde `blacklistFirewall.init()` ile zinciri ve ip6tables INPUT hook'unu yeniden kurabiliyor.
  2. Web sunucusu `runCancel` ile kapanmaya başlıyor ama `main` bunu beklemiyor; logger ve DB kapanırken in-flight handler'lar devam ediyor ve logladıkları olaylar sessizce kayboluyor.
  3. `srv.Shutdown` SSE bağlantılarını kapatmıyor (handler'lar `r.Context()`'i dinliyor, Shutdown bu context'i iptal etmiyor). Shutdown her zaman 5 sn timeout'a takılıyor.
  4. `log.Fatalf` (`:79`) defer'ları atlıyor.
- **Öneri:** Açık bir kapanış sırası kurun: sinyal → `runCancel()` → web `Shutdown` tamamlanana kadar bekle (`errgroup` veya `done` kanalı) → `orch.Stop()` → defense, TI ve SIEM goroutine'lerinin bitmesini bekle → `eventLogger.Close()` → `db.Close()`. SSE için `srv.RegisterOnShutdown` ile streamer'a kapanış sinyali verilmeli ya da `BaseContext` runCtx'e bağlanmalı. İkinci SIGINT gelince zorla çıkılmalı.
- **Efor:** S

### K-12 — Orta — AlertStreamer (SSE)
- **Konum:** `backend/internal/web/alert_streamer.go:81-84` (`WHERE id > $1` için LIMIT yok), `:105` (scan hatası yutuluyor), `:117-118` (`rows.Err()` yok), `:190` (`X-Accel-Encoding` yanlış başlık, doğrusu `X-Accel-Buffering: no`; nginx'te `proxy_buffering off` olduğu için şu an etkisiz), `:217-228` (yazma hataları ve yazma deadline'ı yok); `server.go:160`.
- **Sorun:** Saldırı seli sırasında 2 sn'lik pencere on binlerce satır olabiliyor ve tamamı belleğe çekilip tek mesajda yayınlanıyor. Çok sayıda farklı IP olduğunda "individual" alarmlar şişiyor. ID sırasının commit sırasıyla aynı olduğu varsayılıyor; LAN modunda birden fazla node yazdığında olay kaçırılabilir. Oturum yalnızca bağlantı kurulurken kontrol ediliyor: çıkış yapılmış ya da silinmiş bir kullanıcı akışı almaya devam ediyor. Kullanıcı başına SSE bağlantı sınırı yok.
- **Öneri:** `LIMIT 2000` + `maxID` ile ilerleme, gerisini özet alarmla verme. Alarm üretimini SQL'e taşıma (`GROUP BY src_ip HAVING`). Her ping'de (15 sn) `GetSession` ile oturumu yeniden doğrulama. Yazmalarda `http.NewResponseController(w).SetWriteDeadline` kullanma. Başlık adını düzeltme.
- **Efor:** S

### K-13 — Orta — Firewall: kilit yarışı ve ölçek (8c96856 sonrası kalan)
- **Konum:** `backend/internal/system/net_tuner.go:21-24` (`exec.Command`, `-w` yok, timeout yok), `:26-54` (hata dönüşleri yok sayılıyor); `backend/internal/system/blacklist_fw.go:98-144`.
- **Sorun:** `SetupFirewall` (orchestrator `applyState`) ile `blacklistFirewall.Sync` (defense döngüsü) farklı goroutine'lerden aynı anda iptables çalıştırabiliyor. `-w` olmadan biri "xtables lock" hatası alıyor. `SetupFirewall`'da bu hata yutulduğu için bir decoy portunun ACCEPT kuralı eksik kalabiliyor ve port DROP'a düşüyor. Ban kuralları IP başına bir satır: binlerce ban paket başına lineer eşleşme demek ve yeniden başlatmada `2N` fork gerekiyor (10k ban için dakikalar). Bu sürede `f.mu` ve defense sync döngüsü bloke kalıyor. `SetupFirewall` her `applyState`'te `HONEYPOT_INPUT`'u flush edip yeniden kuruyor; arada kısa bir süre zincir boş kalıyor ve INPUT'un varsayılan politikası geçerli oluyor.
- **Öneri:** Bütün çağrılara `-w 5` eklenmeli, `exec.CommandContext` ile timeout konmalı. Ban listesi için `ipset` (hash:net, `timeout` desteğiyle) ve tek bir `-m set --match-set` kuralı kullanılmalı. Kural seti `iptables-restore --noflush` ile atomik yüklenmeli. Firewall işlemleri tek bir paket düzeyindeki mutex ile serileştirilmeli.
- **Efor:** M

### K-14 — Orta — Whitelist semantiği (8c96856 sonrası kalan)
- **Konum:** `backend/internal/defense/defense.go:435` (whitelist için tam eşleşme map araması), `:139-157` (`IsBlacklisted` whitelist'e bakmıyor), `:318-328` (`DeleteFromWhitelist` girdiyi normalize etmiyor), `:444-454` (`hits` map'i).
- **Sorun:** `AddToWhitelist` CIDR kabul ediyor (`NormalizeTarget`) ama `RecordSuspiciousEvent` yalnızca tam IP ile arıyor. `10.0.0.0/8` whitelist'te olsa bile `10.1.2.3` auto-ban yiyebiliyor. Whitelist'teki bir IP, kapsayan bir blacklist CIDR'ı veya önceden konmuş bir ban tarafından hem tarpit'te hem iptables'ta engellenmeye devam ediyor. `::ffff:1.2.3.4` biçimiyle eklenen bir kayıt aynı biçimle silinemiyor. IPv6 saldırganı /64 içinde adres döndürerek hem auto-ban'den kaçabiliyor hem de `hits` map'ini şişirebiliyor. Auto-ban DB'ye yazılamazsa (`persistAutoBan`, `:479-481`) yeniden denenmiyor; sonraki sync bellekteki banı da siliyor.
- **Öneri:** Whitelist'i `whitelistNets []netip.Prefix` olarak tutup `Contains` ile kontrol etmek. `IsBlacklisted` ve `activeTargets` whitelist'i öncelikli saymalı. `DeleteFromWhitelist` de `DeleteFromBlacklist` gibi normalize etmeli. IPv6 sayacı /64 üzerinden tutulmalı, `hits` için üst sınır konmalı. Persist hatası yeniden denenmeli.
- **Efor:** S

### K-15 — Orta — Login limiti ve CPU
- **Konum:** `backend/internal/web/auth_handlers.go:30-52` (kontrol) ve `:60-64` (deneme kaydı PBKDF2'den sonra yapılıyor); `backend/internal/web/utils.go:24` (600k iterasyon).
- **Sorun:** Kontrol ile kayıt arasında kilit bırakılıyor. Aynı IP'den eşzamanlı N istek limiti tamamen aşıyor ve her biri yaklaşık 0,3–0,5 sn CPU harcıyor; bu, kimliksiz bir CPU DoS. Bilinmeyen kullanıcıda PBKDF2 hiç çalışmadığı için yanıt süresi kullanıcı adının var olup olmadığını ele veriyor.
- **Öneri:** Denemeyi kontrolle aynı kilit içinde, "pending" olarak sayın. Eşzamanlı PBKDF2 sayısını global bir semaforla sınırlayın (ör. `runtime.NumCPU()`). Bilinmeyen kullanıcıda sahte bir hash ile doğrulama yapın. Kullanıcı adı başına da limit ekleyin.
- **Efor:** S

### K-16 — Orta — Varsayılan admin ve şifre doğrulama
- **Konum:** `backend/cmd/honeypot-daemon/main.go:48-54`, `backend/internal/config/config.go:137-140`, `backend/internal/web/utils.go:42-44`.
- **Sorun:** `GetUser` herhangi bir hata döndürdüğünde `SaveUser` upsert ile admin'i env'deki şifreyle yeniden yazıyor. Paneldan silinen `admin` hesabı her yeniden başlatmada `admin123` ile geri geliyor. Geçici bir DB hatası da (sadece `ErrNoRows` değil) admin'in panelden değiştirdiği şifreyi sıfırlayabiliyor. Şifre tanımlanmamışsa varsayılan `admin123` oluyor, compose da aynı değeri kullanıyor ve ilk girişte şifre değiştirme zorunluluğu yok. `VerifyPassword`, `pbkdf2_sha256$` önekiyle başlamayan hash'leri düz metin ve sabit zamanlı olmayan bir karşılaştırmayla kabul ediyor.
- **Öneri:** Yalnızca `errors.Is(err, pgx.ErrNoRows)` durumunda ve `users` tablosu tamamen boşsa admin oluşturun; `INSERT ... ON CONFLICT DO NOTHING` kullanın. Env şifresi yoksa ya da `admin123` ise rastgele bir şifre üretip bir kez loglayın veya açılışı reddedin. Düz metin fallback'ini kaldırın; gerekiyorsa tek seferlik bir migration ile hash'leyin.
- **Efor:** S

### K-17 — Orta — TI worker zaman aşımı ve Tor listesi (bdd29b3 sonrası kalan)
- **Konum:** `backend/internal/ti/worker.go:37` (30 sn `dbCtx`), `:98` (zenginleştirme bu ctx ile), `:106` (kayıt da aynı ctx ile); `backend/internal/ti/enricher.go:46-136` (`queryGeoIPBulk` ctx almıyor, 50 IP için sırayla 10 sn'lik fallback'ler), `:138-144` (`LookupAddr` ctx'siz); `backend/internal/ti/ti.go:159-195` (ağ I/O sürerken write lock tutuluyor), `:197-207`.
- **Sorun:** Zenginleştirme 30 sn'yi aşınca bütün `SaveThreatIntel` çağrıları `context deadline exceeded` ile başarısız oluyor ve yapılan iş çöpe gidiyor; döngü 3 dk sonra aynı şeyi tekrarlıyor. Tor listesi 15 sn'lik indirme boyunca write lock altında tutuluyor ve `IsTorExit` çağıranlar bekliyor. İndirme başarısız olduğunda `torLastFetch` eski kalıyor; her `IsTorExit` çağrısı yeni bir goroutine başlatıyor ve bu goroutine'ler kilidi sırayla alıp her biri yeniden indirme deniyor. Gövde boyutuna sınır yok.
- **Öneri:** Zenginleştirme ve kayıt için ayrı context kullanın, her IP'yi sonucu gelir gelmez kaydedin. `queryGeoIPBulk` ve rDNS'e ctx geçirin. Tor yenilemesini `singleflight` ile yapın, indirmeyi kilit dışında tamamlayıp sonucu tek atamayla değiştirin. Hata durumunda `torLastFetch`'i ileri alın (1 saat backoff). Gövdeye `io.LimitReader` koyun.
- **Efor:** S

### K-18 — Orta — Şema migration'ı
- **Konum:** `backend/cmd/honeypot-daemon/main.go:37-40` (Connect ve initSchema için 10 sn), `backend/internal/database/database.go:69-72` (`CREATE INDEX` `CONCURRENTLY` değil), `:125-130` (her açılışta ALTER), `:133-139` (her açılışta `UPDATE events ...`, hata yutuluyor).
- **Sorun:** İndekssiz büyük bir veritabanından yükseltme yapılırken indeks oluşturma 10 sn'yi aşıyor; açılış hata verip `restart: unless-stopped` nedeniyle crash-loop'a giriyor. `CREATE INDEX` sürdüğü müddetçe `events` tablosuna yazım engelleniyor. Aynı DDL'i birden fazla node aynı anda çalıştırıyor. Şema sürümü tutulmuyor.
- **Öneri:** `schema_migrations` tablosu ve `pg_advisory_lock` ile tek node'un sırayla migration çalıştırması. İndeksler `CREATE INDEX CONCURRENTLY` ile (transaction dışında) kurulmalı. Migration için ayrı ve uzun bir timeout tanımlanmalı. Tek seferlik veri düzeltmeleri bir migration adımına taşınmalı. (`golang-migrate` veya `tern` de kullanılabilir.)
- **Efor:** M

### K-19 — Orta — İndeks tasarımı
- **Konum:** `backend/internal/database/database.go:64` (`src_ip VARCHAR(255)`), `:69-72`; sorgular: `overview_handlers.go:343-346` (`src_ip = $n` + `ORDER BY timestamp DESC`), `:352-397` (`ILIKE '%x%'` ve `~*` ile 5 kolon), `ti/worker.go:42-49`.
- **Sorun:** `service` ve `event_type` üzerindeki tek kolonluk indekslerin kardinalitesi düşük; filtreli ve sıralı sorgularda planner yine sıralama yapıyor. Yazma yoğun bir tabloda 5 indeks (PK + 4) gereksiz yazma yükü getiriyor. Arama ve regex sorgularının hepsi seq scan. Analyze sayfası `search=tarpit` ile 5 kolonu tarıyor (`frontend/src/components/Analyze.js:121`).
- **Öneri:** Bileşik indeksler: `(src_ip, timestamp DESC)`, `(event_type, timestamp DESC)`, `(service, timestamp DESC)`. Partition'a geçilirse `timestamp` için BRIN. Serbest metin araması için `pg_trgm` GIN indeksi (`summary`) eklenmeli ya da arama alanı kısıtlanmalı. Tarpit sorgusu `event_type IN (...)` filtresine çevrilmeli. Uzun vadede `src_ip` için `INET`. Değişikliklerin öncesi ve sonrası `EXPLAIN (ANALYZE, BUFFERS)` ile ölçülmeli; gerçek veriyle yapılmalı.
- **Efor:** M

### K-20 — Orta — Orchestrator kilidi ve status yolu (e04475f sonrası kalan)
- **Konum:** `backend/internal/services/orchestrator.go:210-223`, `:226-253` (HTTP isteği içinde ve o.mu altında `applyState`), `:326-402` (servis Stop/Start + iptables, hepsi o.mu altında), `:479-487` (`GetServicesStatus`: `context.Background`, 2–3 DB sorgusu; `readRunningServices` → `getDBState` ikinci kez okunuyor), `:370-372` (başlatma hatası sadece loglanıyor).
- **Sorun:** Profil değişimi sırasında `/api/status` ve `/api/overview` (her 5 sn'de poll ediliyor) o.mu üzerinde bloke oluyor ve dashboard donuyor. Status yolu istek context'ini kullanmadığı için istemci kopsa da DB çağrıları sürüyor. README "bir servis başlatılamazsa önceki profile geri dönülür (rollback)" diyor (`README.md:24`), ama kodda rollback yok; hata loglanıp devam ediliyor.
- **Öneri:** `applyState`'i tek bir worker goroutine'e taşıyın ve kanal üzerinden "desired state" gönderin; HTTP isteği yalnızca DB'ye yazıp hemen dönsün. Status bilgisi atomik bir snapshot (`atomic.Pointer`) üzerinden okunsun. İstek ctx'ini geçirin. Rollback ya uygulanmalı ya da README'den çıkarılmalı.
- **Efor:** M

### K-21 — Orta — Audit log kapsamı
- **Konum:** `backend/internal/web/management_handlers.go:68`, `:81` (yalnızca `change_profile` ve `toggle_service`, hata `_ =` ile yutuluyor). Whitelist/blacklist ekleme ve silme (`:98-206`), auto-blacklist (`:213-231`), SIEM ayarları (`:256-289`), kullanıcı oluşturma, silme, şifre ve rol işlemleri (`:368-547`) audit'e yazılmıyor; bunlar `events` tablosuna gidiyor, orada da kullanıcı adı yok. Başarısız login'ler de audit'e yazılmıyor.
- **Öneri:** Tüm admin mutasyonları için bir audit middleware ya da yardımcı fonksiyon; kayıtlarda aktör, IP ve hedef bulunmalı. Audit yazımı başarısız olursa loglanmalı. `audit_logs` için de saklama süresi ve sayfalama eklenmeli.
- **Efor:** S

### K-22 — Orta — Analyze doğruluğu
- **Konum:** `backend/internal/web/analyze_handlers.go:76-81` (`LIMIT 5000`), `:213-219` (24 saatlik timeline bu 5000 olaydan hesaplanıyor), `:291-305` (`queryIocs`: LIMIT yok, `MAX(service)` alfabetik en büyük değeri veriyor, "son servis" değil), `:397` (IPv6 adresleri `ipv4-addr` STIX pattern'ine yazılıyor).
- **Sorun:** Saldırı altında 5000 olay birkaç dakikalık veriye karşılık geliyor; "24 saat" timeline'ı ve ülke dağılımı yanıltıcı çıkıyor. IOC export'u tüm tabloyu tarıyor ve hepsini belleğe alıyor.
- **Öneri:** Timeline: `SELECT date_trunc('hour', timestamp), count(*) ... WHERE timestamp >= now()-'24h' GROUP BY 1`. MITRE sayımları SQL `CASE` ile yapılmalı. IOC export'u akış olarak (`rows` üzerinden doğrudan CSV/JSON encoder'a) yazılmalı; "son servis" için `DISTINCT ON (src_ip) ... ORDER BY timestamp DESC` kullanılmalı; IPv6 için `ipv6-addr` seçilmeli.
- **Efor:** S

### K-23 — Düşük — `rows.Err()` ve yutulan scan hataları
- **Konum:** `database.go:262-269`, `:345-351` (scan hatası `continue`), `:392-399`; `defense.go:221-229`, `:289-299`, `:349-362`; `analyze_handlers.go:90-95`, `:314-322`; `overview_handlers.go:146-155`, `:451-461`; `alert_streamer.go:101-118`.
- **Sorun:** Bağlantı yarıda koptuğunda eksik liste başarılı yanıt gibi dönüyor. Özellikle `defense.go:221-229`: whitelist sorgusu başarısız olursa boş whitelist kuruluyor ve bu durumda whitelist'teki IP'ler auto-ban'e açık kalıyor.
- **Öneri:** Her döngüden sonra `rows.Err()` kontrolü yapılmalı. Whitelist hatasında önceki durum korunmalı. `pgx.CollectRows` kullanılabilir.
- **Efor:** S

### K-24 — Düşük — Viewer yetki kapsamı ve SIEM kimlik doğrulaması
- **Konum:** `backend/internal/web/server.go:163-168` (viewer için `/api/settings/siem`, `/api/users`, `/api/settings` açık; `management_handlers.go:657-660` kullanıcı listesini döndürüyor); `backend/internal/siem/forwarder.go:20-28` (`SiemTarget`'ta token alanı yok), `:265-271`.
- **Sorun:** Viewer, SIEM hedeflerinin host ve portlarını ve kullanıcı listesini görebiliyor. Splunk HEC `Authorization` başlığı istediğinden şu anki HTTP hedefi HEC ile çalışmaz. Token alanı eklenirse viewer'dan gizlenmesi gerekecek.
- **Öneri:** Bu GET uçlarını admin'e taşıyın ya da hassas alanları maskeleyin. SIEM'e `auth_header` alanı eklenmeli, yalnızca yazılabilir olmalı (yanıtta maskelenmeli).
- **Efor:** S

### K-25 — Düşük — HTTP sunucu sertleştirmesi
- **Konum:** `backend/internal/web/server.go:194-200` (`WriteTimeout: 0` bütün rotalar için), `backend/internal/web/utils.go:78-80` (body limiti yok), birçok handler'da `err.Error()` istemciye dönüyor (ör. `overview_handlers.go:138`, `:652`).
- **Öneri:** Genel `WriteTimeout` 30 sn olmalı; SSE handler'ı `http.NewResponseController(w).SetWriteDeadline(time.Time{})` ile kendi istisnasını almalı. `http.MaxBytesReader(w, r.Body, 1<<20)` eklenmeli, `IdleTimeout` ve `ReadHeaderTimeout` tanımlanmalı. İç hata mesajları istemciye değil loga yazılmalı. `X-Forwarded-Proto` ve `X-Forwarded-Host` (`auth_handlers.go:97`, `overview_handlers.go:68-73`) yalnızca güvenilir proxy'den gelirse dikkate alınmalı (5a082b3 bunları kapsamamış).
- **Efor:** S

### K-26 — Düşük — `formatEventMap`
- **Konum:** `backend/internal/web/overview_handlers.go:417-429`, `backend/internal/web/utils.go:88-95`.
- **Sorun:** `details` içindeki saldırgan kontrollü anahtarlar (`src_mac`, `details` dışındaki her şey) üst seviye alanların üzerine yazıyor; saldırgan panelde görünen MAC'i değiştirebiliyor. Her satırda `ResolveMAC` çağrılıyor ve `loadArpTable` her çağrıda exclusive lock alıyor. LAN modunda web konteynerinin ARP tablosu decoy ağını yansıtmıyor.
- **Öneri:** `details` yalnızca alt nesne olarak dönmeli; frontend uyumu için gereken alanlar açıkça listelenmeli (allowlist). ARP önbelleğinin tazelik kontrolü RLock ile yapılmalı. MAC, olay yazılırken decoy node'da `details`'e eklenmeli.
- **Efor:** S

### K-27 — Düşük — Ölü kod ve kullanılmayan yapılandırma
- `backend/internal/defense/defense.go:268-273` `IsWhitelisted` hiçbir yerden çağrılmıyor.
- `HONEYPOT_LOG_PATH` / `events.jsonl` (`config.go:118-121`) hiçbir yere yazılmıyor; yalnızca panelde boyutu gösteriliyor (`management_handlers.go:551-557`), bu yüzden kullanıcı hep 0 bayt görüyor.
- `HONEYPOT_SECRET_KEY` (README `:82`) Go kodunda kullanılmıyor.
- `siem/forwarder.go:285-291` `startSyncLoop` context almıyor ve durdurulamıyor; `context.Background()` ile çalıştığından DB asılırsa takılı kalıyor.
- `services/analyzer.go:63-81` regex'ler her çağrıda yeniden derleniyor (kapsam sınırında, bilgi amaçlı).
- **Efor:** S

---

## Dokümantasyon Tutarsızlıkları (README.md)

| Satır | README'deki ifade | Gerçek durum |
|---|---|---|
| 12 | `honeypot-web` "FastAPI tabanlı" | Go (chi) — `backend/internal/web/server.go` |
| 12 | "Yetkisiz (non-root) çalışır" | `backend/Dockerfile`'da `USER` yok, konteyner root + `NET_ADMIN` ile çalışıyor |
| 13–14 | Ayrı `honeypot-decoy` ve `honeypot-system` servisleri, `SERVICE_REGISTRY` | Böyle servisler yok. Standart compose'da decoy, firewall ve web tek süreçte (`honeypot-web`) çalışıyor; kayıt yapısının adı `services.Registry` |
| 24 | Servis başlatılamazsa rollback yapılır | Rollback yok (K-20) |
| 37 | "Oturumlar JWT/Cookie bazlı" | JWT yok; DB'de tutulan opak token + cookie |
| 41 | Panel portu "varsayılan 80 veya 8080" | Panel `8000` (`frontend` 8000:80). 80 ve 8080 decoy HTTP portları |
| 55 | "Python ortamı kurmanıza gerek yoktur" | Backend Go; Python yalnızca `tests/` altında |
| 82 | `HONEYPOT_SECRET_KEY` | Kullanılmıyor (K-27) |
| memory.md §SIEM | "Syslog RFC 5424 formatı", "Splunk HEC" | Ham JSON + `\n` gönderiliyor; HEC için auth header desteği yok (K-24) |
| memory.md 27 | "CSRF token tek kullanımlık" | Go'da tek kullanımlık değil, oturuma bağlı değil (K-09) |

Ayrıca memory.md'deki dosya bağlantıları Windows yolları (`file:///c:/Users/...`) ve geçersiz.

---

## memory.md Maddelerinin Durumu

Açık maddeler (15). "Kapsam dışı" olanlar için yalnızca hızlı bir grep yaptım, derinlemesine incelemedim.

| # | Madde | Durum | Kanıt / not |
|---|---|---|---|
| 1.1 | `events` indeks eksikliği | **Kısmen çözüldü** | `database.go:69-72`'de 4 tek kolon indeksi var. Bileşik/trigram indeks, retention ve BIGINT eksik (K-01, K-19) |
| 1.2 | pgxpool yapılandırması | **Çözüldü, yeni sorun var** | `database.go:34-36`. Sabit 50 × node sayısı `max_connections`'ı aşıyor, statement timeout yok (K-04) |
| 1.3 | `CleanupExpiredSessions` zamanlayıcısı | **Çözüldü** | `server.go:204-225` (açılışta ve saatlik), ayrıca `GetSession` süresi dolan oturumu siliyor (`database.go:279-282`). Kalan: yetki değişiminde iptal yok (K-08) |
| 1.4 | FTP PASV soket sızıntısı | Kapsam dışı, büyük olasılıkla çözüldü | `ftp.go:76` Accept deadline 15 sn, `:122-123` ve `:285-287` Close. Servis sahibi doğrulamalı |
| 1.5 | HTTP header exploit taraması | Kapsam dışı, büyük olasılıkla çözüldü | `http.go:370` tüm header'lar üzerinde döngü var |
| 1.6 | `AbuseScore` tipi | **Çözüldü** | `ti/ti.go:28` `*int`; web `abuseScoreOf` int veya `null` döndürüyor (`overview_handlers.go:225-233,270-279`) |
| 2.1 | `profiles.go` ölü `HTTPProfile` | Kapsam dışı, **açık** | `profiles.go:10,49,66,107,148` hâlâ duruyor |
| 2.2 | SSH/Telnet kod tekrarı | Kapsam dışı, büyük olasılıkla çözüldü | `services/tcp/mock_shell.go` mevcut |
| 3.1 | Malware indirme boyut sınırı | Kapsam dışı, çözüldü | `payload_fetch.go:25,136` 5 MB `LimitReader` |
| 3.2 | Audit log tablosu | **Kısmen çözüldü** | Tablo `database.go:107-114`, API `server.go:176`. Yalnızca 2 aksiyon yazılıyor (K-21) |
| 4.1 | LLM tehdit analizi | Özellik, açık | Yol haritası maddesi |
| 4.2 | Telegram/Discord alarm botu | Özellik, açık | K-03'teki SIEM worker yapısının üstüne kurulmalı |
| 4.3 | Harita lazer çizgileri | Özellik, frontend | — |
| 4.4 | PCAP dökümü | Özellik, açık | NET_ADMIN gerekir; disk kotası ve retention zorunlu |
| 4.5 | MITRE ATT&CK etiketleme | **Kısmen yapıldı** | `analyze_handlers.go:19-69` sorgu anında eşliyor; olay yazılırken etiketlenmiyor, 5000 olay sınırına bağlı (K-22) |

## Önerilen Sıralama (yol haritası için)

1. **Sprint 1 (stabilite):** K-01 (BIGINT + basit retention), K-02, K-03, K-04, K-05, K-11
2. **Sprint 2 (güvenlik ve performans):** K-08, K-09, K-16, K-15, K-06, K-07, K-10
3. **Sprint 3 (doğruluk ve operasyon):** K-13 (ipset), K-14, K-17, K-18 (migration altyapısı), K-19 (EXPLAIN ile), K-20, K-12, K-21, K-22
4. **Sürekli:** K-23 … K-27, README düzeltmeleri. Yük testi ekleyin: decoy'lara bağlantı seli + dashboard poll + yavaş SIEM hedefi, `GODEBUG`/pprof ile goroutine ve fd sayımı.
