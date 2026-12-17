# Güvenlik Denetimi — Honeypot'un Kendisinin Ele Geçirilmesi (Saldırgan Gözüyle)

Hazırlayan: Murat (Güvenlik Denetçisi) · Tarih: 2026-12-09 · Dal: `fix/audit-hardening` (HEAD `e04475f`)
Kapsam: yalnızca inceleme. Proje dosyalarında değişiklik yapılmadı. PoC'ler `$TMPDIR/audit/backend` altındaki bir kopyada birim testi olarak çalıştırıldı; ağ servisi ayağa kaldırılmadı, canlı sisteme dokunulmadı.

## Özet (5 satır)

1. **En büyük risk panel:** Varsayılan `admin/admin123`, TLS'siz HTTP ve compose ile tüm arayüzlere yayın (`8000:80`, LAN'da `80:80`) birleşince internetteki/LAN'daki herkes yönetici olabilir (M-01, Kritik). Ayrıca AbuseIPDB anahtarı `origin/main` geçmişinde duruyor (M-02).
2. **Honeypot silah olarak kullanılabilir:** SSRF düzeltmesi iç ağı koruyor ama wget/curl hâlâ saldırganın seçtiği her açık URL'ye sınırsız GET atıyor. Honeypot üçüncü taraflara exploit taşıyabilir ve trafik büyütmesi yapabilir (M-03). İndirilen ve FTP ile yüklenen dosyalar disk kotası olmadan diske yazılıyor (M-04).
3. **Honeypot körleştirilebilir:** Bağlantı, satır uzunluğu ve SSH el sıkışması için hiçbir sınır yok (M-05). Olay kuyruğu dolunca kayıtlar sessizce atılıyor ve sahte kaynaklı UDP ile bu tetiklenebiliyor (M-06).
4. **Kaçış ve etki alanı:** Her decoy konteyneri Postgres **süper kullanıcı** parolasını (repoda sabit) taşıyor, root ve NET_ADMIN ile çalışıyor, config.yaml'a RW erişimi var. Decoy'da tek bir RCE olursa DB, panel ve yönetici hesabı da düşer (M-07).
5. **Önceki düzeltmeler büyük ölçüde sağlam:** DNS rebinding, redirect, IPv4-mapped, şema ve FTP PORT bypass'larının hepsi bloklanıyor. exec.Command'a saldırgan girdisi ulaşmıyor, path traversal yok. Açık kalanlar: tünel ve özel kullanım IPv6 aralıkları (M-17), Docker userland-proxy altında PORT ile host'a bağlanma (M-18) ve whitelist'in CIDR'ı yok sayması (M-10).

---

## 1. Route / Kimlik Doğrulama Tablosu

Kaynak: `backend/internal/web/server.go:144-187`. Panel API'si (`:8000`) host'a yayınlanmıyor ve yalnızca nginx üzerinden erişiliyor (`frontend/nginx.conf`). Ancak aynı Docker ağındaki her konteyner, LAN modunda decoy konteyneri de dahil, `honeypot-web:8000`'e doğrudan erişebiliyor.

| Metot | Yol | Auth | CSRF | Rol | Not |
|---|---|---|---|---|---|
| GET | `/healthz` | **Yok** | – | – | Bilgi sızdırmıyor |
| GET | `/api/csrf` | **Yok** | – | – | Her çağrı global map'e token ekliyor, sınırsız büyüyor (M-11) |
| POST | `/api/login` | **Yok** | **Yok** | – | Rate limit yarış koşuluna açık, IPv6 ile atlatılabiliyor (M-09); login CSRF mümkün |
| POST | `/api/logout` | **Yok** | **Yok** | – | Logout CSRF (düşük etki) |
| GET | `/api/session` | Oturum | – | viewer+ | |
| GET | `/api/status`, `/api/overview`, `/api/threat-intel`, `/api/analyze`, `/api/stats` | Oturum | – | viewer+ | |
| GET | `/api/events` | Oturum | – | viewer+ | `limit=-1` tüm tabloyu belleğe çekiyor (M-14) |
| GET | `/api/alerts/stream` (SSE) | Oturum | – | viewer+ | JSON ile kodlanıyor, SSE satır enjeksiyonu yok |
| GET | `/api/whitelist`, `/api/blacklist`, `/api/settings/auto-blacklist` | Oturum | – | viewer+ | |
| GET | `/api/settings/siem` | Oturum | – | viewer+ | SIEM hedefleri. Gizli veri alanı yok |
| GET | `/api/users`, `/api/settings` | Oturum | – | viewer+ | Kullanıcı listesi, kernel ve log yolu. `PasswordHash` `json:"-"` ile gizli |
| GET | `/api/ioc/csv`, `/api/ioc/stix`, `/api/audit-logs` | Oturum | – | **admin** | IOC zehirlenmesi (M-13) |
| POST | `/api/profile`, `/api/services/toggle` | Oturum | Var | **admin** | Audit log'a yazılan tek iki işlem bunlar |
| POST | `/api/whitelist`, `/api/whitelist/delete`, `/api/blacklist`, `/api/blacklist/delete` | Oturum | Var | **admin** | `0.0.0.0/0` ban'ı kabul ediliyor (M-16) |
| POST | `/api/settings/auto-blacklist`, `/api/settings/siem`, `/api/settings/siem/test` | Oturum | Var | **admin** | SIEM hedefi serbest host. Admin kaynaklı SSRF (düşük) |
| POST | `/api/users`, `/api/users/delete`, `/api/users/password`, `/api/users/role` | Oturum | Var | **admin** | Oturumlar iptal edilmiyor (M-08); rol doğrulanmıyor |

Kimlik doğrulama mekanizması:
- **JWT yok.** Oturum 32 bayt `crypto/rand` hex token ve DB'deki `sessions` tablosundan oluşuyor (`utils.go:395`, `database.go:286`). Login'de her seferinde yeni token üretildiği için **oturum sabitleme yok.**
- `HONEYPOT_SECRET_KEY` `setup.sh:49-71` tarafından üretiliyor ama **kodun hiçbir yerinde kullanılmıyor.** Bu yanlış bir güven hissi veriyor (bilgi).
- PBKDF2-SHA256, 600.000 iterasyon, 16 bayt tuz ve sabit zamanlı karşılaştırma kullanılıyor (`utils.go:23-68`). Bu yeterli. Ancak `pbkdf2_sha256$` öneki olmayan hash'ler **düz metin olarak karşılaştırılıyor** (`utils.go:42-44`, PoC: `VerifyPassword("admin123","admin123") == true`).
- CSRF: GET dışındaki isteklerde `X-CSRF-Token` başlığı zorunlu. Token oturuma bağlı değil, fakat CORS başlığı olmadığı için çapraz kökenden özel başlık gönderilemiyor. Pratikte koruyucu.
- Cookie: `HttpOnly` var, `SameSite=Lax` var. `Secure` yalnızca `X-Forwarded-Proto: https` gelirse ekleniyor ve nginx bu başlığı hiç set etmiyor, TLS de yok. Sonuç: **cookie her zaman Secure olmadan, düz HTTP üzerinden gidiyor** (`auth_handlers.go:97-105`, `nginx.conf:2`).

---

## 2. Bulgular (önceliğe göre)

Önem gerekçesi CVSS 3.1 vektörüne benzer biçimde verildi. Efor: S (< 1 gün), M (1-3 gün), L (> 3 gün / mimari).

### M-01 — Varsayılan yönetici kimlik bilgisi + TLS'siz, herkese açık panel — **Kritik**
- **Gerekçe:** AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H (yaklaşık 9.8). Honeypot tanımı gereği saldırgan çeken bir hosta kuruluyor.
- **Kanıt:**
  - Varsayılan değerler: `docker-compose.yml:57` ve `docker-compose.lan.yml:35` (`${HONEYPOT_AUTH_PASSWORD:-admin123}`), `config.yaml:13-14`, `config.go:135-140`, `.env.example:4`, `setup.sh:82-84` (boş Enter = admin123).
  - `cmd/honeypot-daemon/main.go:47-54` yönetici yoksa bu parolayla oluşturuyor. İlk girişte parola değişimi zorunlu değil, parola politikası da yok.
  - Panel tüm arayüzlere yayınlanıyor: `docker-compose.yml:95` (`8000:80`), `docker-compose.lan.yml:140` (`80:80`). nginx yalnızca `listen 80` dinliyor.
- **Saldırı:** Saldırgan, decoy'ları taradıktan sonra aynı hostta `:8000` veya `:80` portunda paneli buluyor ve `admin/admin123` ile giriyor. Bundan sonra şunları yapabiliyor:
  - Toplanan tüm kimlik bilgilerini ve IOC'leri okuyabilir.
  - `0.0.0.0/0` blacklist'iyle honeypot'u körleştirebilir.
  - SIEM hedefini kendi sunucusuna çevirip canlı olay akışını alabilir.
  - Kalıcı admin kullanıcıları ekleyebilir.
  - Ağ üzerinde dinleme yapan biri, parola yeniden kullanılmasa bile düz HTTP'deki session cookie'sini çalabilir.
- **Düzeltme:**
  1. Varsayılan parolayı tamamen kaldırın. `HONEYPOT_AUTH_PASSWORD` boşsa veya `admin123` ise daemon başlamasın, ya da rastgele parola üretip bir kez log'a yazsın.
  2. `setup.sh` parolayı zorunlu hale getirsin ve minimum uzunluk istesin.
  3. Paneli varsayılan olarak `127.0.0.1:8000:80` adresine bağlayın, uzak erişim SSH tüneli veya VPN ile olsun.
  4. nginx'te TLS (self-signed bile olsa) açın, `X-Forwarded-Proto` başlığını set edin, cookie'yi koşulsuz `Secure` yapın ve HSTS ekleyin.
  5. İlk girişte parola değişimini zorunlu kılın.
- **Efor:** M

### M-02 — AbuseIPDB API anahtarı git geçmişinde ve uzak depoda — **Yüksek**
- **Gerekçe:** C:H (üçüncü taraf hesabının kötüye kullanılması ve kota tüketimi). Depo herkese açıksa etkisi daha büyük.
- **Kanıt:** `git log -S` sonucuna göre anahtar ilk kez `fec7e8d` commit'inde eklenmiş, `c1b133b` ile kaldırılmış. `fec7e8d` commit'i `main`, `origin/main` ve `origin/feature/go-backend-fixes` dallarında yer alıyor. Anahtar 80 karakterlik bir hex değer ve `96e1…` ile başlıyor (rapora tam değer yazılmadı). Geçmişte ayrıca şunlar var:
  - `certs/dummy.pem`: RSA private key içeriyor (`a2007b7`/`27ba9e3`). Şu an kod tarafından kullanılmıyor.
  - `honeypot_orchestrator/services/.env`: yalnızca bir LAN IP'si içeriyor.
- **Düzeltme:**
  1. **Anahtarı hemen AbuseIPDB'de iptal edip yenisini alın.** Geçmişi temizlemek tek başına yeterli değil.
  2. İsteğe bağlı olarak `git filter-repo` ile geçmişi temizleyip force-push yapın ve klonlara bildirin.
  3. CI'a `gitleaks`/`trufflehog` ekleyin.
  4. `setup.sh` `.env` dosyasını `chmod 600` ile oluştursun ve `cat .env` ile parolayı ekrana basmasın (`setup.sh:102`).
- **Efor:** S

### M-03 — wget/curl emülasyonu honeypot'u açık internete karşı "kör SSRF / saldırı vekili" yapıyor — **Yüksek**
- **Gerekçe:** AV:N/AC:L/PR:N (SSH/Telnet'e girişin "2. denemede kabul" olması nedeniyle fiilen kimlik doğrulama yok), S:C (etki üçüncü taraflara geçiyor). Yasal ve itibar riski taşıyor.
- **Kanıt:** `services/tcp/payload_fetch.go:109-144` ve `:219-275`. İç adresler doğru şekilde engelleniyor. Ancak:
  - Herhangi bir açık IP, port ve yol için GET atılıyor.
  - Ne oturum başına, ne IP başına, ne de global hız ya da eşzamanlılık sınırı var.
  - Yanıt 5 MB'a kadar indiriliyor.
  - Özellik varsayılan olarak açık (`payloadFetchEnabled`, `:103-105`).
  - Benzer şekilde `analyzer.go:94-99` her HTTP "exploit" isteğinde abuse.ch'ye eşzamanlı ve önbelleksiz bir sorgu atıyor.
- **Saldırı:**
  1. Saldırgan `wget http://kurban/cgi-bin/..;${jndi:...}` gibi GET tabanlı exploit'leri, kaynak IP'si honeypot sahibi görünecek şekilde üçüncü taraflara iletebilir.
  2. Yaklaşık 40 baytlık bir komutla kurbandan 5 MB çektirilebilir. Bu yaklaşık 10⁵ kat bant genişliği büyütmesi demek. Paralel oturumlarla kurbanın egress trafiği tüketilebilir.
  3. LAN modunda kurumun dış IP'si ifşa olur ve honeypot'un gerçekten istek attığı anlaşılır (parmak izi).
- **Düzeltme:**
  1. `HONEYPOT_PAYLOAD_FETCH` varsayılan olarak `false` olsun.
  2. Açıksa:
     - IP başına ve global token-bucket uygulayın (örn. kaynak IP başına 3 indirme/saat, global 2 eşzamanlı).
     - Aynı URL'yi tekilleştirin.
     - Yalnızca 80/443/8080 portlarına izin verin.
     - Yol ve sorgu dizgesi exploit imzası içeriyorsa (`${`, `;`, `..`, `%`) indirmeyin, yalnızca loglayın.
  3. Uzun vadede indirmeyi ayrı bir sandbox egress'inden (ayrı konteyner veya Tor/VPN) yapın.
  4. MalwareBazaar sorgusunu asenkron hale getirin, önbelleğe alın ve hızını sınırlayın.
- **Efor:** M

### M-04 — Yakalanan payload'lar için disk kotası yok, host diski doldurulabiliyor — **Yüksek**
- **Gerekçe:** AV:N/AC:L/PR:N/A:H. `pgdata` aynı diskte olduğu için Postgres de durur ve honeypot tamamen körleşir.
- **Kanıt:**
  - `payload_fetch.go:169-187` her indirmeyi `/app/logs/captured_malware` altına yazıyor. Toplam boyut ve dosya sayısı için sınır yok. Dosya adı zaman damgası ve hash içerdiği için her farklı içerik ayrı dosya oluyor.
  - FTP: `ftp.go:391-456`. Girişi geçmek için iki kez PASS göndermek yeterli. Her `STOR` 5 MB'a kadar belleğe alınıp diske yazılıyor. Tek oturumda STOR döngüsü sınırsız.
  - Aynı anda N bağlantı açılırsa N × 5 MB RAM tüketiliyor.
- **Saldırı:** Saldırgan bir döngüde `PASV` + `STOR` ile rastgele 5 MB veri yükler. Dakikada GB'larca veri `honeypot_logs` volume'üne, yani host diskine yazılır.
- **Düzeltme:**
  - Global kota koyun (örn. 2 GB). Dolunca yalnızca hash ve metadata saklayın.
  - Kaynak IP başına günlük kota koyun.
  - İçerik hash'i ile tekilleştirin: aynı sha256 bir kez saklansın.
  - STOR verisini belleğe değil, `io.LimitReader` ile doğrudan geçici dosyaya akıtın.
  - Volume'ü ayrı bir dosya sistemi veya kota ile sınırlayın.
- **Efor:** M

### M-05 — Bağlantı ve kaynak sınırı yok: FD/bellek tüketimi ile decoy'lar ve panel çökertilebiliyor — **Yüksek**
- **Gerekçe:** AV:N/AC:L/PR:N/A:H. Standart modda decoy'lar ve panel **aynı süreçte** çalıştığı için OOM her şeyi birlikte öldürüyor.
- **Kanıt:**
  - `services/base.go:145-180`: her TCP bağlantısı için sınırsız goroutine açılıyor. Global ve IP başına bağlantı limiti yok.
  - `base.go:413-447`: her UDP datagramı için ayrı goroutine açılıyor.
  - `tcp/ssh.go:144-160`: `ssh.NewServerConn` öncesinde ve sonrasında **hiçbir deadline yok.** TCP açıp hiç bayt göndermeyen bağlantı sonsuza kadar FD tutuyor.
  - `ssh.go:277-300`: `readLine` sınırsız büyüyor.
  - `http.go:84-111`, `ftp.go:128-129`, `telnet.go:115-205`: `bufio.ReadString('\n')` uzunluk sınırı olmadan çalışıyor. Satır sonu göndermeden 10-300 saniye boyunca veri akıtmak belleği doldurur.
  - `base.go:237-287`: tarpit, kara listedeki IP'nin bağlantılarını süresiz açık tutuyor. Saldırgan bunu FD tüketmek için kullanabilir.
  - Kalıcı ve büyüyen map'ler: `ssh.go:22-27` (`attempts`, `virtualFiles`), `ftp.go:24`, telnet `attempts`. Bunlar hiç temizlenmiyor.
- **Not:** Protokol dayanıklılığı Deniz'in kapsamında. Buradaki güvenlik etkisi şu: saldırgan izlenmeden önce honeypot'u kapatabilir.
- **Düzeltme:**
  - `netutil.LimitListener` veya semafor ile global eşzamanlı bağlantı sınırı koyun (örn. 2000). IP başına da sınır koyun (örn. 20).
  - SSH için handshake deadline'ı (10 sn) ve oturum boşta kalma deadline'ı ekleyin.
  - Tüm satır okuyucularda maksimum satır uzunluğu kullanın (`bufio.Scanner` + `Buffer(…, 8 KiB)`).
  - Tarpit'i IP başına 1-2 bağlantıyla sınırlayın.
  - Map'leri TTL'li LRU ile değiştirin.
  - UDP için worker pool kullanın.
- **Efor:** M

### M-06 — Olay kuyruğu taşınca kayıtlar sessizce atılıyor; sahte kaynaklı UDP ile "körleştirme" — **Yüksek**
- **Gerekçe:** AV:N/AC:L/PR:N/I:H (asıl saldırının kaydı kaybolur, yani denetim izi bütünlüğü bozulur).
- **Kanıt:**
  - `logger/logger.go:176-180`: kuyruk kapasitesi 1000 (`main.go:62`) ve dolunca `default:` dalında olay düşürülüyor.
  - Hem UDP decoy'ları (`base.go:449-476`, DNS/LLMNR/NBNS) hem de her TCP `connection` olayı bu kuyruğa yazıyor. Kaynak başına hız sınırı yok.
  - `events` tablosu için saklama veya silme politikası yok (`grep "DELETE FROM events"` boş döndü).
- **Saldırı:** Saldırgan sahte kaynak IP'li yoğun bir UDP 137/5355/1053 trafiği başlatır. Kuyruk dolar ve aynı anda yaptığı gerçek SSH oturumunun `ssh_command` olayları DB'ye ve SIEM'e hiç ulaşmaz. Uzun vadede `events` tablosu ve disk şişer.
- **Düzeltme:**
  - Olay türü ve kaynak IP bazında örnekleme ve toplama yapın. Örneğin aynı (ip, tür) için saniyede en fazla N olay yazılsın, gerisi sayaçla özetlensin.
  - Yüksek değerli olaylar (`login_success`, `*_command`, `captured_payload`) için ayrı ve öncelikli bir kuyruk kullanın.
  - Düşürülen olayları sayan bir metrik ve uyarı ekleyin.
  - Saklama politikası ekleyin (örn. 90 gün ve partition).
- **Efor:** M

### M-07 — Decoy ele geçirilirse etki alanı çok geniş (DB süper kullanıcısı, root, NET_ADMIN, RW config) — **Yüksek** (ön koşullu)
- **Gerekçe:** AV:N/AC:H/PR:N/S:C/C:H/I:H/A:H. Ön koşul decoy'da bir RCE. Go bellek güvenli olduğu için olasılık düşük, ama honeypot'un tehdit modelinin merkezinde tam olarak bu senaryo var.
- **Kanıt:**
  - DB parolası her yerde sabit ve repoda: `docker-compose*.yml` (`honeypot_password`, satır 9/55/80 ve lan 9/33/80/125) ile `config.go:114`. `POSTGRES_USER` imajın varsayılanı olduğu için **süper kullanıcı.** Bu kullanıcıyla `COPY … TO PROGRAM` çalıştırılıp Postgres konteynerinde komut yürütülebilir.
  - Decoy konteynerleri `HONEYPOT_DB_URL` taşıyor. Ele geçirilen bir decoy `users` tablosuna kendi PBKDF2 hash'iyle `role='admin'` kaydı yazabilir ve paneli devralır. Ayrıca `blacklist`, `whitelist` ve `siem_config` değerlerini değiştirebilir.
  - Standart modda decoy'lar ve panel **aynı süreç ve konteynerde** çalışıyor (`docker-compose.yml:15-63`). Decoy kodunda bir hata panel sürecinin hatası demek.
  - LAN modunda decoy konteyneri hem macvlan'a hem de `default` ağına bağlı (`docker-compose.lan.yml:105-108`). Buradan `honeypot-web:8000` (nginx'i atlayarak, `X-Real-IP` sahtelenebilir, bkz. M-09) ve `postgres:5432` adreslerine erişebiliyor.
  - `backend/Dockerfile`'da `USER` direktifi yok, yani süreç root olarak çalışıyor. `cap_add: NET_ADMIN` ve varsayılan `NET_RAW` ile Docker köprüsünde ARP spoofing ve trafik dinleme mümkün. nginx→web trafiği düz HTTP olduğu için session cookie'leri bu yolla toplanabilir.
  - `./config.yaml:/app/config.yaml` RW olarak bağlanmış (`docker-compose.yml:63/86`, lan `61/104/131`). Konteynerden host dosyası değiştirilebilir ve bu kalıcılık sağlar.
  - Çıkış (egress) için hiçbir filtre yok. `SetupFirewall` yalnızca INPUT zincirine kural ekliyor (`system/net_tuner.go:26-54`).
- **Düzeltme:**
  1. Decoy'lar DB'ye doğrudan yazmasın. Olayları append-only bir kanal (Unix socket/HTTP + HMAC ya da yalnızca `INSERT ON events` yetkili ayrı bir rol) üzerinden göndersin. En azından ayrı DB rolleri oluşturun:
     - `decoy_writer`: yalnızca `INSERT events` ve `SELECT blacklist/whitelist/system_settings`.
     - `web`: tam yetki ama süper kullanıcı değil.
  2. DB parolasını `.env` dosyasından alın, `setup.sh` rastgele üretsin.
  3. Standart modda da decoy ve web'i ayrı konteynerlere bölün (LAN modundaki gibi).
  4. Decoy için ayrı bir ağ tanımlayın: yalnızca DB'ye yazma yolu olsun, web'e erişim olmasın.
  5. `USER 65532` kullanın, `cap_drop: [ALL]` ekleyip yalnızca gerekenleri geri verin (NET_ADMIN gerekiyorsa iptables'ı ayrı bir init/sidecar konteynere taşıyın), `read_only: true` ve `no-new-privileges` ayarlayın.
  6. `config.yaml:ro` bağlayın.
  7. Egress'i yalnızca DB ve (açıksa) fetch proxy'si ile sınırlayın.
- **Efor:** L (Burak'ın dağıtım incelemesiyle çakışıyor. Güvenlik açısından öncelik: 2 → 6 → 1 → 3/4/5.)

### M-08 — Parola/rol değişimi ve kullanıcı silme mevcut oturumları iptal etmiyor; rol oturumda önbellekte tutuluyor — **Orta**
- **Gerekçe:** AV:N/AC:L/PR:L/C:H/I:H, ama ön koşul olarak bir oturumun çalınmış olması gerekiyor.
- **Kanıt:**
  - Rol login anında `sessions.role` alanına yazılıyor (`database.go:286-295`) ve `GetSession` (`:272-284`) yetkiyi `users` tablosundan değil bu alandan okuyor.
  - `HandleChangePassword` (`management_handlers.go:472-508`), `HandleChangeRole` (`:510-547`) ve `HandleDeleteUser` (`:411-470`) oturumlara hiç dokunmuyor.
  - Oturum 24 saat mutlak süreli ve boşta kalma zaman aşımı yok.
- **Saldırı:** Session cookie'si çalınmış bir yönetici (bkz. M-01, düz HTTP) parolasını değiştirse ya da hesabı silinse bile saldırgan 24 saat boyunca admin olarak kalır. Viewer'a düşürülen bir yönetici de 24 saat admin yetkisini korur.
- **Düzeltme:**
  - `SessionMiddleware` rolü her istekte `users` tablosundan okusun (JOIN), kullanıcı yoksa 401 dönsün.
  - Parola, rol değişimi veya silmede `DELETE FROM sessions WHERE username=$1` çalıştırın.
  - 30 dakikalık boşta kalma zaman aşımı ekleyin.
  - Parola değişiminde mevcut parolayı isteyin.
  - Rolü `admin|viewer` ile doğrulayın.
- **Efor:** S

### M-09 — Login rate limit atlatılabiliyor (yarış koşulu, IPv6 rotasyonu, Docker ağından X-Real-IP) ve kullanıcı adı zamanlama kahini — **Orta**
- **Gerekçe:** AV:N/AC:L/PR:N/C:L. M-01 ile birlikte etkisi artıyor.
- **Kanıt:**
  - `auth_handlers.go:30-52`: sayaç kilit altında okunuyor ve kilit bırakılıyor. Başarısız deneme ancak yaklaşık 170 ms süren PBKDF2'den sonra yazılıyor (`:60-66`). Bu sürede gelen eşzamanlı istekler 5'lik limiti aşar ve **aynı zamanda sınırsız CPU harcatır** (PoC'de 2 × PBKDF2 = 348 ms ölçüldü).
  - Anahtar tam IP adresi. IPv6'da bir /64 içinden adres değiştirmek limiti sıfırlar.
  - `client_ip.go:15-18`: varsayılan güvenilir proxy listesi **tüm RFC1918 aralığı.** PoC: `resolveClientIP("172.18.0.5:5555","1.2.3.4")` çağrısı `1.2.3.4` döndürüyor. Aynı Docker ağındaki her konteyner (örn. M-07'deki decoy) `X-Real-IP` başlığını değiştirerek limiti sınırsız atlatabilir ve log'a sahte IP yazabilir.
  - Kullanıcı bulunamazsa PBKDF2 hiç çalışmıyor (`:60-61`). Yanıt süresindeki yaklaşık 170 ms fark geçerli kullanıcı adlarını ele veriyor.
  - Başarısız login, `Dashboard login failed for <username>` özeti ile `events` tablosuna yazılıyor. İstek gövdesi için boyut sınırı yok (`DecodeJSON`, `utils.go:78`). Önde nginx'in 1 MB varsayılan limiti var, ama Docker ağından gelen doğrudan erişimde bu limit uygulanmıyor.
- **Düzeltme:**
  - Deneme sayacını PBKDF2'den **önce** artırın (rezervasyon), başarılı olursa silin.
  - IPv6'yı /64 önekine göre anahtarlayın, ayrıca kullanıcı adı bazlı limit ekleyin.
  - Eşzamanlı login için global bir semafor koyun (örn. 4).
  - Bilinmeyen kullanıcı için sahte bir hash'e karşı PBKDF2 çalıştırın.
  - `HONEYPOT_TRUSTED_PROXIES` varsayılanını yalnızca nginx konteynerinin adresi yapın. Compose'ta frontend'e sabit IP verip env ile geçirin.
  - `http.MaxBytesReader` ile gövdeyi 1 MB'a sınırlayın.
- **Efor:** S

### M-10 — Whitelist CIDR girdileri autoban'da yok sayılıyor; yönetici IP'si için koruma yok — **Orta**
- **Gerekçe:** A:L/I:L. Meşru tarayıcılar veya iç ağ banlanabiliyor.
- **Kanıt:**
  - `defense/defense.go:435`: `ds.whitelist[ip]` ile tam eşleşme yapılıyor. `NormalizeTarget` ise CIDR'ı kabul ediyor (`:117-121`).
  - PoC: `10.0.0.0/8` whitelist'teyken `10.1.2.3` adresi 3 `login_attempt` olayından sonra banlandı.
  - `DeleteFromWhitelist` girdiyi normalize etmiyor (`:318-328`).
  - Autoban özel, Docker köprüsü veya gateway adreslerini hariç tutmuyor (yalnızca loopback ve unspecified hariç, `:423-427`). Docker userland-proxy veya hairpin NAT kullanılıyorsa tüm saldırganlar gateway IP'si (örn. `172.18.0.1`) olarak görünür. Bu IP banlanınca decoy herkese kapanır.
  - Olumlu taraf: autoban varsayılan olarak kapalı, UDP olayları sayılmıyor ve yalnızca TCP el sıkışması tamamlanmış olaylar dikkate alınıyor (`base.go:299-304`). Panel login hataları autoban'ı tetiklemiyor. Panel trafiği decoy'un iptables zincirinden geçmiyor (LAN'da farklı namespace, standart modda web portu blacklist'ten önce ACCEPT ediliyor: `net_tuner.go:41-45`). Bu nedenle yöneticinin IP'si decoy'a saldırı yapmadığı sürece panelden kilitlenmiyor.
- **Düzeltme:**
  - Whitelist'i `[]netip.Prefix` olarak da tutup `Contains` ile kontrol edin.
  - Docker ağı ve gateway aralıkları ile `HONEYPOT_LAN_IP`'nin gateway'i için kodda sabit "asla banlama" listesi oluşturun.
  - Panelde "kendi IP'mi whitelist'e ekle" kısayolu ekleyin.
- **Efor:** S

### M-11 — Kimlik doğrulamasız `/api/csrf` ile bellek/CPU tüketimi — **Orta**
- **Gerekçe:** AV:N/AC:L/PR:N/A:H (panel kullanılamaz hale gelir).
- **Kanıt:** `web/overview_handlers.go:52-66`. Her çağrıda global map'e bir token ekleniyor ve kilit altında **tüm map dolaşılıyor**, yani maliyet O(n²). PoC'de 20.000 çağrı sonucunda map boyutu 20.000'e çıktı ve toplam 4,8 sn sürdü. Çağrılar ilerledikçe her istek, ve CSRF kontrolü yapan tüm POST'lar, aynı mutex üzerinde yavaşlıyor. Token'lar 24 saat yaşıyor.
- **Düzeltme:**
  - CSRF token'ını oturuma bağlayın: login'de üretip `sessions` tablosunda saklayın veya `HMAC(session_id)` kullanın. Kimlik doğrulaması olmadan token vermeyin.
  - Ya da double-submit cookie kullanın.
  - Temizliği ayrı bir ticker ile yapın.
- **Efor:** S

### M-12 — Panelde CSP/güvenlik başlığı yok; backend saldırgan verisini ham iletiyor (XSS zinciri) — **Orta**
- **Gerekçe:** Elif'in XSS bulgularının etkisini artırıyor. Kendi başına bir açık değil.
- **Kanıt:**
  - API yanıtları `encoding/json` ile üretiliyor (`<`, `>` ve `&` karakterlerini `<` vb. olarak kaçırıyor). `Content-Type: application/json; charset=utf-8` ve `nosniff` set ediliyor (`server.go:133-140`, `utils.go:70-76`). SSE yanıtları da JSON. **Bu yüzden API yanıtının kendisi doğrudan XSS üretmiyor.**
  - Ancak saldırgan verisi ham olarak saklanıp iletiliyor: kullanıcı adı, parola, komut, HTTP yolu/UA, `filename` (`http.go:536-546` URL'nin son parçasını filtrelemeden alıyor), DNS adı. `sanitizeText` yalnızca NUL ve geçersiz UTF-8'i düzeltiyor. ANSI/CRLF korunuyor (PoC: `"root\x1b[2J\x1b]0;pwn\a\r\nFAKE EVENT"` olduğu gibi saklandı).
  - Güvenlik başlıkları yalnızca `/api` yanıtlarında var. SPA'yı sunan nginx (`frontend/nginx.conf`) **hiçbir başlık eklemiyor**: CSP, X-Frame-Options ve Referrer-Policy yok, `server_tokens` açık. Panel çerçeve içine alınabiliyor (clickjacking).
  - `X-XSS-Protection` başlığı artık kullanımdan kalktı.
  - GeoIP verisi düz HTTP üzerinden `ip-api.com`'dan çekiliyor (`utils.go:247`, `:363`). Ağ yolundaki biri `city`/`isp`/`org` alanlarına içerik enjekte edebilir. Bu da panele ulaşan ikinci bir güvenilmeyen veri kaynağı.
  - stdout log'ları `%q` ile kaçırıldığı için güvenli (`logger.go:173-174`). SIEM çıkışı JSON satırı olduğu için CRLF/ANSI `\r\n`/`\u001b` olarak kaçırılıyor (`siem/forwarder.go:169-173`), satır enjeksiyonu yok.
- **Düzeltme:**
  - nginx'e sıkı bir CSP ekleyin (`default-src 'self'; script-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'none'`), ayrıca `X-Frame-Options DENY`, `Referrer-Policy no-referrer` ekleyin ve `server_tokens off` yapın.
  - Kontrol karakterlerini (C0/C1, ESC) log'a yazmadan önce `\xNN` biçimine çevirin. Hem psql/terminal görüntülemesi hem de CSV için gerekli.
  - Saldırgan alanlarına uzunluk sınırı koyun (örn. 4 KiB).
  - GeoIP için HTTPS kullanın veya yerel bir MaxMind DB'ye geçin.
- **Efor:** S

### M-13 — IOC/STIX dışa aktarımı zehirlenebiliyor (sahte UDP kaynakları + panel login hataları) — **Orta**
- **Gerekçe:** S:C/I:L. Dışa aktarım bir blok listesine besleniyorsa saldırgan, seçtiği meşru IP'leri (DNS çözücüleri, iş ortakları, yöneticinin IP'si) başkalarına banlatabilir.
- **Kanıt:** `web/analyze_handlers.go:289-305` `src_ip` alanı dolu olan **tüm** olayları "Malicious Attacker IP" olarak STIX indicator'a dönüştürüyor (`:377-410`). Buna dahil olanlar:
  - UDP decoy olayları (kaynağı sahtelenebilir, `base.go:478-487`).
  - `web/login_failed` olayları, yani yöneticinin yanlış yazdığı parolalar.
  - Docker gateway adresleri.
  - STIX pattern'i IPv6 adresleri için bile `ipv4-addr` kullanıyor.
- **Düzeltme:**
  - IOC'yi yalnızca TCP el sıkışması tamamlanmış ve şüpheli tür listesindeki olaylardan üretin.
  - `service='web'` olaylarını, özel ve Docker aralıklarını hariç tutun.
  - IPv6 için `ipv6-addr` kullanın.
  - Güven skoru ekleyin.
- **Efor:** S

### M-14 — Yetkili kullanıcıdan DoS ve bilgi ifşası (viewer) — **Düşük**
- `overview_handlers.go:626-636`: `GET /api/events?limit=-1` tüm `events` tablosunu belleğe alıp JSON'a çeviriyor. Tablo sınırsız büyüdüğü için (M-06) tek bir viewer isteği OOM'a yol açabilir. Düzeltme: üst sınırı 1000 yapın ve `-1` değerini kaldırın.
- `getDisplayHost` (`overview_handlers.go:68-73`) `X-Forwarded-Host` başlığına güveniyor (yansıtma, düşük etki).
- `/api/settings` viewer'a kernel sürümü, log yolu ve tüm kullanıcı listesini veriyor. Viewer'a özel kısıtlı görünüm önerilir.
- **Efor:** S

### M-15 — Audit log eksik: güvenlik açısından kritik yönetici işlemleri kaydedilmiyor — **Düşük/Orta**
- **Kanıt:** `SaveAuditLog` yalnızca profil değişimi ve servis aç/kapa işlemlerinde çağrılıyor (`management_handlers.go:68,81`). Kullanıcı oluşturma/silme, parola ve rol değişimi, whitelist/blacklist, SIEM ve autoban ayarları `events` tablosuna "web" olayı olarak yazılıyor. Bu tablo saldırganın şişirip kuyruğunu taşırabileceği (M-06) ve IOC'ye karışan (M-13) tablo. Login olayları da audit tablosunda değil.
- **Düzeltme:** Tüm admin POST'larını ve login başarı/hata olaylarını `audit_logs` tablosuna (kullanıcı, IP, eski ve yeni değer) yazın. Gerekirse audit tablosunu append-only bir DB rolüyle koruyun.
- **Efor:** S

### M-16 — Blacklist'te "her şeyi banla" girdileri ve güvenli olmayan kapsamlar kabul ediliyor — **Düşük**
- **Kanıt:** PoC: `NormalizeTarget("0.0.0.0/0")` ve `"::/0"` kabul ediliyor (`defense.go:117-121`). Bu girdiler decoy'un tüm girişini düşürüyor. Yöneticinin bir yazım hatası veya çalınmış bir admin oturumu (M-01/M-08) honeypot'u tamamen körleştirir. MAC ile ban hem iptables hem ip6tables'a uygulanıyor. Docker gateway MAC'i banlanırsa yine herkes kesilir.
- **Olumlu:** exec.Command'a kabuk olmadan argv veriliyor. Hedefler `netip`/`net.ParseMAC` ile yeniden doğrulanıyor (`system/blacklist_fw.go:66-89`). PoC'de `"-j ACCEPT"`, `"1.2.3.4 -j ACCEPT"`, `"--flush"` ve `"1.2.3.4;id"` girdilerinin hepsi reddedildi. **Argüman enjeksiyonu yok.**
- **Düzeltme:** IPv4 için /8'den geniş, IPv6 için /32'den geniş önekleri reddedin. Gateway, özel Docker ağı ve LAN IP'si için banı reddedin ya da açık onay isteyin.
- **Efor:** S

### M-17 — SSRF filtresinde eksik IPv6 özel/tünel aralıkları — **Düşük**
- **Kanıt:** PoC'de `isPublicAddr` aşağıdaki adresler için **true** döndü (`payload_fetch.go:37-63`):
  - `fec0::/10` (site-local)
  - `64:ff9b:1::/48` (RFC 8215 yerel NAT64)
  - `::ffff:0:0/96` (SIIT IPv4-translated, örn. `::ffff:0:a00:1`)
  - `::/96` (IPv4-compatible `::7f00:1`)
  - `2002::/16` (6to4, örn. `2002:7f00:1::`)
  - `2001::/32` (Teredo)
  Ağda yerel bir NAT64/6to4 rölesi varsa iç IPv4 adreslerine ulaşılabilir. Docker'ın varsayılan IPv4 ağında bugün sömürülemez (`[fec0::1]` ve `[::7f00:1]` için "fetch_failed" alındı).
- **Düzeltme:** Bu önekleri `nonPublicPrefixes` listesine ekleyin. Gömülü IPv4 içeren biçimlerde (6to4, NAT64, SIIT) gömülü adresi çıkarıp `isPublicAddr` ile tekrar kontrol edin. Daha basit seçenek: IPv6 egress'i tamamen kapatın.
- **Efor:** S

### M-18 — FTP PORT, Docker userland-proxy/hairpin altında host'a bağlantıya izin veriyor; PASV kanalı ele geçirilebiliyor — **Düşük**
- **Kanıt:** `validateActiveModeTarget` (`ftp.go:481-497`) hedefin kontrol bağlantısındaki istemci IP'siyle aynı olmasını şart koşuyor. Bu doğru bir kontrol. Ancak istemci IP'si Docker gateway olarak görünüyorsa (userland-proxy, IPv6 publish, hairpin) PoC'de `172.18.0.1:6379` hedefi **ok=true** döndü. Bu durumda honeypot host'un 1024 üstündeki portlarına bağlanabilir: STOR ile host servisinin banner'ını okuyup diske yazabilir, LIST ile sabit metin gönderebilir. Ayrıca PASV dinleyicisi gelen ilk bağlantıyı kaynak kontrolü yapmadan kabul ediyor (`ftp.go:73-83`).
- **Düzeltme:** İstemci IP'si özel, loopback veya gateway ise aktif modu tamamen kapatın (yalnızca PASV kullanılsın). PASV kabulünde uzak IP'nin kontrol bağlantısının IP'siyle aynı olduğunu doğrulayın.
- **Efor:** S

### M-19 — Diğer düşük önemli bulgular — **Düşük**
- `VerifyPassword` düz metin geri dönüşü (`utils.go:42-44`): DB'ye düz metin yazılırsa (eski veri veya M-07) parola doğrudan kabul ediliyor. Düzeltme: öneki olmayan hash'i reddedin. Hash'teki iterasyon değerini de 100k-2M aralığıyla sınırlayın (DB'yi kontrol eden biri CPU DoS yapamasın).
- Login CSRF: `/api/login` için CSRF ve Content-Type kontrolü yok, `text/plain` form ile JSON gönderilebiliyor. Düzeltme: `Content-Type: application/json` zorunlu olsun.
- NBNS NBSTAT yanıtı yaklaşık 3 kat büyütme yapıyor (`udp/nbtnns.go` 50 B → 157 B) ve 137/udp internete açık (`docker-compose.yml:46`). Sahte kaynakla küçük bir yansıtma vektörü oluşuyor. Düzeltme: kaynak başına yanıt hız sınırı ekleyin.
- SSH host anahtarı her `Start`'ta yeniden üretiliyor (`ssh.go:82`). Parmak izi her yeniden başlatma ve profil değişiminde değiştiği için saldırgan honeypot'u tanıyabilir. Düzeltme: anahtarı volume'de kalıcı tutun.
- SIEM iletimi şifresiz (UDP/TCP/HTTP, TLS seçeneği yok) ve olay başına sınırsız goroutine açıyor (`siem/forwarder.go:160-164`). TCP hedefi çökünce yaklaşık 18 saniyelik retry'lar birikir ve goroutine sayısı patlar. Düzeltme: sınırlı bir kuyruk ve worker kullanın, TLS seçeneği ekleyin.
- `HONEYPOT_SECRET_KEY` kullanılmıyor (bkz. bölüm 1). Ya kaldırın ya da CSRF HMAC'i için kullanın.

---

## 3. Önceki Düzeltmelerin Atlatma Testi

| Düzeltme | Test edilen varyant | Sonuç |
|---|---|---|
| d85b872 wget/curl read-SSRF | `127.0.0.1`, `localhost`, `[::1]`, `[::ffff:127.0.0.1]`, `169.254.169.254` | **Bloklandı** (`blocked_destination`). Kontrol, DNS çözümlemesinden sonra `Dialer.Control` içinde yapılıyor |
| | DNS rebinding | **Bloklandı (tasarım gereği).** Kontrol her dial'da çözülmüş IP üzerinde yapılıyor, TOCTOU yok |
| | Redirect zinciri | **Bloklandı.** Redirect de aynı `Control`'den geçiyor, en fazla 3 redirect ve yalnızca http/https |
| | `gopher://`, `file://` | **Bloklandı** (`unsupported_url`) |
| | Decimal/hex IP (`http://2130706433`, `0x7f.1`) | **Etkisiz.** Go, CGO kapalıyken bunları IP olarak ayrıştırmıyor, DNS'e gönderiyor. Çözülse bile Control kontrolü yakalar |
| | Ortam proxy'si | **Güvenli.** `Proxy: nil` |
| | Yanıtı saldırgana gösterme | **Kapalı.** Saldırgana her zaman sahte `#!/bin/sh\n` dönüyor |
| | IPv6 özel/tünel aralıkları | **Kısmen açık.** fec0::/10, 64:ff9b:1::/48, ::ffff:0:0/96, ::/96, 2002::/16, 2001::/32 geçiyor (M-17, ortama bağlı) |
| | Açık internete kör istek / büyütme | **Açık** (M-03). Düzeltmenin kapsamı dışında kalmış |
| | Dosya adı ile path traversal | **Kapalı.** `sanitizeFilename` `../../etc/passwd` için `passwd`, `..` için `download.bin` döndürüyor. Dizin sabit |
| a182eae FTP bounce + STOR sınırı | `PORT 127,0,0,1,…`, üçüncü taraf IP | **Bloklandı** |
| | Ayrıcalıklı port (`…,0,22`) | **Bloklandı** |
| | Oktet > 255 | **Bloklandı** |
| | IPv4-mapped istemci | Doğru şekilde eşleşiyor (yalnızca kendi IP'si) |
| | `EPRT`/`EPSV` | **Uygulanmamış.** Fallback yanıtı dönüyor, bypass yok |
| | İstemci IP'si Docker gateway iken | **Açık** (M-18, ortama bağlı) |
| | STOR 5 MB sınırı | Tek dosya için **çalışıyor.** Toplam disk ve RAM için sınır yok (M-04) |
| 5a082b3 XFF'ye güvenmeme, inject-event kaldırıldı | `X-Forwarded-For` sahteleme | **Kapalı.** Yalnızca güvenilir proxy'den gelen `X-Real-IP` kabul ediliyor |
| | Docker ağı içinden `X-Real-IP` | **Açık** (M-09). Varsayılan güvenilir liste tüm RFC1918 aralığı. LAN'daki bir host doğrudan 8000'e erişemediği için yalnızca konteynerlerden sömürülebilir |
| | inject-event route'u | **Kaldırılmış** (route tablosunda yok) |
| 87322a3 privileged kaldırıldı | – | Doğrulandı. Ancak `NET_ADMIN` + root + `NET_RAW` hâlâ var (M-07) |
| 1700dc5 Postgres/Web API host'a kapalı | `ports:` incelemesi | **Doğrulandı.** Ama Postgres parolası sabit ve süper kullanıcı. Docker ağı içinden erişilebilir (M-07) |
| c1b133b TI anahtarları silindi | git geçmişi | **Anahtar geçmişte ve `origin/main`'de duruyor** (M-02). Anahtar yenilenmeli |

## 4. Komut Çalıştırma / Dosya Yazma / Enjeksiyon Özeti

- `exec.Command` çağrıları: `system/net_tuner.go:22` (iptables), `web/utils.go:101,119` (`arp`), `web/management_handlers.go:622,647` (`df`, `uname`). Hiçbiri kabuk kullanmıyor. iptables'a yalnızca `NormalizeTarget` ile doğrulanmış ve `ruleArgs` ile yeniden ayrıştırılmış IP, CIDR veya MAC değerleri ulaşıyor. **Saldırgan girdisi exec'e ulaşmıyor.**
- Dosya yazma: yalnızca `storeCapturedPayload` (`payload_fetch.go:169-187`) yazıyor. Dizin sabit, dosya adı `[A-Za-z0-9._-]` karakterleriyle sınırlı. **Path traversal yok**, sorun yalnızca kota (M-04).
- SQL: tüm sorgular parametreli. `LIMIT/OFFSET` değerleri `safeInt` ile tam sayıya çevriliyor. **SQLi bulunmadı.**
- Log enjeksiyonu: stdout `%q` ile güvenli. DB'de ANSI/CRLF ham saklanıyor (M-12). SIEM'e JSON olarak kaçırılmış gidiyor.

## 5. Bağımlılıklar

`govulncheck` çalıştırılamadı. `vuln.go.dev` ve `storage.googleapis.com` adreslerine erişim sandbox'ta reddedildi. `go.mod` sürümleri:

| Modül | Sürüm | Not |
|---|---|---|
| Go toolchain | `go 1.25.0` (yerel), Dockerfile `golang:1.25-alpine` (kayan etiket) | 1.25.0'dan sonraki 1.25.x yamaları stdlib güvenlik düzeltmeleri içeriyor. Yerel derlemeler 1.25.0 ile yapılıyor. **İmajı ve `toolchain` satırını en son 1.25.x yamasına sabitleyin.** |
| github.com/go-chi/chi/v5 | v5.3.1 | Bilinen RedirectSlashes açık yönlendirmesi (GHSA-vrw8-fxc6-2r93) 5.2.2'de düzeltildi. Bu sürüm daha yeni, ayrıca middleware kullanılmıyor |
| github.com/jackc/pgx/v5 | v5.10.0 | CVE-2024-27304 (5.5.4) sonrası |
| golang.org/x/crypto | v0.53.0 | Güncel. `ssh` sunucusu kullanılıyor, düzenli güncellenmeli |
| gopkg.in/yaml.v3 | v3.0.1 | CVE-2022-28948 düzeltmesi dahil |
| golang.org/x/{sys,text,sync} | v0.46/v0.38/v0.21 | Güncel görünüyor |
| Çalışma zamanı imajı | `alpine:3.19` | Destek süresi bitti (EOL). Burak'ın kapsamında, güvenlik açısından yükseltilmeli |
| Frontend | `node:18-alpine` (EOL), `vite ^5.2` | Burak/Elif'in kapsamında |

**Öneri:** CI'da `govulncheck ./...` ve `npm audit` çalıştırın. Bu inceleme ağ izni olan bir ortamda tekrarlanmalı.

## 6. Önerilen Sıra (yol haritası için)

1. **Hemen (S):** M-02 (anahtarı yenile), M-01'in hızlı kısmı (varsayılan parolayı kaldır, paneli `127.0.0.1`'e bağla), `HONEYPOT_PAYLOAD_FETCH=false` varsayılanı (M-03), M-08, M-09, M-11.
2. **Kısa vade (M):** M-04, M-05, M-06, TLS + CSP (M-01/M-12), M-10, M-13, M-15.
3. **Orta vade (L):** M-07 (DB rol ayrımı, decoy/web süreç ayrımı, non-root, egress filtresi).

## Ek: PoC

Testler `$TMPDIR/audit/backend` altındaki proje kopyasında `zz_audit_test.go` dosyaları olarak çalıştırıldı (tcp, defense, web, logger paketleri). Proje ağacına dosya eklenmedi. Çalıştırma komutu:
`GOFLAGS=-mod=mod GOPROXY=off go test -run TestAudit -v ./internal/{services/tcp,defense,web,logger}/`
