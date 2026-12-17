# DevOps / Dağıtım İncelemesi (Yol Haritası Girdisi)

- Hazırlayan: Burak (DevOps ve Dağıtım)
- Tarih: 2026-12-09, branch `fix/audit-hardening` @ `e04475f`
- Kapsam: docker-compose.yml, docker-compose.lan.yml, .env.example, .dockerignore, .gitignore, setup.sh, scripts/update.sh, backend/scripts/start-lan.sh, backend/Dockerfile, frontend/Dockerfile, frontend/nginx.conf, config.yaml, README.md. Dağıtımı doğrudan etkileyen backend noktalarına da bakıldı (config, DB bağlantısı, healthz, cookie).
- Yöntem: Statik inceleme. Docker soketine erişim yok, bu yüzden `docker compose config` ve imaj build çalıştırılmadı. Go 1.25.0 ile `go vet ./...` temiz, `go test ./...` ve `go test -race ./...` geçiyor.
- Önem dereceleri: Kritik / Yüksek / Orta / Düşük. Efor: S (<0.5 gün), M (1-3 gün), L (>3 gün).

## Özet (5 satır)

1. Standart modda tuzak servisleri, yönetim paneli API'si ve DB kimlik bilgileri aynı root + NET_ADMIN konteynerde (`honeypot-web`) çalışıyor. Bir decoy'un ele geçirilmesi doğrudan panele ve DB'ye erişim demek. LAN modunda süreçler ayrılmış ama decoy konteyneri hâlâ DB ile aynı ağda.
2. Gizli bilgiler zayıf: Postgres şifresi compose içine gömülü (`honeypot_password`), panel varsayılanı `admin/admin123`, `setup.sh` şifre üretmiyor, ürettiği `HONEYPOT_SECRET_KEY` hiçbir yerde kullanılmıyor, `.env` 600 izinle yazılmıyor, `.env.bak` ve `backups/` git'e girebilir.
3. Konteyner sertleştirmesi hiç yok: USER, read_only, no-new-privileges, cap_drop, kaynak limitleri, healthcheck ve log rotasyonu tanımlı değil. Panel düz HTTP ile 0.0.0.0'a publish ediliyor. TLS ve güvenlik başlıkları yok.
4. Tekrarlanabilirlik zayıf: frontend'de lock dosyası yok (`npm install`), base imajlar sürüm olarak sabitlenmemiş ve bir kısmı EOL (node:18, alpine:3.19), kökteki `.dockerignore` build context'lerine uygulanmıyor, imajlara etiket/sürüm verilmiyor.
5. `scripts/update.sh`, standart kurulumda da LAN compose dosyasını seçiyor (setup.sh `HONEYPOT_LAN_IP=` yazıyor), bu yüzden güncelleme kırılıyor. Hatalar yutuluyor, rollback yok. CI hattı hiç yok (`.github/` mevcut değil, doğrulandı).

---

## Bulgular (önceliğe göre)

### Kritik

**B-01: Standart modda decoy + panel + DB kimlik bilgisi aynı konteynerde, root ve NET_ADMIN ile**
- Önem: Kritik | Efor: M
- Dosya: `docker-compose.yml:15-64` (özellikle `22-23` cap_add, `28-46` decoy portları, `50` web açık, `55` DB URL), `backend/cmd/honeypot-daemon/main.go:72,82`, `backend/internal/services/orchestrator.go:88`
- Açıklama: `honeypot-web` servisinde `HONEYPOT_DECOYS_ENABLED` tanımlı değil. Bu yüzden varsayılan olarak true kalıyor (`orchestrator.go:88`) ve aynı süreç hem saldırganın eriştiği 18 tuzak portunu hem de panel API'sini sunuyor. Konteyner root olarak çalışıyor (Dockerfile'da `USER` yok) ve `NET_ADMIN` yetkisine sahip. Ortamında DB URL'si ve admin şifresi var. Herhangi bir emülatördeki bir bug (SSH/FTP/SMB parser'ları saldırgan girdisi işliyor) panelin, DB'nin ve konteyner ağ ad alanındaki iptables'ın ele geçirilmesine yol açar.
- Öneri: Standart modu da LAN modundaki gibi `honeypot-decoys` (NET_ADMIN, decoy portları, DB'ye kısıtlı rol) ve `honeypot-web` (cap yok, port yok) olarak ikiye bölmek. B-03'teki ağ segmentasyonu ve B-07'deki ayrı DB rolleri ile birlikte uygulanmalı.

**B-02: Gömülü / varsayılan kimlik bilgileri; setup.sh güçlü şifre üretmiyor; SECRET_KEY ölü değişken**
- Önem: Kritik | Efor: S-M
- Dosya: `docker-compose.yml:9,55,80`, `docker-compose.lan.yml:9,33,80,125` (Postgres `honeypot_password` sabit), `docker-compose.yml:57` ve `docker-compose.lan.yml:35` (`${HONEYPOT_AUTH_PASSWORD:-admin123}`), `.env.example:4`, `config.yaml:12-14`, `backend/internal/config/config.go:114,137-140`, `setup.sh:82-84`, `setup.sh:51-72`, `README.md:43-47`
- Açıklama:
  - Postgres şifresi `.env`'den değil compose'dan geliyor. Her kurulumda aynı.
  - Panel şifresi dört farklı katmanda `admin123`'e düşüyor (compose, config.yaml, config.go, setup.sh). Kullanıcı Enter'a bastığında zayıf şifre sessizce kabul ediliyor.
  - `setup.sh` Fernet anahtarı üretiyor (Python döneminden kalma). Go backend'de `HONEYPOT_SECRET_KEY` hiç okunmuyor (`grep` sonucu sıfır). Kullanıcıya sahte bir güvenlik hissi veriyor.
  - Admin kullanıcısı yalnızca DB'de yoksa oluşturuluyor (`main.go:48-54`). İlk kurulumdan sonra `.env`'deki şifreyi değiştirmek etkisiz kalıyor ve bu yerde belgelenmemiş.
- Öneri: `.env` içinde `POSTGRES_PASSWORD` tanımlanıp compose'da `${POSTGRES_PASSWORD:?}` ile zorunlu hale getirilmeli. `setup.sh`, `openssl rand -base64 32` (veya `/dev/urandom`) ile DB şifresini ve varsayılan admin şifresini üretip ekrana bir kez göstermeli. `:-admin123` fallback'leri kaldırılmalı (`:?` kullanılmalı). Backend, varsayılan şifreyle açılışı reddetmeli veya ilk girişte şifre değişikliğini zorunlu tutmalı (backend ekibiyle). Ölü değişken `HONEYPOT_SECRET_KEY` setup.sh, .env.example ve README'den kaldırılmalı ya da gerçekten kullanılmalı.

**B-03: LAN modunda decoy konteyneri DB ve panel ile aynı bridge ağında; LAN'a doğru egress kısıtı yok**
- Önem: Kritik | Efor: M
- Dosya: `docker-compose.lan.yml:105-108` (`networks: a_macvlan + default`), `docker-compose.lan.yml:80` (DB URL), `backend/internal/web/client_ip.go:15-18`
- Açıklama: `honeypot-decoys` hem macvlan'a hem `default` ağa bağlı. Bu yüzden `postgres:5432`'ye (tam yetkili `honeypot` kullanıcısı ve bilinen şifreyle) ve `honeypot-web:8000`'e doğrudan erişebiliyor. Web API'nin varsayılan güvenilir proxy listesi tüm RFC1918 bloklarını kapsıyor. Bu da decoy konteynerden gelen isteklerin `X-Real-IP` başlığını taklit edebileceği anlamına geliyor (ör. login rate limit'i atlatmak). Ayrıca macvlan üzerinden yerel LAN'daki tüm hostlara giden trafik serbest. `net_tuner.go` yalnızca INPUT'u filtreliyor, OUTPUT tarafında filtre yok. Ele geçirilmiş bir decoy, iç ağda pivot noktasına dönüşür.
- Öneri: Ağları ayırmak gerekiyor: `db_net` (internal: true; postgres + web + ti), `decoy_net` (decoys + postgres, yalnızca yazma yetkili ayrı DB rolüyle) ve `front_net` (frontend + web). Decoy konteyneri web'e hiç erişmemeli. `HONEYPOT_TRUSTED_PROXIES` compose'da frontend'in sabit IP'si veya alt ağıyla açıkça verilmeli. Decoy için bir OUTPUT/egress politikası tanımlanmalı: iç LAN'a yeni bağlantı engellenmeli, internete yalnızca gerekiyorsa izin verilmeli (payload fetch).

### Yüksek

**B-04: update.sh standart kurulumda yanlış compose dosyasını seçiyor; hatalar yutuluyor; rollback yok**
- Önem: Yüksek | Efor: M
- Dosya: `scripts/update.sh:31`, `setup.sh:43`, `scripts/update.sh:2,16-18,26-28,37-43`
- Açıklama:
  - `grep -q "HONEYPOT_LAN_IP" .env`, boş `HONEYPOT_LAN_IP=` satırıyla da eşleşiyor. `setup.sh` standart modda tam olarak bu satırı yazıyor (`setup.sh:43`). Sonuçta `docker-compose.lan.yml` seçiliyor ve `HONEYPOT_LAN_IP:?` (lan.yml:107) yüzünden güncelleme hata veriyor.
  - Betik `set -euo pipefail` yerine yalnızca `set -e` kullanıyor.
  - `pg_dump ... || true` hatayı yutuyor. Dosya boş olsa bile "backup saved" yazıyor. Dump'ın boyutu ve bütünlüğü doğrulanmıyor.
  - `git pull` başarısız olsa da devam ediliyor. Hangi branch'te olunduğu kontrol edilmiyor (her durumda `origin main` çekiliyor).
  - İmajlar etiketlenmediği için geri dönülecek bir önceki imaj yok. Health check `sleep 3` ile yapılıyor (yarış durumu) ve DB'yi kontrol etmiyor (`overview_handlers.go:48-50`).
- Öneri: LAN tespiti `grep -qE '^HONEYPOT_LAN_IP=.+'` ile yapılmalı veya daha iyisi `.env` içine açık bir `HONEYPOT_MODE=standard|lan` yazılmalı. Betiğe `set -euo pipefail` eklenmeli. Dump `pg_dump -Fc` ile alınmalı, sıfır byte kontrolü yapılmalı, başarısız olursa betik durmalı. Güncellemeden önce mevcut imajlar `:previous` olarak etiketlenmeli ve health check başarısız olursa otomatik rollback yapılmalı. Health check, retry ile `docker compose ps --format` / `healthy` durumunu beklemeli.

**B-05: Panel düz HTTP ile tüm arayüzlere açık; TLS, güvenlik başlıkları ve Secure cookie yok**
- Önem: Yüksek | Efor: M
- Dosya: `docker-compose.yml:94-95` (`8000:80`), `docker-compose.lan.yml:139-140` (`80:80`), `frontend/nginx.conf:1-3,18-24`, `backend/internal/web/auth_handlers.go:97,122`
- Açıklama: Yönetim paneli `0.0.0.0`'a publish ediliyor. Honeypot host'u internete açık olduğunda panel de açık oluyor (aynı host, aynı IP). TLS sertifikası yok, oturum cookie'si ve login şifresi düz metin taşınıyor. Cookie'deki `Secure` bayrağı yalnızca `X-Forwarded-Proto: https` gelirse set ediliyor, nginx ise bu başlığı hiç set etmiyor. nginx'te `server_tokens off`, CSP, `X-Frame-Options`/`frame-ancestors`, `X-Content-Type-Options`, `Referrer-Policy` ve HSTS yok. `/api/login` için nginx katmanında `limit_req` da yok.
- Öneri: Varsayılan publish adresi `127.0.0.1:8000:...` veya `${HONEYPOT_MGMT_BIND:-127.0.0.1}` olmalı (yönetim arayüzü IP'si). nginx'te 443 + `ssl_certificate` eklenmeli (setup.sh'in self-signed sertifika üretmesi ya da kullanıcının kendi sertifikasını mount etmesi seçenek olarak sunulmalı) ve 80'den 443'e yönlendirme yapılmalı. `proxy_set_header X-Forwarded-Proto $scheme;` eklenmeli. Güvenlik başlıkları ve `limit_req_zone` eklenmeli.

**B-06: Konteyner sertleştirmesi yok (root, cap_drop, read_only, no-new-privileges, limitler)**
- Önem: Yüksek | Efor: M
- Dosya: `backend/Dockerfile:17-34` (USER yok), `frontend/Dockerfile:10-14` (nginx root), `docker-compose.yml:1-98` ve `docker-compose.lan.yml:1-143` (hiçbir serviste `security_opt`, `read_only`, `cap_drop`, `mem_limit`/`deploy.resources`, `pids_limit`, `logging` yok), `docker-compose.lan.yml:22-23`
- Açıklama:
  - Tüm konteynerler root olarak ve Docker'ın varsayılan capability setiyle (CHOWN, DAC_OVERRIDE, NET_RAW, SETUID vb.) çalışıyor.
  - README'deki "Yetkisiz (non-root) çalışır" ifadesi (`README.md:12`) yanlış.
  - LAN modunda `honeypot-web` decoy çalıştırmıyor (`HONEYPOT_DECOYS_ENABLED=false`, `orchestrator.go:126-129`, `main.go:72`), buna rağmen `NET_ADMIN` alıyor. Bu gereksiz.
  - Kaynak limiti olmadığından saldırgan trafiği (SSH/FTP oturumları, 5 MB payload yakalama) host'u OOM'a veya PID tükenmesine götürebilir.
  - Docker `json-file` log rotasyonu tanımlı değil, bu da diski doldurma riski taşıyor.
- Öneri: Tüm servislere `security_opt: [no-new-privileges:true]`, `cap_drop: [ALL]` eklenmeli. Yalnızca decoy'a `cap_add: [NET_ADMIN, NET_BIND_SERVICE]` verilmeli, LAN web'den NET_ADMIN kaldırılmalı. `read_only: true` ile birlikte `tmpfs: /tmp` ve gerekli yazılabilir volume'lar tanımlanmalı. `mem_limit`, `cpus`, `pids_limit` ve `logging: {driver: json-file, options: {max-size: 10m, max-file: "5"}}` eklenmeli. Web ve TI için Dockerfile'da non-root `USER` olmalı. Decoy, iptables için root'a ihtiyaç duyuyor; burada ya NET_ADMIN'li bir init/sidecar adımı (iptables kurulumu) + non-root decoy süreci ya da en azından userns-remap kullanılmalı. Frontend için `nginxinc/nginx-unprivileged` (8080) kullanılmalı. Docker'ın varsayılan seccomp profili açık kalmalı (`seccomp=unconfined` kullanılmamalı); ileride özel bir profil düşünülebilir.

**B-07: Tek DB kullanıcısı tüm servislerde süper yetkili; bağlantı havuzu toplamı Postgres limitini aşıyor**
- Önem: Yüksek | Efor: M
- Dosya: `docker-compose.yml:8-10,55,80`, `docker-compose.lan.yml:33,80,125`, `backend/internal/database/database.go:34-35`
- Açıklama: `honeypot` kullanıcısı DB sahibi (POSTGRES_USER), şema DDL yetkisi de var. Decoy, web ve TI aynı kullanıcıyı kullanıyor, decoy ele geçirilirse `users`/`sessions` tabloları okunup yazılabilir. Ayrıca her süreç `MaxConns=50` kullanıyor. LAN modunda 3 süreç x 50 = 150, Postgres varsayılan `max_connections=100` ile çakışıyor ve yük altında "too many clients" hatası alınır.
- Öneri: Ayrı roller tanımlanmalı. `hp_decoy` yalnızca `events` tablosuna INSERT ve blacklist/state üzerinde SELECT yetkisine sahip olmalı, `hp_web` ve `hp_ti` kendi ihtiyaçlarına göre yetkilendirilmeli. Roller `docker-entrypoint-initdb.d` altında bir init SQL ile oluşturulmalı (şifreler `.env`'den gelmeli). `MaxConns` env ile ayarlanabilir olmalı (ör. `HONEYPOT_DB_MAX_CONNS`, varsayılan 10-15).

**B-08: Frontend build tekrarlanabilir değil; base imajlar sabitlenmemiş ve EOL**
- Önem: Yüksek | Efor: S
- Dosya: `frontend/Dockerfile:2,4-6,10`, `frontend/package.json:11-17`, `backend/Dockerfile:2,17,20`, `docker-compose.yml:3`
- Açıklama:
  - `package-lock.json` yok (git ls-files ile doğrulandı). `npm install` ve caret aralıkları (`^18.2.0`, `^5.2.0`) yüzünden her build farklı bir bağımlılık ağacı üretebilir. Bu bir supply-chain riski.
  - `node:18-alpine` Nisan 2025'te EOL oldu. `alpine:3.19` Kasım 2025'te EOL oldu.
  - `nginx:alpine`, `postgres:15-alpine` ve `golang:1.25-alpine` floating tag. Hiçbirinde digest yok.
  - `apk add iptables` sürüm sabitlemesi olmadan kuruluyor.
- Öneri: `package-lock.json` commit edilmeli ve Dockerfile'da `npm ci` kullanılmalı. Base imajlar güncel LTS'e taşınmalı (`node:22-alpine`, `alpine:3.22` veya `gcr.io/distroless/static` + iptables gereksinimi için alpine), sürüm etiketiyle birlikte `@sha256:` digest'i de eklenmeli. Güncellemeler Renovate/Dependabot ile yönetilmeli.

**B-09: Kökteki .dockerignore build context'lerine uygulanmıyor**
- Önem: Yüksek (tekrarlanabilirlik) | Efor: S
- Dosya: `.dockerignore:1-11`, `docker-compose.yml:17,68,91`, `frontend/Dockerfile:6`, `backend/Dockerfile:11`
- Açıklama: Build context'leri `./backend` ve `./frontend`. Docker yalnızca context kökündeki `.dockerignore`'u okur, bu dosyalar ise yok. Kökteki dosya ayrıca Python döneminden kalma (`.venv`, `__pycache__`). Bunun sonucu olarak `frontend/Dockerfile:6`'daki `COPY . .`, geliştiricinin yerel `node_modules` ve `dist` dizinlerini `npm install` sonucunun üzerine yazar (platforma özgü native binary'ler dahil, farklı sürümler). Backend imajına da `tests/*.py` ve `.claude/` gibi gereksiz dosyalar kopyalanır.
- Öneri: `backend/.dockerignore` (`**/*_test.go` isteğe bağlı, `tests/`, `.claude`, `*.md`) ve `frontend/.dockerignore` (`node_modules`, `dist`, `.claude`) eklenmeli. Kökteki dosya kaldırılmalı veya güncellenmeli.

**B-10: config.yaml host'tan yazılabilir şekilde root konteynerlere mount ediliyor**
- Önem: Yüksek | Efor: S
- Dosya: `docker-compose.yml:63,86`, `docker-compose.lan.yml:61,104,131`
- Açıklama: `./config.yaml:/app/config.yaml` mount'unda `:ro` yok. Decoy'u ele geçiren root saldırgan, host'taki config dosyasını değiştirebilir (ör. web'i başka bir adrese bağlamak, servisleri açmak). Uygulama bu dosyaya hiç yazmıyor, yani yazma izni gereksiz.
- Öneri: Tüm config mount'ları `:ro` yapılmalı.

**B-11: setup.sh / start-lan.sh: .env izinleri, sırların ekrana basılması, git'e sızma riski**
- Önem: Yüksek | Efor: S
- Dosya: `setup.sh:19-23,26,86-87,97`, `backend/scripts/start-lan.sh:217-223`, `scripts/update.sh:11,17,22`, `.gitignore:7`
- Açıklama:
  - `.env` umask'a göre (genelde 644) oluşturuluyor.
  - `cat .env` (setup.sh:97) şifreleri terminale ve scrollback'e basıyor.
  - Değerler tırnaklanmıyor. `$`, boşluk veya `#` içeren bir şifre compose interpolasyonunu bozar.
  - `.env.bak`, `backups/env_*.env` ve `backups/db_backup_*.sql` `.gitignore`'da değil (`git check-ignore` ile doğrulandı). `git add .` yapılırsa sırlar ve DB dökümü commit edilir.
  - `.env.bak` her çalıştırmada üzerine yazılıyor (tek nesil yedek).
- Öneri: `umask 077` ayarlanmalı, ardından `install -m 600` ile yazılmalı. `.env` yazılırken değerler tek tırnakla yazılmalı veya karakter seti doğrulanmalı. `cat .env` yerine sırları maskeleyen bir özet gösterilmeli. `.gitignore`'a `.env.*`, `!.env.example` ve `backups/` eklenmeli. Yedek dosyaları zaman damgalı olmalı ve `chmod 600` uygulanmalı.

### Orta

**B-12: Healthcheck yok; depends_on hazır olmayı beklemiyor; healthz DB'yi kontrol etmiyor**
- Önem: Orta | Efor: S
- Dosya: `docker-compose.yml:20-21,71-72,96-97`, `docker-compose.lan.yml:20-21,69-70,116-117,141-142`, `backend/cmd/honeypot-daemon/main.go:37-43`, `backend/internal/web/overview_handlers.go:48-50`, `backend/Dockerfile` (HEALTHCHECK yok)
- Açıklama: Postgres hazır olmadan başlayan servisler 10 saniyelik timeout'tan sonra `log.Fatalf` ile çıkıyor ve restart döngüsüne giriyor. Sonunda toparlanıyor ama ilk kurulumda gürültü yaratıyor ve yanıltıcı oluyor. `/healthz` her zaman `ok:true` döndüğü için DB koptuğunda da "sağlıklı" görünüyor. Decoy ve TI süreçlerinde HTTP olmadığından healthz de yok.
- Öneri: Postgres için `healthcheck: pg_isready -U ...` tanımlanmalı ve diğer servislerde `depends_on: {postgres: {condition: service_healthy}}` kullanılmalı. Web servisine `wget -qO- 127.0.0.1:8000/healthz` healthcheck'i eklenmeli. healthz bir DB ping'i içermeli. Decoy/TI için bir `--healthcheck` alt komutu veya dosya tabanlı bir heartbeat eklenmeli (backend ile). DB bağlantısı backoff ile yeniden denenmeli.

**B-13: DB migration stratejisi yok; şema init birden çok konteynerde eşzamanlı çalışıyor**
- Önem: Orta | Efor: M
- Dosya: `backend/internal/database/database.go:49,57-130`
- Açıklama: Her süreç açılışta `CREATE TABLE IF NOT EXISTS` / `ALTER TABLE` setini çalıştırıyor. LAN modunda 3 konteyner aynı anda başladığında, `CREATE TABLE IF NOT EXISTS` eşzamanlılıkta `pg_type` unique violation verebilir ve konteyner fatal ile çıkar. Sürüm tablosu yok, geri alma yok, hata "notice" olarak yutuluyor (`database.go:125-129`).
- Öneri: Versiyonlu migration'a geçilmeli (`golang-migrate` veya `goose`, embed edilmiş SQL dosyaları). Migration'lar `pg_advisory_lock` altında çalışmalı veya ayrı bir tek seferlik `migrate` servisi olmalı (`depends_on: condition: service_completed_successfully`). Yalnızca bir node migration yapmalı.

**B-14: Yedekleme ve geri yükleme stratejisi yok**
- Önem: Orta | Efor: M
- Dosya: `scripts/update.sh:15-19`, `docker-compose.yml:100-102`, `README.md:65`
- Açıklama: Yedek yalnızca güncelleme sırasında alınıyor (o da başarısız olsa bile devam ediliyor). Zamanlanmış yedek, retention ve restore prosedürü yok. `honeypot_logs` volume'u (yakalanan zararlılar dahil, `payload_fetch.go:24`) hiç yedeklenmiyor ve kota yok.
- Öneri: `scripts/backup.sh` ve `scripts/restore.sh` yazılmalı (`pg_dump -Fc`, retention N gün, `chmod 600`, isteğe bağlı age/gpg şifreleme). Cron/systemd timer örneği verilmeli ve README'ye restore talimatı eklenmeli. Yakalanan zararlılar ayrı bir volume'a alınmalı (`captured_malware`, web'e salt okunur) ve boyut tavanı konmalı.

**B-15: İmaj etiketleme ve sürümleme yok; aynı imaj 2-3 kez build ediliyor**
- Önem: Orta | Efor: S
- Dosya: `docker-compose.yml:16-18,67-69,90-92`, `docker-compose.lan.yml:16-18,65-67,112-114`, `frontend/package.json:4`
- Açıklama: Servislerde `image:` yok. Compose, proje dizini adına göre etiketsiz imajlar üretiyor. Web, TI ve decoys aynı Dockerfile'ı ayrı ayrı build ediyor. Hangi sürümün çalıştığı bilinmiyor (`version: 0.0.0`, git tag yok). Rollback mümkün değil.
- Öneri: `image: ghcr.io/<org>/honeypot-backend:${HONEYPOT_VERSION:-dev}` şeklinde tanımlanmalı. Build bir kez yapılıp diğer servisler aynı imajı kullanmalı. Binary'ye `-ldflags "-X main.version=..."` ile sürüm gömülmeli ve `/healthz` sürümü döndürmeli. SemVer git tag'leri kullanılmalı. Prod kurulumunda `build:` yerine registry'den `pull` yapılmalı.

**B-16: Ortak compose tanımları kopyalanmış (DRY değil) ve kayma riski taşıyor**
- Önem: Orta | Efor: S
- Dosya: `docker-compose.yml` ile `docker-compose.lan.yml` (postgres `2-13` aynen, env blokları `40-57` ve `83-100` iki kez)
- Açıklama: LAN dosyası tam bir kopya. Bir düzeltme yalnızca birine uygulanırsa modlar ayrışır (ör. ileride eklenecek hardening).
- Öneri: `docker-compose.yml` taban dosya olarak kalmalı, `docker-compose.lan.yml` yalnızca override içermeli (`-f base -f lan`). Ya da `x-` anchor'lar ve `profiles:` kullanılmalı. Port override env'leri bir `lan.env` dosyasına (`env_file`) taşınmalı.

**B-17: Macvlan kurulumu: IP aralığı sınırlanmamış, IP seçimi ping'e dayanıyor, Wi-Fi/VM uyumluluğu belirsiz**
- Önem: Orta | Efor: S-M
- Dosya: `backend/scripts/start-lan.sh:81-91,203-208,238-243,226,112-130`, `docker-compose.lan.yml:149-152`
- Açıklama:
  - Ağ, tüm LAN alt ağı ve gateway ile oluşturuluyor, `--ip-range` / `--aux-address` yok. Statik IP verilmemiş bir konteyner bu ağa eklenirse Docker IPAM, DHCP havuzundaki bir adresi atayabilir ve IP çakışması olur.
  - Boş IP tespiti ICMP ping ile yapılıyor. Windows Firewall gibi ping'e cevap vermeyen cihazlar "boş" görünür. `arping`/ARP tablosu daha güvenilir olur.
  - Macvlan Wi-Fi arayüzlerinde ve çoğu bulut/VM vSwitch'te (promiscuous kapalıysa) çalışmaz. Kullanıcı sessiz bir bağlantı kaybı yaşar. ipvlan L2 alternatifi sunulmuyor.
  - `start-lan.sh:226` çalışan standart stack'i sessizce indiriyor (`>/dev/null || true`).
  - `--ip` / `--subnet` girdileri doğrulanmıyor. `--ip` değer olmadan verilirse `shift 2` hatasıyla belirsiz bir şekilde çıkıyor.
  - Ağ adı `a_macvlan`, varsayılan route'un macvlan'dan çıkması için alfabetik sıraya güveniyor. Bu kırılgan bir yöntem, Docker sürümüne bağlı. Açık `gw_priority` (Docker 28+) veya `priority` kullanılmalı.
- Öneri: `--ip-range=${LAN_IP}/32` ile ağ yalnızca honeypot IP'sine sınırlanmalı. `arping -D` ile çakışma tespiti yapılmalı. `--driver ipvlan` seçeneği sunulmalı ve parent arayüzü kablosuz ise uyarı verilmeli. Girdiler regex ile doğrulanmalı. Stack indirilmeden önce onay alınmalı. Varsayılan gateway önceliği açıkça belirtilmeli.

**B-18: honeypot_logs volume'u tüm servislerde okuma-yazma olarak paylaşılıyor; yakalanan zararlılar web/TI konteynerlerinde de görünür**
- Önem: Orta | Efor: S
- Dosya: `docker-compose.yml:61,84`, `docker-compose.lan.yml:59,102,129`, `backend/internal/services/tcp/payload_fetch.go:24`
- Açıklama: `honeypot_logs` volume'u web, TI ve decoys'a okuma-yazma olarak mount ediliyor. Saldırganın yüklediği dosyalar (`/app/logs/captured_malware`) tüm konteynerlerde mevcut ve kota yok, disk doldurma riski var.
- Öneri: Zararlılar için ayrı bir volume tanımlanmalı: decoy'da `rw`, web'de (indirme gerekiyorsa) `ro`, TI'da hiç olmamalı. Boyut ve adet tavanı ile retention eklenmeli.

### Düşük

**B-19: README, gerçek mimari ve dağıtımla uyuşmuyor**
- Önem: Düşük (ama kullanıcıyı yanıltıyor) | Efor: S
- Dosya: `README.md:12,13-14,41,55,58,62,71,82`
- Açıklama:
  - `honeypot-web` "FastAPI tabanlı" olarak anlatılıyor, backend ise Go (chi + pgx).
  - `honeypot-decoy` ve `honeypot-system` diye compose servisleri yok. Gerçekte servisler şunlar: standart modda `postgres`, `honeypot-web` (decoy dahil), `honeypot-ti`, `frontend`; LAN modunda bunlara ek olarak `honeypot-decoys`.
  - "non-root çalışır" ifadesi yanlış (B-06).
  - Panel portu "80 veya 8080" olarak yazılmış, gerçekte standart modda 8000, LAN modunda 80. Standartta 80 ve 8080 decoy HTTP portları.
  - "Python ortamı" (satır 55) eski döneme ait.
  - `docker-compose` v1 komutları kullanılıyor (`docker compose` olmalı).
  - LAN betiğinin yolu `scripts/start-lan.sh` olarak yazılmış, doğrusu `backend/scripts/start-lan.sh`.
  - `setup.sh` ve `scripts/update.sh` hiç anılmıyor.
  - `HONEYPOT_SECRET_KEY` örneği (satır 82) ölü bir değişken.
- Öneri: Mimari bölümü compose'dan türetilerek yeniden yazılmalı. "Kurulum (setup.sh)", "Güncelleme", "Yedekleme" ve "Güvenlik varsayılanları" bölümleri eklenmeli.

**B-20: SSH host anahtarı her başlatmada yeniden üretiliyor (honeypot ifşası)**
- Önem: Düşük | Efor: S
- Dosya: `backend/internal/services/tcp/ssh.go:81-82`
- Açıklama: Konteyner veya servis her yeniden başladığında host key değişiyor. Bu, tarayıcıların ve saldırganların honeypot tespiti için kullandığı bilinen bir işaret. Dağıtım tarafında da kalıcı bir anahtar volume'u yok.
- Öneri: Anahtar `/app/data/ssh_host_*` altında bir volume'da kalıcı tutulmalı ve ilk açılışta üretilmeli (backend + compose).

**B-21: Eski Python kalıntıları ve tutarsız portlar**
- Önem: Düşük | Efor: S
- Dosya: `setup.sh:52-57` (Fernet), `.dockerignore:3-8`, `.gitignore:1-2`, `backend/tests/test_threat_intel.py`, `frontend/vite.config.js:12-13` (`http://backend:8000` adında bir servis yok), `backend/Dockerfile:31` (EXPOSE listesi compose ile uyuşmuyor, ör. 2122 yok)
- Öneri: Bu kalıntılar temizlenmeli. EXPOSE yalnızca dokümantasyon amaçlı olduğundan sadeleştirilmeli veya kaldırılmalı. Vite proxy hedefi `honeypot-web` yapılmalı ya da env ile ayarlanabilir olmalı.

**B-22: setup.sh tam idempotent değil, etkileşimsiz mod yok**
- Önem: Düşük | Efor: S
- Dosya: `setup.sh:15,26,78,82,100`
- Açıklama: Her çalıştırmada `.env` sıfırdan yazılıyor ve mevcut TI anahtarları, port override'ları gibi kullanıcı eklemeleri kayboluyor (yalnızca tek bir `.env.bak` kalıyor). Bütün adımlar `read` ile etkileşimli. Ansible/CI ile otomatik kurulum yapılamıyor. Olumlu yanları: `set -euo pipefail` mevcut, `curl|bash` veya `chmod 777` gibi güvensiz işlemler yok.
- Öneri: Mevcut anahtarları koruyan bir merge yaklaşımı (yalnızca eksik anahtarları ekleme) uygulanmalı. `--non-interactive --mode lan --ip ...` bayrakları ve `HONEYPOT_*` env girdileri desteklenmeli. Önkoşul kontrolleri eklenmeli (docker compose v2 sürümü, kullanıcının docker grubunda olup olmadığı).

---

## Önerilen CI hattı (taslak, dosya yazılmadı)

Hedef platform GitHub Actions (`.github/workflows/ci.yml` ve `release.yml`). Mevcut durum: `.github/` yok, Makefile yok, hiçbir otomatik kontrol yok.

**ci.yml: her PR'da ve main'e her push'ta çalışır**
1. `lint-shell`: `shellcheck setup.sh scripts/*.sh backend/scripts/*.sh` ve `shfmt -d`.
2. `lint-compose`: `.env.example` kopyalandıktan sonra `docker compose -f docker-compose.yml config -q`. Aynısı LAN dosyası için `HONEYPOT_LAN_IP=192.0.2.10` ile yapılır. `hadolint backend/Dockerfile frontend/Dockerfile`.
3. `backend` (matrix: go 1.25.x):
   - `go mod verify`, ardından `go mod tidy` ve `git diff --exit-code go.mod go.sum`
   - `gofmt -l` boş olmalı, `go vet ./...`, `staticcheck ./...`
   - `govulncheck ./...`
   - `go test -race -covermode=atomic -coverprofile=cover.out ./...` (bugün lokal olarak geçiyor)
   - Entegrasyon: `services: postgres:15` ile DB testleri (database paketinde test yok, eklenmeli)
   - `CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${GITHUB_SHA}"`
4. `frontend`: `npm ci` (önce lock dosyası eklenmeli, B-08), `npm audit --audit-level=high`, `npm run build`. İleride lint/test eklenebilir.
5. `docker-build`: `docker buildx build` ile her iki imaj build edilir (push yok, `--load`), GHA cache kullanılır.
6. `image-scan`: `trivy image --severity HIGH,CRITICAL --exit-code 1 --ignore-unfixed` ile her iki imaj taranır. `trivy config .` ile compose ve Dockerfile misconfig taraması yapılır (B-06'daki bulguları yakalar). Sonuçlar SARIF olarak GitHub Security'ye yüklenir.
7. `secret-scan`: `gitleaks detect` (geçmişte TI anahtarları commit edilmişti, c1b133b).
8. `smoke`: `docker compose up -d --wait` (healthcheck'ler eklendikten sonra, B-12), ardından `curl` ile frontend `/` ve `/api/healthz` kontrol edilir, bir decoy portuna (ör. 2222) TCP bağlantısı açılıp event'in DB'ye düştüğü `psql` ile doğrulanır, son olarak `down -v`.

**release.yml: `v*.*.*` tag'i atıldığında çalışır**
1. CI adımlarının tamamı tekrar koşar.
2. `docker/metadata-action` ile etiketler üretilir: `vX.Y.Z`, `vX.Y`, `sha-<short>`. `latest` yalnızca kararlı sürümlere verilir.
3. `buildx` ile `linux/amd64,linux/arm64` (Raspberry Pi kullanımı muhtemel) için build edilip GHCR'a push edilir.
4. SBOM: `syft` veya buildx `--sbom=true --provenance=mode=max`. SPDX JSON çıktısı release asset'i olarak eklenir.
5. İmzalama: `cosign sign --yes` (keyless OIDC) ve SBOM attestation (`cosign attest`).
6. Release paketi: `docker-compose.yml` (`image:` digest'leri sabitlenmiş), `.env.example`, `setup.sh`, `scripts/`, `CHANGELOG.md` bir tarball'a konur ve sha256 checksum'ı eklenir. Changelog `release-please` veya conventional commits'ten üretilir (mevcut commit mesajları zaten `fix(...)` formatında).
7. `update.sh`, `git pull && build` yerine `HONEYPOT_VERSION` ile `docker compose pull` yapacak şekilde güncellenir (B-04, B-15).

**Ek otomasyon**
- Renovate/Dependabot: Go modülleri, npm, Dockerfile base imaj digest'leri ve GitHub Actions sürümleri (SHA pin) için.
- Branch koruması: `main` için CI'nin yeşil olması ve review zorunlu tutulmalı.
- Haftalık zamanlanmış `trivy` taraması (yeni CVE'ler için mevcut release imajları).

## Önerilen sıralama (yol haritası için)

| Faz | Bulgular | Toplam efor |
|---|---|---|
| Faz 0 (hemen, düşük riskli) | B-04 (LAN tespit bugfix), B-10 (`:ro`), B-11 (.gitignore, izinler), B-09, B-02 (DB şifresi .env'e, fallback'ler kaldırılır), B-19 | ~2-3 gün |
| Faz 1 (sertleştirme) | B-06, B-05, B-12, B-08, B-15 + CI (ci.yml) | ~1-1.5 hafta |
| Faz 2 (mimari) | B-01, B-03, B-07, B-13, B-18 | ~1.5-2 hafta (backend ile ortak) |
| Faz 3 (operasyon) | B-14, B-16, B-17, B-20, B-21, B-22 + release.yml/SBOM/imza | ~1 hafta |
