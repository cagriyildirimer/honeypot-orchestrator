# Honeypot Orchestrator - Memory & Next Steps

## 2026-12-17 — HTTP persona'ları profile göre

- `tcp/http_personas.go`: `httpPersonaFor` önce `HONEYPOT_HTTP_PERSONA` env'ine, sonra `profile.HTTP.Persona`'ya bakıyor; ikisi de boşsa fortigate.
  - linux_server → nginx (Ubuntu 1.18.0 varsayılan site, 612 bayt; ETag ve Last-Modified persona Built zamanından).
  - windows_server → iis (iisstart.htm + iisstart.png, IIS 404/405 sayfaları, X-Powered-By: ASP.NET).
- FortiGate kodu `fortigateResponse` içine taşındı, env ile seçilebiliyor. credential_attempt özeti persona'yı yazıyor; FORTIGATE-VM64 alan adı yalnızca fortigate persona'sında ekleniyor.
- Büyük başlık 400 yanıtı persona'ya göre: nginx sayfası / http.sys (Microsoft-HTTPAPI/2.0) / FortiGate.
- Kabuktaki `/var/www/html/index.html` = `nginxDefaultPage`.
- Doğrulama: nmap -sV ile `nginx 1.18.0 (Ubuntu)` ve `Microsoft IIS httpd 10.0`; whatweb başlıkları doğru tanıdı.
- Bilinen küçük fark: iisstart.png 169 bayt (gerçeği yaklaşık 99 KB, düz mavi PNG).

## 2026-12-17 — Yapılandırma temizliği

- `HONEYPOT_HOST` artık config.yaml'daki servis `host` değerinin önünde. Öncelik: servis env > HONEYPOT_HOST > servis dosya > genel dosya. Önceden config.yaml her servise 0.0.0.0 yazdığı için HONEYPOT_HOST servislerde etkisizdi.
- Profillerden kullanılmayan alanlar silindi: HTTPProfile (tamamı), tüm TemplateName alanları, SSH LoginPrompt/PasswordPromptTemplate/DeniedMessage. Panel API'si yalnızca Name/DisplayName/Services kullanıyor.
- Hostname: geçersiz kılma ayarı yok; banner, persona, SMB ve LLMNR aynı `ubuntu-srv`'yi kullanıyor. Bunu `persona_consistency_test.go` koruyor.
- Not: HTTP decoy her iki profilde de FortiGate gibi görünüyor (silinen HTTPProfile nginx/IIS diyordu). Bu bilinçli bir karar olabilir, kullanıcıya soruldu.
- NTLM hash yakalama ve HTTP CVE kural motoru bu oturumda yapılmadı (iki iş de yapılamayacağı için bırakıldı).

## 2026-12-17 — Telnet IAC + Mirai/BusyBox

- Telnet katmanı (`tcp/telnet_proto.go`):
  - IAC görüşmesi bağlantının başından yapılıyor. linuxTelnetd ve windowsTelnetd dizileri var. İki tur: ilk turun yanıtları 1 sn, ikinci turunkiler 0,6 sn bekleniyor; hiç yanıt yoksa 0,2 sn.
  - Kendi isteklerimize gelen yanıtlara karşılık verilmiyor, böylece döngü oluşmuyor.
  - `telnetTerm.readLine` satır disiplinini sağlıyor: yankı, BS, ^U, ^C, ^D ve ESC dizilerini yok sayma. Şifre yankılanmıyor.
  - Kayıt artık localEcho=false; girdi IAC'siz kaydediliyor.
- Yeni olay `telnet_negotiation` (terim, boyut, yanıtlanan seçenek sayısı); özeti tam istemci / bot / ham soket ayrımını yapıyor.
- Kabuk (`tcp/shell_busybox.go`):
  - `busybox` komutu: `applet not found`, `--list`, applet dağıtımı.
  - `tftp` kaydediliyor, çekilmiyor; `enable` komutu eklendi.
  - Sistem ikilileri gerçek boyutlu, x86-64 ELF başlıklı stub'lar (`isSystemStub`).
  - `sh.abs` içinde `mergedUsr` eşlemesi (/bin → /usr/bin).
  - ELF çalıştırılınca `captureDropped`: `captured_payload`, `source: shell_drop`, `elf_machine`. Yabancı mimari "Exec format error" veriyor.
  - `unescapeC` tek geçişte çalışıyor (\\, \xHH, \0NNN, \NNN).
- Gerçekçilik düzeltmeleri:
  - Telnet kabuğunda SSH_CLIENT/SSH_CONNECTION değişkenleri yok.
  - `ls` dosya operandını verildiği gibi yazıyor.
  - `$TERM` ve `stty size` istemcinin terminalini gösteriyor (`termInfo`; SSH'de de).
- Gerçek Docker'da doğrulandı:
  - Mirai benzeri istemcide probe, kami testi, x86-64 mimari okuması, 864 baytlık echo yüklemesi ve çalıştırma geçti; dosya captured_malware klasörüne kaydedildi.
  - Gerçek `telnet` istemcisiyle öykünülmüş kabuk ve sandbox'ta TERM, boyut ve yeniden boyutlandırma doğru geldi; SSH bozulmadı.

## 2026-12-17 — CI

- `.github/workflows/ci.yml` içindeki job'lar: backend (gofmt, tidy, vet, race), govulncheck, frontend (ci, test, build, audit), config (compose config, bash -n, shellcheck -S error), images (3 imaj build).
- Workflow ayarları: Go `1.26.x` + check-latest; `permissions: contents read`; checkout'ta `persist-credentials: false`.
- govulncheck ilk çalışmada gerçek açık buldu:
  - `x/crypto/ssh` içinde kanal deadlock DoS'u (GO-2026-6354/6355) ve source-address açığı; `x/text` içinde sonsuz döngü ve panic.
  - Düzeltme: x/crypto v0.62.0, x/text v0.45.0. Bu sürümler Go 1.26 istediği için go.mod `go 1.26.0` oldu, Dockerfile'lar `golang:1.26-alpine`'e geçti.
  - Go 1.26.12 ile tarama temiz.
- Yerelde tüm adımlar geçti. Doğrulanamayanlar: shellcheck yerelde yok; workflow GitHub'da henüz hiç çalışmadı (push kullanıcıda).

## 2026-12-17 — Telnet → sandbox

- `runSandbox(sandboxTarget)` artık taşıma katmanından bağımsız: in/out/errOut, finish, cmdEvent alanlarını alıyor. SSH `sshSandboxTarget` ile, Telnet `TelnetHoneypot.runSandbox` ile bağlanıyor.
- `tcp/telnet_proto.go`: IAC ayrıştırıcı.
  - Karakter moduna geçiş: WILL ECHO, WILL SGA, DO NAWS, DO TTYPE; yanıtlar için 1,5 sn bekleniyor.
  - CR LF ve CR NUL tek CR'ye çevriliyor; IAC IP, ^C oluyor; çıkışta 0xFF kaçırılıyor.
  - Sandbox açılamazsa istemci WONT ECHO/SGA ile satır moduna döndürülüyor ve öykünülmüş kabuk çalışıyor.
- TTY kaydı: karakter modunda girdiyi telnetIO kaydediyor (`recordedConn.skipInput`), IAC baytları kayda girmiyor; `SetLocalEcho(false)`.
- Terminal kopunca `Session.Hangup()` (CloseWrite) çağrılıyor: broker oturumu kapatıyor, rapor yine geliyor. SSH TTY oturumları da bunu kullanıyor.
- Öykünülmüş kabuğa `stty` ve `tty` eklendi; `stty size` için "command not found" ele veriyordu.
- Gerçek Docker'da doğrulandı:
  - Telnet ile breadcrumb girişi sandbox'a düştü; `TERM=xterm-256color`, boyut 43x132 geçti.
  - telnet_command, fs değişiklikleri ve payload olayları loglandı; kopan bağlantı kapandı (exit 255).
  - Broker kapalıyken öykünülmüş kabuğa geri dönüş çalıştı; SSH sandbox bozulmadı.

## 2026-12-17 — SIEM "alerts" kapsamı

- Liste `siem.IsAlert` içinde. Eklenenler: telnet/ftp komutları, winrm, mssql girişleri, ftp bounce, captured_payload, breadcrumb_*, sandbox_* ve egress_blocked.
- Bağlantı gürültüsü ve protokol el sıkışmaları hâlâ dışarıda. Yeni olay tipi eklerken buraya da bakılmalı.

## 2026-12-17 — Egress filtresi ve payload kotası (Faz 2'nin kalanı)

- Yeni rol `HONEYPOT_ROLE=firewall` (`internal/firewall`), compose'da `honeypot-firewall`:
  - Pod düzeni: ağ alanının ve portların sahibi firewall, decoy'lar `network_mode: service:honeypot-firewall` ile katılıyor. Firewall'un healthcheck'i `/tmp/firewall-ready` dosyasını bekliyor; decoy'lar ancak o sağlıklı olunca başlıyor (fail closed).
  - NET_ADMIN yalnızca firewall'da (uid 65534'e düşüyor, tek yetkisi NET_ADMIN). Decoy'da yalnızca NET_BIND_SERVICE var (`HONEYPOT_FIREWALL=external`); orkestratör iptables'a dokunmuyor.
- Egress (OUTPUT, `HONEYPOT_EGRESS` zinciri, yeni zincir takılıp eskisi sökülerek boşluksuz değiştiriliyor):
  - İzin verilenler: lo, ESTABLISHED/RELATED, `HONEYPOT_EGRESS_ALLOW` (postgres:5432, honeypot-sandbox:7022; 30 sn'de bir yeniden çözülüyor), `siem_config` hedefleri, hız sınırlı (`HONEYPOT_EGRESS_FETCH_RATE`, varsayılan 20/dk) herkese açık adreslere TCP 80/443.
  - Özel ve rezerve aralıklar `HONEYPOT_EGRESS_LAN` zincirine, geri kalan her şey `HONEYPOT_EGRESS_DENY` zincirine gidip REJECT ediliyor. Sayaçlar dakikada bir okunuyor, artış olursa `egress_blocked` olayı (lan, internet, ipv6) loglanıyor.
  - IPv6'da yalnızca yanıt trafiğine izin var; global IPv6 adresi olup ip6tables çalışmıyorsa firewall başlamıyor.
- Gelen trafik, blacklist ve parmak izi: firewall `orchestrator_state` (profil) ve `orchestrator_running` (portlar) ayarlarını 10 sn'de bir izliyor. Blacklist `defense.StartSync` ile, panelin silme yetkisi olmadan uygulanıyor.
- Uygulama tarafı (`tcp/payload_limits.go`):
  - İndirme hız sınırı: dakikada 20, IP başına 5; aşılırsa `rate_limited`.
  - Aynı sha256 bir kez saklanıyor; `HONEYPOT_PAYLOAD_QUOTA_MB` (512) aşılınca en eskiler siliniyor.
- Gerçek Docker ile doğrulandı:
  - Decoy'un CapEff değeri yalnızca 0x400; root olarak exec edilse bile iptables'a dokunamıyor.
  - Host, LAN, 169.254.169.254, 1.1.1.1:22 ve 8.8.8.8:53 engellendi; postgres, broker ve example.com açık.
  - `egress_blocked` olayı LAN ve internet ayrımıyla loglandı.
  - SSH ve sandbox akışı çalıştı; ban firewall'da uygulandı; profil değişince 14 port ve Windows parmak izi geldi.
- Bilinen sınır: firewall konteyneri yeniden oluşturulursa decoy'lar ağsız kalır; `docker compose up -d` ile ikisi birlikte kalkmalı.

## 2026-12-17 — G adımı (yüksek etkileşimli sandbox)

- Akış: zayıf şifreyle giren saldırgan emüle shell'de kalır; yemden aldığı şifreyle (deploy, svc_backup, dbadmin) dönen kişi gerçek bir Ubuntu bash'ine alınır. Politika `HONEYPOT_SANDBOX_POLICY=breadcrumb|all|off`; yalnızca Linux persona'larında ve SSH'ta.
- `internal/sandbox`:
  - `protocol.go`: decoy ↔ broker çerçeveli protokol, istek doğrulama (kullanıcı listesi, hostname, yol, mod, boyut), `Home`.
  - `docker.go`: SDK'sız, Unix soketi üzerinden Engine API (v1.44): create/start/exec+hijack/resize/changes/archive/remove.
  - `broker.go`: IP başına bir kutu (en fazla 3 oturum, `HONEYPOT_SANDBOX_PER_IP`); global sınır `HONEYPOT_SANDBOX_MAX`. Kutu son oturumdan `GRACE` (2 dk) sonra siliniyor, `LIFETIME` (2 sa) sonra yeni oturum almıyor. Oturum başına watchdog: boşta kalma 10 dk, en uzun 30 dk, disk 200 MB. Rapor: docker diff (üst dizin gürültüsü ve değişmeyen yemler ayıklanıyor), yeni veya büyüyen dosyalar 2 MB / 20 dosya / 10 MB sınırıyla geri gönderiliyor.
  - `client.go`: decoy tarafı; broker yoksa veya meşgulse `sandbox_unavailable` loglanıyor, emüle shell'e düşülüyor.
- Decoy: `tcp/sandbox_bridge.go`. MOTD'yi kendisi basıyor, yem dosyalarını emüle VFS'den kopyalıyor (saldırganın orada yaptığı değişikliklerle). `lineCapture` ile komut satırları çıkarılıyor; Tab, geçmiş veya ok tuşu kullanılan satırlar `approximate` işaretli. Olaylar `session_id` ile açıkça yazılıyor.
  - Olay tipleri: `sandbox_started`, `sandbox_ended`, `sandbox_fs_changes`, `sandbox_unavailable`; `captured_payload` (`source: sandbox`).
- İmaj `sandbox/Dockerfile`:
  - ubuntu:22.04; os-release 22.04.3'e çekildi; `uname` sarmalanıp persona kernel'ini gösteriyor.
  - Kullanıcılar ve uid'ler emüle `/etc/passwd` ile aynı.
  - PID 1, `sandbox/init.go` (yalnızca bekliyor ve zombi süreçleri topluyor; `ps`'te `/sbin/init`).
  - ping'in dosya yetkisi kaldırıldı, setuid bitleri temizlendi.
- Compose:
  - `honeypot-sandbox` broker: uid 65534, `DOCKER_GID` grubu, salt-okunur FS, yalnızca `sandbox_ctl` (internal) ağında.
  - `sandbox-image` imajı derleyip çıkıyor.
  - `setup.sh` jetonu ve `DOCKER_GID`'i üretiyor, sandbox'ı açıp açmamayı soruyor; `update.sh` ikisini de şart koşuyor.
- Panel: saldırgan sayfasında "Sandbox Sessions" kartı; API'de `sandboxes` alanı; ATT&CK'ta `sandbox_started` → T1021.004, T1059.004.
- Gerçek Docker ile doğrulandı:
  - Yem okundu, yemin şifresiyle sandbox'a girildi. Persona tutarlı: kernel, hostname, os-release, `/sbin/init`.
  - Sandbox içinde CapEff, CapBnd, CapPrm 0; NoNewPrivs 1; seccomp açık; Docker soketi yok; ağ yalnızca lo; fork bomb pids sınırında kaldı.
  - Bırakılan script yakalanıp "Unix Shell Script" olarak analiz edildi.
  - İkinci pencere aynı dosyaları gördü; kutu bekleme süresinden sonra silindi.
  - Yanlış jeton reddedildi; broker kapalıyken ve IP limiti dolunca emüle shell'e düşüldü.
- Açık: Telnet sandbox'a bağlanmıyor (yalnızca SSH); gVisor bu makinede kurulu olmadığı için `runsc` ile test edilmedi; egress filtresi ve payload kotası (Faz 2) hâlâ açık.

## 2026-12-17 — F adımı (izolasyon, en az yetki, TLS)

- Standart modda da panel ve decoy ayrıldı:
  - `honeypot-web`: yalnızca panel API'si; uid 65534, sıfır yetki, salt-okunur kök FS.
  - `honeypot-decoys`: decoy'lar. Root başlar, volume'ları devralır (`ChownTree`), sonra `system.DropPrivileges` ile uid 65534'e düşer. Yalnızca NET_ADMIN ve NET_BIND_SERVICE kalır (ambient, iptables alt süreçleri de alır).
  - LAN compose'u da aynı modele geçti.
- DB rolü `honeypot_decoy` (`database/roles.go`), panel her açılışta migration sonunda oluşturup günceller (`HONEYPOT_DECOY_DB_PASSWORD`):
  - events ve tty_recordings: yalnızca INSERT, okuma yalnızca `id` sütunu (RETURNING için).
  - blacklist: SELECT, INSERT, UPDATE (otomatik ban); DELETE yok. Süresi dolan banları panel siliyor, decoy yok sayıyor.
  - system_settings: RLS ile her satırı okuyabilir; yalnızca `orchestrator_running`, `orchestrator_state`, `breadcrumb_seed` ekleyebilir; yalnızca `orchestrator_running` güncelleyebilir.
  - users, sessions, audit_logs, threat_intel_cache: erişim yok. DDL yok.
  - Decoy düğümü `HONEYPOT_DB_MIGRATE=false` ile şemayı taşımıyor, panelin şemayı kurmasını 5 dakikaya kadar bekliyor.
- SSH host anahtarları kalıcı: `tcp/hostkeys.go`, `HONEYPOT_STATE_DIR/ssh` altında RSA 3072, ECDSA P-256 ve Ed25519 (OpenSSH gibi üçü). `honeypot_state` volume'u.
- Panel TLS: nginx 8443 TLS (1.2/1.3), düz port yalnızca yönlendiriyor. HSTS, CSP, X-Frame-Options, nosniff ve Referrer-Policy açık; çerez Secure.
  - nginx config bir şablon (`PANEL_HTTPS_PORT`), /tmp'ye render ediliyor; render olmazsa konteyner başlamıyor.
  - `setup.sh` kendinden imzalı sertifika (`certs/`) ve decoy DB şifresini üretiyor; `update.sh` ikisini de şart koşuyor.
  - Google Fonts içe aktarması kaldırıldı: panel dışarıya istek atmıyor, sistem fontları kullanılıyor.
- Gerçek Docker ile doğrulandı (izole `ftest` projesi):
  - Decoy uid 65534, CapEff yalnızca 0x1400, NoNewPrivs 1; iptables mangle ve ban kuralları root olmadan uygulandı.
  - Rol: olay silme, kullanıcı okuma, DDL ve izinsiz ayar yazma reddedildi.
  - SSH oturumu, komutları ve TTY kaydı DB'ye düştü; host key restart sonrası aynı kaldı.
  - Eski sürümden kalan root sahipli volume dosyaları devralındı.
- Açık kalan: egress filtresi (decoy'un dışarı bağlantısı), payload disk kotası ve wget/curl hız sınırı Faz 2'de duruyor.

## 2026-12-17 — D adımı (bot/insan sınıflandırması)

- `web/classify.go`: IP başına puan, sınıf (human, likely_human, unknown, bot, scanner) ve gerekçeler.
  - Sinyaller: yem kullanımı veya okunması, PTY yazma ritmi (tuş tuş ve tuşlar arası ortanca ms), komutlar arası ortanca bekleme, yalnızca exec, otomasyon kütüphanesi istemcisi (Go, paramiko, libssh...), şifre sayısı (spraying), giriş yapmadan yoklama veya exploit.
  - Eşikler: ≥60 human, ≥25 likely_human, ≤-25 bot.
- Yazma ritmi: TTYRecorder tuş ve satır parçalarını sayıyor; kayıt kaydedilirken `tty_input_profile` olayı atılıyor (oturum kimliği elle eklenerek).
- API:
  - `/api/attackers?class=real|all|human|...` filtresi ve `classes` sayıları.
  - Satırlarda `class`, `class_score` ve `class_reasons` alanları.
  - Profil yanıtı da sınıflandırılıyor.
- Panel:
  - Dashboard'un üstünde "Real attackers (last 24h)" paneli.
  - Attackers listesi varsayılan olarak `real` filtresiyle açılıyor.
  - Profilde "Person or bot?" bölümü.
- Gerçek denemede insan, sprayer, betikli shell ve tarayıcı doğru ayrıldı (127.0.0.2–5).
- Bilinen sınır: telnet satır modunda tuş ritmi yok; orada yalnızca bekleme süresi ve yem sinyalleri kullanılıyor.

## 2026-12-17 — E adımı tamam (giriş kapısı, yemler, persona)

- Ortak kimlik politikası: `services/credentials.go` ve `tcp/login.go`. SSH, Telnet ve FTP kullanıyor; MSSQL ve LDAP'ta yem kullanımı yalnızca işaretleniyor.
  - "2. denemede her şifre" kuralı ve IP başına sayaçlar kaldırıldı.
  - Telnet'te login(1) gibi bağlantı başına 3 deneme var.
- Yemler: deploy, svc_backup ve dbadmin hesapları.
  - Şifreler `system_settings.breadcrumb_seed` tohumundan HMAC ile türetiliyor.
  - Yerleri: `/root/.bash_history`, `/var/www/html/.env`, `/home/ubuntu/notes.txt` ve FTP `backup.conf`.
  - Olaylar: `breadcrumb_read` (oturumda dosya başına bir kez) ve `breadcrumb_used`. MITRE: T1552.001 ve T1078/T1021.
- Ortam değişkenleri: `HONEYPOT_LOGIN_POLICY=weak|breadcrumb`, `HONEYPOT_WEAK_CREDENTIALS`.
- SMB/NetBIOS:
  - NTLM challenge her el sıkışmada rastgele, loglanan değer gönderilenle aynı.
  - Server GUID hostname'den türetiliyor; profildeki sabitler silindi.
- FTP dosyaları persona'ya uygun hale getirildi; Türkçe sabit içerik kaldırıldı.
- Yem hesapları `/etc/passwd` ve `/etc/group`'ta var; `id` uid'yi oradan okuyor.

## 2026-12-17 — E adımı, 1. parça (inandırıcı Linux shell)

- SSH ve Telnet'teki Linux taklit shell'i tamamen yeniden yazıldı (`services/tcp/shell_*.go`):
  - bash alt kümesi: tırnaklar, `$VAR`/`${VAR:-x}`/`$?`, `$(...)`, ters tırnak, `~`, glob, `|`, `;`, `&&`, `||`, `>`, `>>`, `<`, `2>`, `2>&1`, `&>`. Değişkenler bash'teki gibi komut anında açılıyor.
  - ~120 komut (ls -la, ps aux, wget/curl, base64 -d, sh -c, crontab, sudo, history, help...).
  - Persona tek yerden geliyor (hostname profilin SMB.Hostname'i, Ubuntu 22.04.3, 5.15.0-88, OpenSSH 8.9p1 banner'ıyla uyumlu). uname, hostname, /etc/hosts, /proc, MOTD, `last` birbiriyle tutarlı.
- Sanal dosya sistemi: ortak salt-okunur taban ve saldırgan IP'si başına bir katman.
  - Katman yeniden bağlanınca ve SSH↔Telnet arasında korunuyor.
  - Sınırlar: IP başına 4 MiB / 2000 düğüm, en fazla 512 IP.
- `bash -c`, kaynak gösterilen betik, `eval` ve `base64 -d | sh` ile çalışan iç komutlar ayrı `*_command` olayı olarak kaydediliyor (`mode:nested`, `via`). Etkileşimli komutlar `cwd` alanı taşıyor.
- SSH exec: gerçek çıkış kodu, ayrı stderr kanalı, LF satır sonu.
- Windows `help` çıktısı artık cmd.exe'ninki; "Supported commands" ifşası kalktı.
- Sırada (E devamı):
  - "ikinci denemede her şifre kabul" kuralı ve sabit NTLM challenge
  - breadcrumb/honeytoken'lar (.bash_history, config dosyaları)

## 2026-12-17 — C adımı (saldırgan sayfası)

- Panelde yeni "Attackers" sayfası (`/attackers`, `/attackers/<ip>`): liste (pencere/sıralama/IP filtresi), profil (MITRE ATT&CK özeti, TI, SSH istemcileri/HASSH, şifreler, oturumlar → oynatıcı, tüm servislerde zaman çizelgesi).
- MITRE etiketleme `frontend/src/lib/mitre.js` (komut ve olay kuralları, testli).
- Saldırgan sorguları panelin kendi `web`/`orchestrator` olaylarını hariç tutuyor.
- Kayıtta görülen inandırıcılık açıkları (sıradaki iş): taklit shell `&&`/`;` zincirlerini anlamıyor (`cd` argümanı sanıyor, prompt bozuluyor), `echo` yok.

## 2026-12-17 — B adımı (TTY kaydı ve oynatma)

- SSH shell/exec ve Telnet oturumları asciicast v2 olarak `tty_recordings` tablosuna (gzip, oturum başına ≤1 MiB) kaydediliyor; tuş vuruşları, silinen tuşlar ve pencere boyutu dahil.
- SSH artık `exec` isteklerini de çalıştırıyor (`ssh host "cmd"`), `mode: exec` ile loglanıyor.
- API: `/api/sessions/{id}/tty` (JSON) ve `?download=N` (.cast). Panel: olay çekmecesinde "Replay session" → terminal oynatıcı + tuş vuruşları + adımlar.
- `/api/overview` ve analyze olayları artık `session_id` taşıyor. `vite.config.js` proxy hedefi `VITE_API_TARGET` ile değiştirilebilir.
- Sıradaki: C (saldırgan sayfası).

## 2026-12-17 — Yön değişikliği ve A adımı (oturum/saldırgan modeli)

- Ürün hedefi: iç ağ + internet, bot değil gerçek saldırgan, saldırganı komut düzeyinde adım adım takip. Yeni sıra `docs/roadmap/ROADMAP.md` başında (A–G).
- A tamam: her TCP bağlantısına `session_id` (events kolonu + kısmi indeks, CONCURRENTLY), `session_end` özet olayı, SSH istemci sürümü + HASSH (`ssh_client_fingerprint`), başarılı girişte kullanılan şifre.
- Yeni API: `/api/attackers`, `/api/attackers/{ip}`, `/api/attackers/{ip}/timeline`, `/api/sessions/{id}`; `/api/events?session_id=`.
- Kritik hata düzeltildi: SSH shell yalnızca `\n` ile satır bitiriyordu; gerçek interaktif istemci (`\r`) donuyor, hiçbir komut kaydedilmiyordu.
- Sıradaki: B (TTY kaydı + replay), C (saldırgan sayfası — frontend henüz bu API'leri kullanmıyor).

## 2026-12-17 — Dalga 1 commit'lendi

- Değişiklik seti 6 commit'e bölündü (db, services, gofmt, deploy, frontend, docs); ara commit'lerin her biri tek başına derleniyor.
- Aşağıdaki listede tamamlanan maddeler işaretlendi. Açık kalan: 2.1 (ölü `HTTPProfile`) ve 4.x özellik fikirleri.
- Not: `config.DB` / `SIEM` / `SecretKey` ayarları tanımlı ama `main.go`'da henüz `ConnectWithOptions`'a bağlanmadı.

## 2026-12-09 — Dalga 1 kapanış doğrulaması

- Yeni dalga başlatılmadı; mevcut `fix/audit-hardening` değişiklik seti kapatılmaya devam edildi.
- Go kaynakları `gofmt` ile biçimlendirildi; `go vet ./...` ve `go test -race ./...` geçti.
- Frontend güvenlik testleri `npm test` komutuna bağlandı; 16 test geçti ve Vite üretim derlemesi doğrulandı.
- Vite 8.4.2 ve güncel React eklentisine geçildi; kilit dosyası üretildi ve `npm audit` sonucu 0 açık.
- Standart ve LAN Compose dosyaları zorunlu sırlar için geçici doğrulama değerleriyle başarıyla ayrıştırıldı.
- `honeypot-web`, `honeypot-ti` ve `frontend` Compose imajları gerçek Docker derlemesinde başarıyla üretildi.
- README'deki eski FastAPI/mikroservis ve `admin123` anlatımı güncel Go daemon'ı ve zorunlu ilk kurulum akışıyla düzeltildi.

### 📋 To-Do & Next Steps

### 🔍 Kapsamlı Kod Tabanı Denetim Raporu & Yapılacaklar Listesi (Full Exhaustive Audit & Actionable Tasks)

#### **1. 🚨 Hatalar ve Performans/Kararlılık Riskleri (Bugs & Critical Fixes)**
- [x] **1.1. PostgreSQL `events` Tablosu İndeks Eksikliği (Database Query Bottleneck):** ✅ (migrate.go)
  - **Dosya:** [database.go](file:///c:/Users/BERN/honeypot-orchestrator/backend/internal/database/database.go)
  - **Açıklama:** `events` tablosunda `timestamp`, `src_ip`, `service`, `event_type` sütunlarında veritabanı indeksleri bulunmuyor. Yoğun trafikte Dashboard, Timeline, Analyze ve Logs sorguları `Seq Scan` yaparak veritabanını ve Web API'yi yavaşlatıyor.
  - **Yapılacak:** `initSchema` fonksiyonu içerisine şu SQL indekslerini eklemek:
    - `CREATE INDEX IF NOT EXISTS idx_events_timestamp ON events(timestamp DESC);`
    - `CREATE INDEX IF NOT EXISTS idx_events_src_ip ON events(src_ip);`
    - `CREATE INDEX IF NOT EXISTS idx_events_service ON events(service);`
    - `CREATE INDEX IF NOT EXISTS idx_events_event_type ON events(event_type);`

- [x] **1.2. PostgreSQL Bağlantı Havuzu (`pgxpool`) Konfigürasyonu (Connection Exhaustion):** ✅ (ayrı ingest/API havuzu, config.DB)
  - **Dosya:** [database.go](file:///c:/Users/BERN/honeypot-orchestrator/backend/internal/database/database.go)
  - **Açıklama:** `Connect` fonksiyonunda `pgxpool.ParseConfig` sonrasında havuz sınırları (`MaxConns`, `MinConns`, `MaxConnIdleTime`) ayarlanmamış. Yoğun saldırıda varsayılan bağlantı limiti dolması durumunda sorgular kilitleniyor.
  - **Yapılacak:** `config.MaxConns = 50`, `config.MinConns = 5`, `config.MaxConnIdleTime = 30 * time.Minute` değerlerini atamak.

- [x] **1.3. Zamanı Geçmiş Oturumların Temizlenmemesi (Session Leak & DB Bloat):** ✅ (server.go saatlik temizlik)
  - **Dosya:** [database.go](file:///c:/Users/BERN/honeypot-orchestrator/backend/internal/database/database.go) & [server.go](file:///c:/Users/BERN/honeypot-orchestrator/backend/internal/web/server.go)
  - **Açıklama:** `CleanupExpiredSessions` fonksiyonu `database.go` içerisinde mevcut ancak hiçbir yerel zamanlayıcı (ticker/cron) tarafından çalıştırılmıyor. Oturumlar veritabanında birikiyor.
  - **Yapılacak:** `server.go` veya `main.go` başlatılırken her 1 saatte bir `CleanupExpiredSessions(ctx)` çalıştıran arka plan goroutine'i başlatmak.

- [x] **1.4. FTP PASV Modu Veri Soketi Sızıntısı (FTP Passive Mode Socket Leak):** ✅ (ftp.go deadline + Close)
  - **Dosya:** [ftp.go](file:///c:/Users/BERN/honeypot-orchestrator/backend/internal/services/tcp/ftp.go#L291-L308)
  - **Açıklama:** İstemci `PASV` komutu gönderdiğinde yeni bir TCP dinleyicisi (`dataListener`) açılıyor. İstemci `PASV` dedikten sonra bağlantıyı kapatırsa veya hiç `LIST`/`RETR`/`STOR` atmadan ayrılırsa `dataListener` açık kalıyor ve port sızıntısı oluşuyor.
  - **Yapılacak:** `PASV` ile açılan `dataListener` için 30 saniyelik bir `SetReadDeadline` / `Accept` zamanaşımı koruması koymak ve istemci ayrıldığında `dataListener.Close()` çağrısını garantiye almak.

- [x] **1.5. HTTP Header Exploit & Payload Ayrıştırma Eksikliği (Header Exploits Missed):** ✅ (http.go tüm başlıklar taranıyor)
  - **Dosya:** [http.go](file:///c:/Users/BERN/honeypot-orchestrator/backend/internal/services/tcp/http.go#L370-L425)
  - **Açıklama:** HTTP exploit parser sadece URL path, body ve `User-Agent` kontrolü yapıyor. `Referer`, `X-Api-Version`, `X-Forwarded-For` gibi başlıklara gömülü Log4j (`${jndi:...}`) veya Spring4Shell exploitlerini kaçırabiliyor.
  - **Yapılacak:** `http.go` içerisindeki payload parser'a tüm HTTP başlıklarını (`headers` haritası) tarayan genel döngüyü dahil etmek.

- [x] **1.6. Threat Intel `AbuseScore` Tip Esnekliği (Abuse Score Type Consistency):** ✅ (AbuseScore *int)
  - **Dosya:** [ti.go](file:///c:/Users/BERN/honeypot-orchestrator/backend/internal/ti/ti.go#L26) & [enricher.go](file:///c:/Users/BERN/honeypot-orchestrator/backend/internal/ti/enricher.go)
  - **Açıklama:** `EnrichedAttacker.AbuseScore` alanı `interface{}` tutulduğu için JSON veya frontend tarafında tip uyumsuzluklarına yol açma potansiyeli taşıyor.
  - **Yapılacak:** `AbuseScore` alanını her durumda tam `int` (0-100) döndürecek şekilde tipikleştirip frontend ile %100 tip uyumlu yapmak.

---

#### **2. 🗑️ Fazlalıklar ve Kod Tekrarları (Dead Code & Redundancy)**
- [ ] **2.1. `profiles.go` İçerisindeki Ölü HTTP Profil Yapısı (Unused Code Cleanup):**
  - **Dosya:** [profiles.go](file:///c:/Users/BERN/honeypot-orchestrator/backend/internal/profiles/profiles.go#L10-L16)
  - **Açıklama:** HTTP servisi doğrudan gelişmiş FortiGate SSL-VPN emülasyonuna geçtiği için `profiles.go` içindeki `HTTPProfile` yapısı (`TemplateName`, `BodyHTML`, `Title`, `ServerHeader`) ölü durumdadır.
  - **Yapılacak:** `profiles.go` içindeki gereksiz `HTTPProfile` alanlarını temizlemek.

- [x] **2.2. SSH ve Telnet İçerisindeki %90 Kod Tekrarı (DRY Refactoring):** ✅ (mock_shell.go)
  - **Dosyalar:** [ssh.go](file:///c:/Users/BERN/honeypot-orchestrator/backend/internal/services/tcp/ssh.go) ve [telnet.go](file:///c:/Users/BERN/honeypot-orchestrator/backend/internal/services/tcp/telnet.go)
  - **Açıklama:** `executeMockCommand` (`whoami`, `cd`, `ls`, `cat`, `cat`, `ipconfig`, `systeminfo`, `wget`, `curl`), `resolveWindowsPath`, `resolveLinuxPath` ve `getMockFileContent` fonksiyonları her iki dosyada birebir aynı kodlar olarak kopyalanmıştır.
  - **Yapılacak:** Ortak bir `mock_shell.go` modülü oluşturup SSH ve Telnet servislerini bu ortak mock shell üzerinden çalıştırmak.

---

#### **3. 🛡️ Eksik Korumalar ve Dayanıklılık (Robustness & Security)**
- [x] **3.1. Zararlı Dosya İndirme Boyut Sınırı (Malware Size Cap):** ✅ (wget/curl artık gerçek indirme yapmıyor (SSRF fix))
  - **Dosyalar:** [ssh.go](file:///c:/Users/BERN/honeypot-orchestrator/backend/internal/services/tcp/ssh.go#L440-L460) ve [telnet.go](file:///c:/Users/BERN/honeypot-orchestrator/backend/internal/services/tcp/telnet.go#L370-L390)
  - **Açıklama:** `wget` / `curl` simülasyonlarında dış URL'den indirilen dosyalar için maks dosya boyutu sınırı konulmamıştır. Saldırgan çok büyük dosya indirterek sunucunun belleğini tüketebilir.
  - **Yapılacak:** `io.LimitReader(resp.Body, 20*1024*1024)` ile maksimum 20 MB indirme sınırı koymak.

- [x] **3.2. Yönetici İşlem Günlüğü Tablosu (Audit Logging):** ✅ (audit_logs tablosu)
  - **Dosyalar:** [database.go](file:///c:/Users/BERN/honeypot-orchestrator/backend/internal/database/database.go) ve [management_handlers.go](file:///c:/Users/BERN/honeypot-orchestrator/backend/internal/web/management_handlers.go)
  - **Açıklama:** Yönetim panelinde profil değiştirme, IP engelleme/kaldırma ve kullanıcı/şifre güncellemelerini takip eden bir audit log tablosu eksik.
  - **Yapılacak:** `audit_logs` tablosu ekleyip yetkili admin işlemlerini bu tabloya kaydetmek.

---

#### **4. 💡 Kullanışlı Yapılabilecek & Eklenebilecek Özellik/Fikirler (New Feature Roadmap)**
- [ ] **4.1. 🤖 AI / Otomatik Tehdit Analizcisi (LLM Threat Insights):**
  - **Açıklama:** Yakalanan exploit taleplerini, RCE payload'larını veya SSH/Telnet komut dizilerini analiz edip Dashboard'da **"Saldırı Amacı: Mirai Botnet Katılımı / Ransomware Dropper / Log4j RCE Denemesi"** şeklinde otomatik Türkçe/İngilizce tehdit özetleri üretme.

- [ ] **4.2. 🔔 Canlı Telegram / Discord / Webhook Alarm Botu:**
  - **Açıklama:** Karalisteye otomatik yeni bir IP eklendiğinde veya yüksek riskli bir zararlı yazılım (`captured_payload`) yakalandığında anında Telegram grubuna veya Discord kanalına şık bir uyarı kartı gönderme.

- [ ] **4.3. 🗺️ Canlı 3D Saldırı Haritası Lazer Çizgileri (Attack Map Lasers):**
  - **Açıklama:** 3D Dünya Haritasında gelen saldırıları sadece nokta olarak değil, saldırganın ülkesinden bizim honeypot lokasyonumuza doğru canlı lazer çizgileri saçan interaktif siber saldırı haritası animasyonu ekleme.

- [ ] **4.4. 📦 PCAP Trafik Dökümü (Network Packet Capture):**
  - **Açıklama:** Karalisteye alınan şüpheli IP'lerden gelen ham TCP paket dökümlerini diske `.pcap` olarak kaydedip Dashboard üzerinden Wireshark uyumlu olarak indirme imkanı sunma.

- [ ] **4.5. 🎯 MITRE ATT&CK Teknik Eşlemesi (TTP Tagging):**
  - **Açıklama:** Yakalanan olaylara göre MITRE ATT&CK kodlarını (Örn: *Credential Stuffing T1110*, *Command Shell T1059*, *Exploit Public App T1190*) otomatik etiketleyip Analyze sayfasında gösterim.

---

```
honeypot-orchestrator/
├── docker-compose.yml                 # Standart Go + Postgres + React Çoklu-Mikroservis Konfigürasyonu
├── docker-compose.lan.yml             # LAN Modu için Macvlan Destekli Go + React Konfigürasyonu
├── setup.sh                           # İnteraktif IP, şifreleme ve veritabanı ayarlarını yapan kurulum betiği
├── .env.example                       # Çevre değişkenleri şablon dosyası
├── config.yaml                        # API yetkilendirme, veritabanı ve SIEM hedeflerini barındıran konfigürasyon
├── README.md                          # Proje kurulum ve kullanım kılavuzu
├── backend/                           # Go tabanlı Decoy & API daemon dizini
│   ├── cmd/
│   │   └── honeypot-daemon/
│   │       └── main.go                # Go backend uygulamanın giriş noktası (bootstrap)
│   ├── internal/                      # Go iç paketleri (dışarıya kapalı)
│   │   ├── config/                    # Go yapılandırma okuyucu katmanı
│   │   ├── database/                  # pgx tabanlı veritabanı havuzu, loglayıcı
│   │   ├── defense/                   # Bağımsız IP engelleme ve autoblock kontrol katmanı
│   │   ├── logger/                    # Bellek kuyruğu destekli asenkron loglayıcı
│   │   ├── profiles/                  # Aktif decoy servis profilleri (Linux / Windows)
│   │   ├── services/                  # Merkezi servis yöneticisi (Orchestrator) ve base yapılar
│   │   │   ├── base.go
│   │   │   ├── orchestrator.go
│   │   │   ├── tcp/                   # TCP decoy servisleri dizini
│   │   │   │   ├── ftp.go             # FTP (ProFTPD / MSFTP taklidi) tuzak servisi
│   │   │   │   ├── http.go            # HTTP (Nginx / IIS taklidi) tuzak servisi
│   │   │   │   ├── ldap.go            # LDAP dizin servisi taklidi
│   │   │   │   ├── ldaps.go           # Güvenli LDAPS dizin servisi taklidi
│   │   │   │   ├── mssql.go           # MS SQL Server veritabanı taklidi
│   │   │   │   ├── netbios.go         # NetBIOS Session Service taklidi
│   │   │   │   ├── rdp.go             # RDP (Uzak Masaüstü) protokol taklidi
│   │   │   │   ├── rpc.go             # MSRPC (Remote Procedure Call) taklidi
│   │   │   │   ├── smb.go             # SMBv2/v3 dosya paylaşım protokol taklidi
│   │   │   │   ├── ssh.go             # SSH (OpenSSH Windows/Linux taklidi) tuzak servisi
│   │   │   │   └── telnet.go          # Telnet terminal servisi taklidi
│   │   │   └── udp/                   # UDP decoy servisleri dizini
│   │   │       ├── dns.go             # DNS ad çözümleme tuzak servisi
│   │   │       ├── llmnr.go           # LLMNR multicast ad çözümleme taklidi
│   │   │       └── nbtnns.go          # NetBIOS Name Service UDP taklidi
│   │   ├── siem/                      # UDP/TCP/HTTP SIEM log yönlendirici motoru
│   │   ├── system/                    # iptables firewall yönetimi ve sysctl parametre güncelleyici
│   │   └── web/                       # go-chi router, CSRF/Auth middleware'ler ve JSON API uç noktaları
│   ├── scripts/
│   │   └── start-lan.sh               # LAN modunda decoy ağ yapılandırma ve firewall başlatma betiği
│   ├── tests/
│   │   └── test_threat_intel.py       # Tehdit istihbaratı test betiği
│   ├── Dockerfile                     # Derleme ve çalıştırma Dockerfile'ı
│   ├── go.mod
│   └── go.sum
└── frontend/                         # Görsel kontrol paneli (React.js SPA)
    ├── Dockerfile                    # Nginx tabanlı frontend sunucu Docker imajı
    ├── index.html                    # Ana kontrol paneli çerçevesi (Modern temaları destekler)
    ├── login.html                    # Kimlik doğrulama giriş sayfası çerçevesi
    ├── nginx.conf                    # Statik dosyaları sunmak ve yönlendirmek için Nginx yapılandırması
    ├── package.json                  # Frontend npm bağımlılık listesi
    ├── vite.config.js                # React uygulaması için Vite yapılandırması
    ├── public/                       # Statik açık dosyalar
    │   └── vendor/                   # Üçüncü parti statik kütüphaneler (React, globe.gl, theme-loader)
    └── src/                          # React kaynak kodları dizini
        ├── common.js                 # Backend ile fetch() wrapper (CSRF ve Session hatalarını çözer)
        ├── login.js                  # Arayüzden bağımsız giriş işlemlerinin yapıldığı logic
        ├── main.js                   # React uygulamasını başlatan root dosyası
        ├── styles.css                # CSS Variable tabanlı 6 farklı temayı barındıran stil
        ├── utils.js                  # Veri formatlama ve ortak yardımcı fonksiyonlar
        └── components/               # React Komponentleri
            ├── Analyze.js            # Tehdit ısı haritası ve MITRE ATT&CK matrisi ekranı
            ├── App.js                # Ana çerçeve, Sidebar, Header ve sayfa geçişleri
            ├── Core.js               # Sistem istatistikleri, bildirimler ve ortak bileşenler
            ├── Dashboard.js          # 3D Tehdit haritası ve genel servis ekranı
            ├── Live.js               # Anlık akan terminal tabanlı log analiz ekranı
            ├── Logs.js               # Veritabanı filtreli detaylı log arama ekranı
            ├── Profiles.js           # Profil değiştirme ve IP Kara/Beyaz liste yönetimi
            └── Settings.js           # Yönetici ayarları, parola, tema ve SIEM yapılandırma ekranı
```

## 🗄️ Veritabanı Tablo Yapıları (PostgreSQL)

Honeypot verileri ve yönetim yapılandırması PostgreSQL veritabanında saklanır. Tabloların yapısı ve kullanım amaçları aşağıda listelenmiştir:

1.  **`events` (Olay Günlükleri):** Saldırganların decoy servislerine yaptığı tüm erişimleri saklar.
    *   `id` (SERIAL PRIMARY KEY): Benzersiz olay kimliği.
    *   `timestamp` (TIMESTAMPTZ, Default NOW()): Olayın gerçekleştiği tarih ve saat.
    *   `service` (VARCHAR(255)): Olayı tetikleyen servis (örn: `ssh_linux`, `smb_windows`).
    *   `event_type` (VARCHAR(255)): Olay tipi (örn: `connection_attempt`, `login_success`, `file_access`).
    *   `src_ip` (VARCHAR(255)): Saldırganın IP adresi.
    *   `src_port` (INTEGER): Saldırganın kaynak portu.
    *   `summary` (TEXT): Olayın kısa özeti.
    *   `details` (JSONB): Protokole özel detaylar (örn: girilen şifreler, çalıştırılan SQL sorguları).

2.  **`users` (Yöneticiler):** Yönetim paneline giriş yapabilecek yetkili kullanıcıları tutar.
    *   `id` (SERIAL PRIMARY KEY)
    *   `username` (VARCHAR(255) UNIQUE)
    *   `password_hash` (VARCHAR(255)): bcrypt ile hash'lenmiş şifre.
    *   `role` (VARCHAR(255), Default 'viewer'): Kullanıcı rolü (`admin` / `viewer`).

3.  **`sessions` (Oturumlar):** Giriş yapan yöneticilerin aktif tarayıcı oturumlarını takip eder.
    *   `session_id` (VARCHAR(255) PRIMARY KEY): Benzersiz session token'ı.
    *   `username` (VARCHAR(255))
    *   `role` (VARCHAR(255))
    *   `created_at` (TIMESTAMPTZ, Default NOW()): Oturum başlangıç zamanı (24 saatlik TTL süresi vardır).

4.  **`whitelist` (Beyaz Liste):** Otomatik engelleme (IP ban) mekanizmasından hariç tutulan IP adresleri.
    *   `id` (SERIAL PRIMARY KEY)
    *   `ip` (VARCHAR(255) UNIQUE): Güvenilen IP adresi.
    *   `description` (VARCHAR(255)): Ek açıklama.
    *   `timestamp` (TIMESTAMPTZ, Default NOW())

5.  **`blacklist` (Kara Liste):** Saldırı girişimleri sonucu otomatik veya manuel olarak engellenen IP adresleri.
    *   `id` (SERIAL PRIMARY KEY)
    *   `ip` (VARCHAR(255) UNIQUE): Engellenen IP adresi.
    *   `description` (VARCHAR(255)): Engelleme nedeni.
    *   `timestamp` (TIMESTAMPTZ, Default NOW())

6.  **`threat_intel_cache` (Tehdit İstihbaratı Önbelleği):** AbuseIPDB ve GreyNoise üzerinden sorgulanan IP'lerin itibar verileri.
    *   `ip` (VARCHAR(255) PRIMARY KEY)
    *   `data` (JSONB): İstihbarat servislerinden gelen detaylı JSON yanıtı.
    *   `updated_at` (TIMESTAMPTZ, Default NOW()): Önbelleğin son güncellenme tarihi.

7.  **`system_settings` (Sistem Ayarları):** SIEM yapılandırması ve orkestratörün profil durumu.
    *   `setting_key` (VARCHAR(255) PRIMARY KEY): Ayar anahtarı (örn: `siem_config`, `orchestrator_state`).
    *   `setting_value` (TEXT): Ayarın değeri (büyük JSON yapılandırmalarını saklayabilmek için TEXT tipindedir).
    *   `updated_at` (TIMESTAMPTZ, Default NOW())

---

## 📡 SIEM Entegrasyon Seçenekleri ve Protokolleri

Sistemde üretilen kritik alarmlar (`login_success`, `credential_attempt`, `ssh_command`, `sql_query` vb.) gerçek zamanlı olarak dış güvenlik izleme sistemlerine (SIEM) aktarılabilir.

*   **Desteklenen Aktarım Protokolleri:**
    1.  **Syslog (UDP):** Standart syslog sunucularına RFC 5424 formatında hızlı log aktarımı.
    2.  **Syslog (TCP):** Bağlantı kalıcılığı ve hata denetimli TCP akışı (3 kez backoff retry destekli).
    3.  **HTTP Webhook:** Splunk HEC (HTTP Event Collector), Slack webhook kanalları veya genel JSON Webhook hedeflerine HTTP POST üzerinden JSON payload gönderimi.
*   **Filtreleme Kapsamları (Scopes):**
    *   `all`: Decoy servislerindeki en ufak TCP/UDP bağlantı denemesi dahil tüm olayları yönlendirir.
    *   `alerts`: Sadece saldırganın başarılı girişleri, terminal komutları, SQL enjeksiyon sorguları gibi yüksek önem dereceli (critical) olayları yönlendirir.

---

## 🛡️ Aktif Savunma ve Otomatik Engelleme (Active Defense)

*   **Otomatik Ban Mekanizması:** Saldırgan decoy servislerine (örn: SSH veya FTP) belirli bir eşikten fazla hatalı istek gönderdiğinde, IP adresi tespit edilerek otomatik olarak `blacklist` tablosuna yazılır.
*   **Firewall Entegrasyonu:** `system/net_tuner.go` modülü, `blacklist` tablosundaki IP'leri Linux kernel seviyesinde engellemek için `iptables` kuralları oluşturur:
    ```bash
    iptables -A HONEYPOT_INPUT -s <attacker_ip> -j DROP
    ```
*   **IP Beyaz Liste Koruması:** `whitelist` tablosundaki IP'ler bu engelleme adımlarından tamamen muaf tutulur.


## Completed

### YAPILAN TÜM İŞLEMLER BURAYA NOT ALINACAKTIR!!!!

1. **Kritik: `Live.js` Döngüsel Import Silindi:** Kullanılmayan `import { App } from './App.js';` satırı kaldırıldı. App.js zaten Live.js'i import ettiğinden döngüsel bağımlılık riski ortadan kalktı.
2. **Kritik: `styles.css` Çift `.toast` Tanımı Temizlendi:** Satır 1873-1897 arasındaki eski `.toast`, `.toast.success`, `.toast.error` blokları silindi. Yalnızca yeni (fixed, top) tanım kaldı.
3. **Kritik: `ResourceGauge` `colorClass` Prop Aktifleştirildi:** Ölü olan `colorClass` prop'u artık destructure ediliyor ve gauge arka plan track renginde (opacity 0.15) kullanılıyor.
4. **Kritik: `ResourceGauge` Gauge Yönü Doğrulandı:** SVG `rotate(-180deg)` + `strokeDashoffset` formülü soldan sağa dolduruyor — yön doğru, kod değişikliği gerekmedi.
5. **Görsel: Login Ekranı Glassmorphism & Splash Animasyonu:** Giriş ekranı, referans tasarımla tam uyumlu olacak şekilde baştan tasarlandı. `backdrop-filter: blur(35px) saturate(1.5)` ile buzlu cam (glassmorphism) etkisi uygulandı. Arka plana 3D küreler, hareket eden neon sıvı küreler, çizgili retro-fütüristik desenler eklendi. Şifre göster/gizle ikonu, stilize checkbox, ve başlangıçta siber temalı boot-up animasyonu yapan yükleme ekranı entegre edildi.
6. **Live Activity Monitor Akış Yönü:** En yeni log en üstte olacak şekilde tersine çevrildi.
7. **Unit Test Kapsamı Artırma:** `config.py`, `orchestrator.py` ve `services/base.py` modülleri için temel testler eklendi.
8. **.gitignore Güncelleme:** `.env`, `*.db`, `node_modules/`, `dist/` dosyaları eklendi ve git cache'den temizlendi.
9. **Hatalı Import Düzeltme:** `orchestrator.py` içindeki `net_tuner` yolu düzeltildi.
10. **HONEYPOT_SECRET_KEY:** Yeni anahtar üretildi ve `.env` ile compose dosyalarına eklendi.
11. **Eksik Bağımlılık:** `aiosqlite` paketi `requirements.txt`'ye eklendi.
12. **Deprecated datetime.utcnow:** `models.py` içindeki kullanımlar `datetime.now(timezone.utc)` olarak güncellendi.
13. **Hardcoded Kimlik Bilgileri:** `docker-compose.lan.yml` dosyasındaki bilgiler dinamik `.env` referanslarına alındı.
14. **login.html Tema Uyumsuzluğu:** Login sayfasındaki tema script'i ana sayfayla uyumlu hale getirildi.
15. **Dockerfile Healthcheck:** Sağlık kontrolü Dockerfile'dan kaldırıldı.
16. **Dockerfile Eksik Portlar:** FTP, SSH, MSSQL vb. eksik honeypot servis portları EXPOSE satırına eklendi.
17. **Dead Code Silme:** Kullanılmayan `AppRouter.js` dosyası silindi.
18. **main.js Temizlik:** Kullanılmayan React değişkenleri kaldırıldı.
19. **event_logger.py Init Güvenliği:** `DBEventLogger` sınıfında lazy initialization yapısına geçildi.
20. **Honeypot DB Temizliği:** `logs/honeypot.db` git repo'sundan başarıyla kaldırıldı.
21. **Frontend Split:** `frontend/src/app-react.js` (3037 satır) başarıyla ES bileşenlerine bölündü ve silindi.
22. **Backend Router Ayrışımı:** `web/server.py` modüler handler'lara bölündü (655 satıra düştü).
23. **MITRE Panel Alert & Attacker IP Senkronizasyonu:** `Analyze.js`'deki React closure/timing bug'ı düzeltildi.
24. **setup.sh & start-lan.sh Macvlan .env Hatası:** `start-lan.sh` içindeki `REPO_ROOT` değişkeninin yanlışlığı giderilip REPO_ROOT iki üst dizine yönlendirildi.
25. **SIEM / aiohttp Bağımlılık ve 502 Hatası Düzeltildi:** `aiohttp` bağımlılığı `requirements.txt` dosyasına eklendi.
26. **Bildirim Çanı Konumlandırması Düzeltildi:** `NotificationBell` Portal altyapısına geçirildi, butonu `38px`'e düşürülerek genel hizalama sağlandı.
27. **Kritik: CSRF Token Tek Kullanımlık Yapıldı:** CSRF token her POST isteğinde taze çekilip veritabanında doğrulandıktan hemen sonra listeden silinerek tek kullanımlık hale getirildi.
28. **Kritik: `_save_users` Race Condition Çözüldü:** Tüm kullanıcıları sil-yaz yerine, veritabanı ile RAM'i senkronize eden insert/update/delete mantığına geçildi.
29. **Güvenlik: SIEM Endpoint'lerinde Admin Yetki Kontrolü Eklendi:** `/api/settings/siem` ve `/api/settings/siem/test` endpoint'lerine `_is_admin` kontrolü eklendi.
30. **Güvenlik: Hardcoded API Anahtarları Kaldırıldı:** AbuseIPDB ve GreyNoise API anahtarları temizlendi.
31. **Güvenlik: Çerezler için Secure Flag Desteği Eklendi:** Session çerezine HTTPS durumuna göre otomatik `Secure` bayrağı eklendi.
32. **Performans/Güvenlik: resolve_mac için ARP Caching Eklendi:** Bellek tabanlı 1 saatlik IP-MAC önbellekleme mekanizması kuruldu.
33. **Güvenlik: read_recent_events details Alanı Filtrelendi:** details nesnesinin içerisindeki kritik alanların manipülasyonunu önlemek için filtreleme eklendi.
34. **Ölü Kod: common.js Temizliği:** Kullanılmayan `setText`, `applyRoleVisibility` ve `ensureAuthenticated` fonksiyonları temizlendi.
35. **Ölü Kod: test_cpu.py Dosyası Silindi:** Geçici test betiği diskten temizlendi.
36. **Boş Mantık Düzeltmeleri:** `siem_forwarder.py` HTTP URL mantığı ve `orchestrator.py` boş start_service pass dalları temizlendi.
37. **Boş Mantık: defense.py Sayaç Sıfırlama:** IP banlandığında sayaçlar temizlenerek mükerrer DB yazmalarının önüne geçildi.
38. **Kod Kalitesi İyileştirmeleri:** Dashboard imla hataları düzeltildi, `Live.js` user pill ve logout buton stilleri uyumlu hale getirildi.
39. **Matrix Tema Sistemi (Base Mode + Color Accents):** Koyu/Açık tema ve 6 farklı renk akranı matris altyapısı Settings->Appearance sekmesine entegre edildi.
40. **SIEM Entegrasyonu: Çoklu Hedef Desteği:** Birden fazla SIEM hedefini asenkron olarak UDP, TCP ve HTTP üzerinden besleyecek yapı kuruldu.
41. **CSP Güvenliği & globe.gl Entegrasyonu:** globe.gl kütüphanesi ve theme-loader inline script'leri yerelleştirilerek CSP kuralları sağlandı.
42. **ResourceGauge CSS Entegrasyonu:** Gauge stilleri `styles.css` dosyasına taşınarak inline stil kalıntıları silindi.
43. **CPU Ölçümü Caching Mekanizması:** İsteklerdeki 200ms gecikmeyi engellemek için CPU kullanımı 5 saniyelik arka plan göreviyle önbelleklendi.
44. **MutationObserver Debounce:** Core.js bildirim portalı gözlemcisi 100ms debounce edilerek render yükü azaltıldı.
45. **read_recent_events DB Sorgusu Caching:** Analitik yükünü azaltmak için bu sorgu 3 saniye TTL ile önbelleklendi.
46. **SIEM TCP Soket Bağlantı Kalıcılığı:** Her olayda soket aç-kapa yerine tekil ve kalıcı TCP soketi kuruldu.
47. **Sunucu Tabanlı Sayfalama (Server-side Pagination):** Logs sayfası 50.000+ logda çökmeleri önlemek için SQL tabanlı `limit` ve `offset` sayfalamasına geçirildi.
48. **Gelişmiş Arama ve Regex Desteği:** Logs arama alanı regex desteği ve kolona özel arama seçenekleriyle genişletildi.
49. **Şüpheli Olay Filtresi (Exclude System Logs):** Logs sayfasına sistem loglarını gizleme seçeneği eklendi.
50. **Threat Intel Test Düzeltmeleri:** SQLAlchemy bağlantı havuzunun çökme hatası NullPool ve tekil event loop ile çözüldü.
51. **Go Backend Geliştirme (Tüm Decoy Servisleri & Web API):** 14 Decoy servisin tamamı Go dilinde asenkron logger, otomatik banlama, firewall kancaları ve go-chi API sunucusu ile sıfırdan yazılarak entegre edildi.
52. **Go Backend Kod Denetimi:** Go 1.25 yükseltmesi, config.yaml mount yolu, logger drain mekanizması, regex arama düzeltmeleri ve base.go timeout iyileştirmeleri yapıldı.
53. **Go Servis Yöneticisi (Orchestrator) & Yönetim API Entegrasyonu:** Servisleri veritabanı durumuna göre dynamically yöneten asenkron Orchestrator syncLoop altyapısı yazıldı, tüm API handler'ları bağlandı.
54. **Go Backend Kritik Hata Düzeltmeleri (Faz 1):** `system_settings` kolonunun TEXT yapılması, IPv6 JoinHostPort düzeltmesi, 24 saatlik session expiry ve cleanup goroutine'i, SIEM double json marshal optimizasyonu ve iptables banlama IPv6/MAC ayrım tespiti tamamlandı.
55. **Go Backend Mimari ve Performans İyileştirmeleri (Faz 2):** `/api/overview` analitik sorguları için 10s stats caching yapıldı, `formatEventMap` helper'ı yazıldı, dynamic CPU/Disk hesapları Linux sisteminden çekildi ve cache overflow/reset mantıkları kuruldu.
56. **Go Backend Yapısal ve Zaman Aşımı İyileştirmeleri (Faz 3):** Varsayılan admin şifresinin başlangıçta hashlenerek DB'ye yazılması, SSE için `WriteTimeout: 0` ve Nginx `proxy_read_timeout 86400s` tanımlanması, syncLoop bağımsız timeout context'i, template ismi prefix tespiti ve dynamic looping service factory mapping entegrasyonu tamamlandı.
57. **Kapsamlı Kod Denetimi Raporu Hazırlanması:** Yeni Go mimarisi ve React frontend kod tabanı üzerindeki tüm olası mantıksal hatalar, güvenlik açıkları ve dizin yapısı eksiklikleri denetlendi, `code_audit_report.md` dosyasına raporlandı ve yapılacaklar listesine eklendi.
58. **MITRE ATT&CK Desteği ve `/api/analyze` Uç Noktası:** Analiz sayfası için MITRE ATT&CK taktik/teknik olay eşleme logic'i, saatlik timeline ve ülke bazlı kırılım analizi yapan Go backend handler'ı yazıldı ve router'a bağlandı.
59. **3D Dünya Haritası Düzeltmeleri ve Çevrimdışı/LAN Uyumlaştırması:** Harita doku dosyaları yerel `/vendor/` dizinine indirilip `Core.js` üzerinden yerel yollarla çağrılarak uygulama çevrimdışı çalışmaya hazır hale getirildi. `Dashboard.js`'deki veri okuma kaynağı `stats.geo_markers` olarak düzeltildi.
60. **Bildirim Kalıcılığı ve SSE Alarmlarının İngilizceye Çevrilmesi:** `NotificationBell` state verileri `localStorage` ile senkronize edilerek tarayıcıda kalıcı olmaları sağlandı. SSE yayıncısındaki tüm bildirim formatları ve şablonları tamamen İngilizceye çevrildi.
61. **Tehdit İstihbaratı (TI Worker) Çoklu Konteyner İzolasyonu:** Tehdit İstihbaratı (TI) arka plan işleyicisi (worker) ana backend'den izole edilerek standart ve LAN compose dosyalarında `honeypot-ti` isimli bağımsız bir konteyner servisine taşındı.
62. **Saldırgan Zaman Tüneli ve Coğrafi Aktivite Panel Entegrasyonu:** `buildFilterSQL` fonksiyonuna `src_ip` sorgu parametresi desteği eklenerek timeline sorguları düzeltildi. Haritanın soluna coğrafi konum bilgileri ve en çok hedef alınan servis bilgilerini listeleyen cam efektli yüzer panel yerleştirildi.
63. **DNS UDP Desteği Doğrulaması:** DNS decoy servisinin `BaseUDPService` yapısını kullandığı ve `1053/udp` portu üzerinden çalıştığı, compose dosyalarında UDP eşleşmelerinin doğru yapıldığı doğrulandı.
64. **SMB ve NetBIOS OOM/DoS Sınırlandırması Doğrulaması:** `smb.go` ve `netbios.go` dosyalarında gelen paket payload uzunluklarının maksimum 64KB ile sınırlandırıldığı ve OOM zafiyetlerinin engellenmiş olduğu doğrulandı.
65. **AlertStreamer Context Sızıntısı Giderim Doğrulaması:** AlertStreamer SSE yayıncısının `context.Background()` yerine sunucu yaşam döngüsüne bağlı root sinyal context'i ile başlatıldığı ve kaynak sızıntılarının engellendiği doğrulandı.
66. **SIEM TCP Reconnect ve Kademeli Bekleme (Backoff) Mekanizması:** `forwarder.go` içerisinde TCP gönderim yapısı revize edilerek soket hatalarında 3 kez deneme (attempts) ve kademeli bekleme (backoff - 1s, 2s) retry mekanizması entegre edildi.
67. **Go Web Filtreli İstatistik Hatası Düzeltildi:** `HandleOverview` altındaki `by_service` ve `by_type` istatistik sorgularına aktif filtreleme parametreleri (`whereClause` ve `args`) uygulanarak panel grafikleriyle log listesi arasındaki tutarsızlık giderildi.
68. **SMB Decoy Read DataOffset Hizalama Düzeltildi:** `buildSmb2ReadResponse` fonksiyonundaki `DataOffset` değeri 72'den 80'e güncellenerek SMB2 başlık (64) ve metadata (16) uyumluluğu sağlandı ve katı SMB istemcilerinin bağlantı koparmasının önüne geçildi.
69. **SIEM TCP Bağlantı Sızıntısı Giderildi:** Concurrency (eşzamanlı olay aktarımı) durumunda birden fazla soket açılmasını engellemek amacıyla `forwarder.go` altında mutex kilit kontrolü ile Dial sonrası mükerrer soketleri kapatıp mevcut soketi yeniden kullanan güvenli bağlantı havuzu yapısı kuruldu.
70. **SIEM HTTP Webhook Port Ezme Hatası Çözüldü:** Webhook veya HEC gibi portsuz standart absolute URL'lerin sonuna `:514` (varsayılan syslog portu) eklenmesi sorunu giderildi. HTTP hedefleri için port bilgisi artık sadece kullanıcı tarafından elle girildiğinde (`port > 0` ve `!= 80/443`) URL'e dahil ediliyor.
71. **SSE Bildirim Fırtınası (Toast Storm) Engellendi:** Arayüz kapalıyken arka planda biriken olayların, arayüz ilk açıldığında toplu halde tarayıcıya yığılmasını önlemek amacıyla `alert_streamer.go` üzerinde istemci yokken `lastID` değerini `-1`'e çekerek veritabanı sorgu yükünü ve "toast storm" olayını engelleyen geçiş tabanlı önbellek yapısı kuruldu.
72. **Çoklu Konteyner SIEM Senkronizasyonu ve Olay Kapsamı Genişletildi:** LAN modunda (ayrı konteynerler) Web UI'dan güncellenen SIEM yapılandırmasının Decoy konteynerine yansıması için `forwarder.go` içerisine 10 saniyede bir çalışan dinamik veritabanı senkronizasyon döngüsü (`startSyncLoop`) eklendi. Ayrıca `"alerts"` kapsamı genişletilerek başarılı girişler (`login_success`), HTTP kimlik denemeleri (`credential_attempt`), SSH komutları (`ssh_command`) ve SQL sorguları (`sql_query`) kritik olay listesine dahil edildi.
73. **Web API Konteynerinde Decoy Servislerin Başlatılması Engellendi:** LAN/Çoklu Konteyner modunda Web API konteyneri (`honeypot-web-lan`) üzerinde profil değiştirildiğinde veya servis tetiklendiğinde `applyState` çağrısının decoy servislerini ve iptables kurallarını bu konteynerde gereksiz yere çalıştırması engellendi (`HONEYPOT_DECOYS_ENABLED == "false"` kontrolü ile).
74. **İlk Kurulum Varsayılan Profili 'empty' Yapıldı:** Veritabanının sıfırdan kurulduğu ilk çalışma anında sistemin varsayılan olarak `"empty"` (boş) profille başlaması sağlandı.
75. **system_settings.setting_value Sütun Boyutu TEXT'e Dönüştürüldü (Eski 1):** `orchestrator_state` ve `siem_config` JSON verilerinin 255 karakter sınırına takılıp kesilerek JSON parse hatası vermesini engellemek için kolon tipi TEXT yapıldı.
76. **IPv6 Adresleri İçin net.JoinHostPort Entegrasyonu (Eski 2):** SIEM göndericisinin IPv6 hedef adresleri köşeli parantezsiz yazıp hatalı Dial yapması `net.JoinHostPort` kullanılarak çözüldü.
77. **Oturum Süre Sınırı ve Cleanup Goroutine'i (Eski 3):** `sessions` tablosundaki oturumların sonsuza kadar geçerli kalmaması için 24 saatlik TTL sınırı ve saatlik temizleme döngüsü eklendi.
78. **SIEM HTTP Forwarder Double Marshal Giderildi (Eski 4):** HTTP post işlemi sırasında event verisinin iki kez serialize edilerek gereksiz işlemci ve bellek yükü oluşturması engellendi.
79. **ApplyFirewallRule IPv6/MAC Algılaması Düzeltildi (Eski 5):** İki nokta içeren IPv6 adreslerinin iptables kuralında hatalı bir şekilde MAC adresi olarak parse edilerek firewall kurallarını bozması `net.ParseIP` kontrolü ile giderildi.
80. **HandleOverview Stats Önbelleklemesi (Eski 6):** Dashboard açılışında atılan 8 ayrı DB sorgusu, GeoIP lookup ve ARP sorgularının latency oluşturmasını engellemek için landing isteklerine 10 saniyelik `statsCache` RAM önbelleği uygulandı.
81. **Scan ve Format Event Kod Tekrarı Temizlendi (Eski 7):** `HandleEvents` ve `HandleOverview` altında mükerrer olarak yazılmış olan veritabanı satır okuma ve biçimlendirme kodları `formatEventMap` altında birleştirildi.
82. **Kullanılmayan web.ServiceStatus Tanımı Silindi (Eski 8):** Hiçbir yerde kullanılmayan mükerrer durum yapısı kod tabanından temizlendi.
83. **Arayüz Ayarlarında Gerçek CPU/Disk Metrikleri Bağlandı (Eski 10):** CPU için `/proc/loadavg`, disk için `df -k` komutları kullanılarak arayüzde statik gösterilen metrikler yerine gerçek Linux kaynak değerleri çekildi.
84. **GeoIP Önbelleği Sınırsız Büyüme Engeli (Eski 11):** `geoCache` haritasının bellekte sürekli büyüyerek sızıntı yapmaması için 5000 kaydı aşınca otomatik temizlenme mantığı eklendi.
85. **ARP Tablosu İş Parçacığı Güvenliği (Eski 12):** `loadArpTable` tetiklendiğinde eskiyen stale kayıtların birikmesini önlemek için map sıfırlanarak güncellenmesi sağlandı.
86. **Orchestrator Registry Fabrika Yapısına Geçildi (Eski 13):** Yeni tuzak servisler eklendikçe `NewOrchestrator`'a elle ekleme yapma gereksinimi, anonymous registry fabrikası ve dinamik loop yapısıyla ortadan kaldırıldı.
87. **GetServicesStatus Şablon Adı Parsing'i Dinamikleştirildi (Eski 14):** Servis adından katı string kesimleri yerine `strings.HasPrefix` kullanan dinamik şablon adı eşleştirme yapısına geçildi.
88. **syncLoop DB Sorgu Context'i İyileştirildi (Eski 15):** Sunucu kapanırken loglarda context iptal hataları oluşmaması için DB durum sorgularına bağımsız 3 saniyelik timeout context'i atandı.
89. **Yönetici Giriş Şifresi Pre-Hash Kaydı (Eski 16):** Her girişte varsayılan admin şifresinin tekrarlı hash'lenerek CPU yükü yaratması, başlangıçta kullanıcı yoksa bir kez hash'lenip DB'ye kaydedilmesi yöntemiyle çözüldü.
90. **generateToken utils.go Altında Tekilleştirildi (Eski 19):** İki farklı yerde ayrı ayrı tanımlanmış olan token üretim fonksiyonu `utils.go`'ya taşınarak ortaklaştırıldı.
91. **Nginx SSE proxy_read_timeout Ayarı (Eski 20):** SSE akışının 60 saniye sessizlikten sonra Nginx tarafından kapatılmasını önlemek için okuma ve yazma zaman aşımı limitleri 86400 saniyeye çıkarıldı.
92. **Go HTTP Server WriteTimeout Sınırsız Yapıldı (Eski 21):** Go sunucusunun 15 saniyelik varsayılan yazma zaman aşımının uzun ömürlü SSE bağlantısını koparmasını önlemek için `WriteTimeout: 0` (sınırsız) olarak ayarlandı.
93. **CSRF Tek Kullanımlık Token Güvenliği (Eski 22):** Replay saldırılarını engellemek amacıyla doğrulanmış CSRF token'ı eşleşmenin hemen ardından bellekten silinecek şekilde güncellendi.
94. **Go Backend Dizin Yapısı Reorganizasyonu:** Kod tabanı standart Go pratiklerine göre `cmd/` ve `internal/` modüler yapısına dönüştürülüp dairesel bağımlılıklar giderildi.
95. **Boilerplate PortNameHost Delege Metotları Kaldırıldı:** 14 farklı decoy sınıfında bulunan mükerrer metotlar `BaseTCPService` yapısına taşındı.
96. **Eski Python backend/ Dizin ve honeypot-daemon.exe Temizliği:** Eski kafa karıştırıcı Python dosyaları ile derlenmiş exe binary dosyası git ve fiziksel dizin geçmişinden kalıcı olarak temizlendi.
97. **Gelişmiş Etkileşimli Fake Shell (SSH & Telnet):** SSH ve Telnet servislerine login attempts takibi eklenerek 2. denemede başarılı giriş sağlandı. Saldırganların kabuk içinde `wget` veya `curl` ile sahte zararlı indirme akışları simüle edilerek dosyalar diskte yakalandı, SHA-256 özetleri çıkarılarak veritabanına `captured_payload` olarak kaydedildi ve bellek içi sanal dosya sistemi ile `ls`, `dir`, `cat` ve `type` komutları üzerinden saldırganın erişimine sunuldu.
98. **FTP Decoy & Dynamic Passive Mode STOR Capturing:** FTP decoy servisi genişletilerek `USER`, `PASS` (2. denemede başarı), `PWD`, `SYST`, `TYPE`, `LIST` komutları emüle edildi. Dinamik `PASV` passive mode TCP veri dinleyici port tahsisi entegre edilerek `STOR` ile yapılan tüm dosya yüklemeleri diskte yakalanıp Malware Analyzer ile tarandı ve kaydedildi.
99. **TCP Tarpit (Active Defense) Mekanizması:** Kara listedeki (banlanmış) saldırganların bağlantılarının doğrudan kesilmesi yerine `base.go` üzerinden TCP tarpit havuzuna alınarak 15 saniyelik okuma/yazma gecikmeleriyle scanner ve brute-force thread'leri kilitlendi ve yönetim panelinde alarmlandı.
100. **Ücretsiz Malware Analyzer Motoru (Local Regex + MalwareBazaar API):** Yakalanan dosyaların taranması için internet gerektirmeyen çevrimdışı regex imza tarayıcısı ve internet varken abuse.ch MalwareBazaar API üzerinden tamamen ücretsiz tehdit sorgulaması yapan çift katmanlı tarama motoru entegre edildi.
101. **Analyze.js Paneline Payloads ve Tarpit Tabları Entegre Edildi:** Yönetim paneli analiz sayfasına yakalanan tüm zararlı yazılımların SHA-256, boyut ve detaylarıyla izlenebildiği "Captured Payloads" sekmesi ile o an trap'te meşgul edilen saldırgan IP'lerinin ve istatistiklerinin gösterildiği "TCP Tarpit Activity" sekmesi entegre edildi.
102. **WinRM (Port 5985) HTTP Emülasyonu ve Windows Profiline Entegrasyonu:** Windows Remote Management (WinRM) servisini taklit edecek bir HTTP sunucu simülatörü yazıldı. /wsman uç noktasına gelen SOAP Identify isteklerine "Microsoft Corporation" imzalı XML yanıtı dönmesi sağlandı. Geçersiz isteklere Microsoft HTTPAPI/2.0 standardında 404 sayfaları döndürüldü ve tüm istek detayları "winrm_request" olarak veritabanına loglandı.
103. **Windows FTP Decoy (Microsoft FTP Service) Entegrasyonu:** Windows sunucu profiline (windows_server) Microsoft FTP Service taklidi yapacak şekilde "ftp_windows" servisi entegre edildi. config.yaml ve docker-compose dosyalarında yönlendirmeleri tamamlanarak LAN modunda standart 21 numaralı portta MS FTP banner'ı (220 Microsoft FTP Service) dönecek şekilde aktifleştirildi.
104. **/api/test/inject-event Auth Bypass Giderildi:** `/api/test/inject-event` uç noktası yetkisiz erişimleri engellemek amacıyla `SessionMiddleware` ve `CSRFMiddleware` korumalı route grubuna taşındı.
105. **Backend Admin Role Guard Eklendi:** `server.go` dosyasına `AdminMiddleware` entegre edildi. Tüm yönetimsel ve yapılandırma değişikliği yapan POST uç noktaları (`/api/profile`, `/api/services/toggle`, `/api/whitelist`, `/api/blacklist`, `/api/settings/*`, `/api/users/*`) backend seviyesinde sadece `admin` rolüne sahip oturumlarla sınırlandırıldı.
106. **IOC Export Yetkilendirme Koruması Eklendi:** `/api/ioc/csv` ve `/api/ioc/stix` GET uç noktaları `AdminMiddleware` grubu içerisine taşınarak sadece yönetici hesaplarının dışa aktarım yapması sağlandı.
107. **`window.text()` Runtime Bağımlılığı Temizlendi:** `utils.js` içindeki `buildRiskModel` fonksiyonunda `window.text` bağımlılığı kaldırılarak `(hottestService[0] || "-")` yerel ifadesiyle güvenli hale getirildi.
108. **CSRF Token Yarış Durumu (Race Condition) Çözüldü:** `server.go` dosyasındaki `CSRFMiddleware` içerisinde token doğrulama anında tokenı hemen silen mantık kaldırılarak okuma kilidi (`RLock`) ve 24 saatlik TTL kontrolüne geçildi. Böylece eşzamanlı ve ardışık POST isteklerinin CSRF hatası vermesi engellendi.
109. **Whitelist & Blacklist Edit IP Güncelleme Mantığı Düzeltildi:** `Settings.js` içinde `WhitelistPage` ve `BlacklistPage` bileşenlerinde düzenleme modunda IP/MAC adresi değiştirildiğinde eski kaydın silinerek yeni adresi eklemesi sağlandı (orijinal IP yetim kalması engellendi).
110. **`navigateClick` Prop'u Standartlaştırıldı:** `App.js` dosyasında sadece `DashboardPage`'e geçirilmiş olan `navigateClick` prop'u tüm alt sayfa bileşenlerine standart olarak eklendi.
111. **Analyze Sekmeleri Veri Önbelleklemesi:** `Analyze.js` bileşeninde "Credentials", "Payloads" ve "Tarpit" sekmelerindeki olay verileri ilk yüklemeden sonra önbelleklenerek sekmeler arası geçişte mükerrer API istekleri engellendi.
112. **`AnimatedCounter` Stale Closure ve Cleanup Düzeltildi:** `Core.js` içinde `AnimatedCounter` bileşenine `useRef` entegre edilerek bayat closure etkisi ve React Strict Mode'daki mükerrer animasyon hataları giderildi, unmount anında `cancelAnimationFrame` eklendi.
113. **`analyze_handlers.go` IP Deduplikasyon Optimizasyonu:** MITRE ATT&CK olay analizi sırasında unique IP adresleri tek geçişte `uniqueIPs` dizisinde toplanarak gereksiz harita yinelemeleri ve slice tahsisleri kaldırıldı.
114. **Sistem CPU Kullanım Hesabı Düzeltildi:** `management_handlers.go` içerisindeki Linux `/proc/loadavg` CPU hesaplama mantığı aktif çekirdek sayısına göre normalize edilerek 0.5% - 100% aralığında güvenli değer üretmesi sağlandı.
            └── Settings.js           # Yönetici ayarları, parola, tema ve SIEM yapılandırma ekranı
```

## 🗄️ Veritabanı Tablo Yapıları (PostgreSQL)

Honeypot verileri ve yönetim yapılandırması PostgreSQL veritabanında saklanır. Tabloların yapısı ve kullanım amaçları aşağıda listelenmiştir:

1.  **`events` (Olay Günlükleri):** Saldırganların decoy servislerine yaptığı tüm erişimleri saklar.
    *   `id` (SERIAL PRIMARY KEY): Benzersiz olay kimliği.
    *   `timestamp` (TIMESTAMPTZ, Default NOW()): Olayın gerçekleştiği tarih ve saat.
    *   `service` (VARCHAR(255)): Olayı tetikleyen servis (örn: `ssh_linux`, `smb_windows`).
    *   `event_type` (VARCHAR(255)): Olay tipi (örn: `connection_attempt`, `login_success`, `file_access`).
    *   `src_ip` (VARCHAR(255)): Saldırganın IP adresi.
    *   `src_port` (INTEGER): Saldırganın kaynak portu.
    *   `summary` (TEXT): Olayın kısa özeti.
    *   `details` (JSONB): Protokole özel detaylar (örn: girilen şifreler, çalıştırılan SQL sorguları).

2.  **`users` (Yöneticiler):** Yönetim paneline giriş yapabilecek yetkili kullanıcıları tutar.
    *   `id` (SERIAL PRIMARY KEY)
    *   `username` (VARCHAR(255) UNIQUE)
    *   `password_hash` (VARCHAR(255)): bcrypt ile hash'lenmiş şifre.
    *   `role` (VARCHAR(255), Default 'viewer'): Kullanıcı rolü (`admin` / `viewer`).

3.  **`sessions` (Oturumlar):** Giriş yapan yöneticilerin aktif tarayıcı oturumlarını takip eder.
    *   `session_id` (VARCHAR(255) PRIMARY KEY): Benzersiz session token'ı.
    *   `username` (VARCHAR(255))
    *   `role` (VARCHAR(255))
    *   `created_at` (TIMESTAMPTZ, Default NOW()): Oturum başlangıç zamanı (24 saatlik TTL süresi vardır).

4.  **`whitelist` (Beyaz Liste):** Otomatik engelleme (IP ban) mekanizmasından hariç tutulan IP adresleri.
    *   `id` (SERIAL PRIMARY KEY)
    *   `ip` (VARCHAR(255) UNIQUE): Güvenilen IP adresi.
    *   `description` (VARCHAR(255)): Ek açıklama.
    *   `timestamp` (TIMESTAMPTZ, Default NOW())

5.  **`blacklist` (Kara Liste):** Saldırı girişimleri sonucu otomatik veya manuel olarak engellenen IP adresleri.
    *   `id` (SERIAL PRIMARY KEY)
    *   `ip` (VARCHAR(255) UNIQUE): Engellenen IP adresi.
    *   `description` (VARCHAR(255)): Engelleme nedeni.
    *   `timestamp` (TIMESTAMPTZ, Default NOW())

6.  **`threat_intel_cache` (Tehdit İstihbaratı Önbelleği):** AbuseIPDB ve GreyNoise üzerinden sorgulanan IP'lerin itibar verileri.
    *   `ip` (VARCHAR(255) PRIMARY KEY)
    *   `data` (JSONB): İstihbarat servislerinden gelen detaylı JSON yanıtı.
    *   `updated_at` (TIMESTAMPTZ, Default NOW()): Önbelleğin son güncellenme tarihi.

7.  **`system_settings` (Sistem Ayarları):** SIEM yapılandırması ve orkestratörün profil durumu.
    *   `setting_key` (VARCHAR(255) PRIMARY KEY): Ayar anahtarı (örn: `siem_config`, `orchestrator_state`).
    *   `setting_value` (TEXT): Ayarın değeri (büyük JSON yapılandırmalarını saklayabilmek için TEXT tipindedir).
    *   `updated_at` (TIMESTAMPTZ, Default NOW())

---

## 📡 SIEM Entegrasyon Seçenekleri ve Protokolleri

Sistemde üretilen kritik alarmlar (`login_success`, `credential_attempt`, `ssh_command`, `sql_query` vb.) gerçek zamanlı olarak dış güvenlik izleme sistemlerine (SIEM) aktarılabilir.

*   **Desteklenen Aktarım Protokolleri:**
    1.  **Syslog (UDP):** Standart syslog sunucularına RFC 5424 formatında hızlı log aktarımı.
    2.  **Syslog (TCP):** Bağlantı kalıcılığı ve hata denetimli TCP akışı (3 kez backoff retry destekli).
    3.  **HTTP Webhook:** Splunk HEC (HTTP Event Collector), Slack webhook kanalları veya genel JSON Webhook hedeflerine HTTP POST üzerinden JSON payload gönderimi.
*   **Filtreleme Kapsamları (Scopes):**
    *   `all`: Decoy servislerindeki en ufak TCP/UDP bağlantı denemesi dahil tüm olayları yönlendirir.
    *   `alerts`: Sadece saldırganın başarılı girişleri, terminal komutları, SQL enjeksiyon sorguları gibi yüksek önem dereceli (critical) olayları yönlendirir.

---

## 🛡️ Aktif Savunma ve Otomatik Engelleme (Active Defense)

*   **Otomatik Ban Mekanizması:** Saldırgan decoy servislerine (örn: SSH veya FTP) belirli bir eşikten fazla hatalı istek gönderdiğinde, IP adresi tespit edilerek otomatik olarak `blacklist` tablosuna yazılır.
*   **Firewall Entegrasyonu:** `system/net_tuner.go` modülü, `blacklist` tablosundaki IP'leri Linux kernel seviyesinde engellemek için `iptables` kuralları oluşturur:
    ```bash
    iptables -A HONEYPOT_INPUT -s <attacker_ip> -j DROP
    ```
*   **IP Beyaz Liste Koruması:** `whitelist` tablosundaki IP'ler bu engelleme adımlarından tamamen muaf tutulur.


## Completed

### YAPILAN TÜM İŞLEMLER BURAYA NOT ALINACAKTIR!!!!

1. **Kritik: `Live.js` Döngüsel Import Silindi:** Kullanılmayan `import { App } from './App.js';` satırı kaldırıldı. App.js zaten Live.js'i import ettiğinden döngüsel bağımlılık riski ortadan kalktı.
2. **Kritik: `styles.css` Çift `.toast` Tanımı Temizlendi:** Satır 1873-1897 arasındaki eski `.toast`, `.toast.success`, `.toast.error` blokları silindi. Yalnızca yeni (fixed, top) tanım kaldı.
3. **Kritik: `ResourceGauge` `colorClass` Prop Aktifleştirildi:** Ölü olan `colorClass` prop'u artık destructure ediliyor ve gauge arka plan track renginde (opacity 0.15) kullanılıyor.
4. **Kritik: `ResourceGauge` Gauge Yönü Doğrulandı:** SVG `rotate(-180deg)` + `strokeDashoffset` formülü soldan sağa dolduruyor — yön doğru, kod değişikliği gerekmedi.
5. **Görsel: Login Ekranı Glassmorphism & Splash Animasyonu:** Giriş ekranı, referans tasarımla tam uyumlu olacak şekilde baştan tasarlandı. `backdrop-filter: blur(35px) saturate(1.5)` ile buzlu cam (glassmorphism) etkisi uygulandı. Arka plana 3D küreler, hareket eden neon sıvı küreler, çizgili retro-fütüristik desenler eklendi. Şifre göster/gizle ikonu, stilize checkbox, ve başlangıçta siber temalı boot-up animasyonu yapan yükleme ekranı entegre edildi.
6. **Live Activity Monitor Akış Yönü:** En yeni log en üstte olacak şekilde tersine çevrildi.
7. **Unit Test Kapsamı Artırma:** `config.py`, `orchestrator.py` ve `services/base.py` modülleri için temel testler eklendi.
8. **.gitignore Güncelleme:** `.env`, `*.db`, `node_modules/`, `dist/` dosyaları eklendi ve git cache'den temizlendi.
9. **Hatalı Import Düzeltme:** `orchestrator.py` içindeki `net_tuner` yolu düzeltildi.
10. **HONEYPOT_SECRET_KEY:** Yeni anahtar üretildi ve `.env` ile compose dosyalarına eklendi.
11. **Eksik Bağımlılık:** `aiosqlite` paketi `requirements.txt`'ye eklendi.
12. **Deprecated datetime.utcnow:** `models.py` içindeki kullanımlar `datetime.now(timezone.utc)` olarak güncellendi.
13. **Hardcoded Kimlik Bilgileri:** `docker-compose.lan.yml` dosyasındaki bilgiler dinamik `.env` referanslarına alındı.
14. **login.html Tema Uyumsuzluğu:** Login sayfasındaki tema script'i ana sayfayla uyumlu hale getirildi.
15. **Dockerfile Healthcheck:** Sağlık kontrolü Dockerfile'dan kaldırıldı.
16. **Dockerfile Eksik Portlar:** FTP, SSH, MSSQL vb. eksik honeypot servis portları EXPOSE satırına eklendi.
17. **Dead Code Silme:** Kullanılmayan `AppRouter.js` dosyası silindi.
18. **main.js Temizlik:** Kullanılmayan React değişkenleri kaldırıldı.
19. **event_logger.py Init Güvenliği:** `DBEventLogger` sınıfında lazy initialization yapısına geçildi.
20. **Honeypot DB Temizliği:** `logs/honeypot.db` git repo'sundan başarıyla kaldırıldı.
21. **Frontend Split:** `frontend/src/app-react.js` (3037 satır) başarıyla ES bileşenlerine bölündü ve silindi.
22. **Backend Router Ayrışımı:** `web/server.py` modüler handler'lara bölündü (655 satıra düştü).
23. **MITRE Panel Alert & Attacker IP Senkronizasyonu:** `Analyze.js`'deki React closure/timing bug'ı düzeltildi.
24. **setup.sh & start-lan.sh Macvlan .env Hatası:** `start-lan.sh` içindeki `REPO_ROOT` değişkeninin yanlışlığı giderilip REPO_ROOT iki üst dizine yönlendirildi.
25. **SIEM / aiohttp Bağımlılık ve 502 Hatası Düzeltildi:** `aiohttp` bağımlılığı `requirements.txt` dosyasına eklendi.
26. **Bildirim Çanı Konumlandırması Düzeltildi:** `NotificationBell` Portal altyapısına geçirildi, butonu `38px`'e düşürülerek genel hizalama sağlandı.
27. **Kritik: CSRF Token Tek Kullanımlık Yapıldı:** CSRF token her POST isteğinde taze çekilip veritabanında doğrulandıktan hemen sonra listeden silinerek tek kullanımlık hale getirildi.
28. **Kritik: `_save_users` Race Condition Çözüldü:** Tüm kullanıcıları sil-yaz yerine, veritabanı ile RAM'i senkronize eden insert/update/delete mantığına geçildi.
29. **Güvenlik: SIEM Endpoint'lerinde Admin Yetki Kontrolü Eklendi:** `/api/settings/siem` ve `/api/settings/siem/test` endpoint'lerine `_is_admin` kontrolü eklendi.
30. **Güvenlik: Hardcoded API Anahtarları Kaldırıldı:** AbuseIPDB ve GreyNoise API anahtarları temizlendi.
31. **Güvenlik: Çerezler için Secure Flag Desteği Eklendi:** Session çerezine HTTPS durumuna göre otomatik `Secure` bayrağı eklendi.
32. **Performans/Güvenlik: resolve_mac için ARP Caching Eklendi:** Bellek tabanlı 1 saatlik IP-MAC önbellekleme mekanizması kuruldu.
33. **Güvenlik: read_recent_events details Alanı Filtrelendi:** details nesnesinin içerisindeki kritik alanların manipülasyonunu önlemek için filtreleme eklendi.
34. **Ölü Kod: common.js Temizliği:** Kullanılmayan `setText`, `applyRoleVisibility` ve `ensureAuthenticated` fonksiyonları temizlendi.
35. **Ölü Kod: test_cpu.py Dosyası Silindi:** Geçici test betiği diskten temizlendi.
36. **Boş Mantık Düzeltmeleri:** `siem_forwarder.py` HTTP URL mantığı ve `orchestrator.py` boş start_service pass dalları temizlendi.
37. **Boş Mantık: defense.py Sayaç Sıfırlama:** IP banlandığında sayaçlar temizlenerek mükerrer DB yazmalarının önüne geçildi.
38. **Kod Kalitesi İyileştirmeleri:** Dashboard imla hataları düzeltildi, `Live.js` user pill ve logout buton stilleri uyumlu hale getirildi.
39. **Matrix Tema Sistemi (Base Mode + Color Accents):** Koyu/Açık tema ve 6 farklı renk akranı matris altyapısı Settings->Appearance sekmesine entegre edildi.
40. **SIEM Entegrasyonu: Çoklu Hedef Desteği:** Birden fazla SIEM hedefini asenkron olarak UDP, TCP ve HTTP üzerinden besleyecek yapı kuruldu.
41. **CSP Güvenliği & globe.gl Entegrasyonu:** globe.gl kütüphanesi ve theme-loader inline script'leri yerelleştirilerek CSP kuralları sağlandı.
42. **ResourceGauge CSS Entegrasyonu:** Gauge stilleri `styles.css` dosyasına taşınarak inline stil kalıntıları silindi.
43. **CPU Ölçümü Caching Mekanizması:** İsteklerdeki 200ms gecikmeyi engellemek için CPU kullanımı 5 saniyelik arka plan göreviyle önbelleklendi.
44. **MutationObserver Debounce:** Core.js bildirim portalı gözlemcisi 100ms debounce edilerek render yükü azaltıldı.
45. **read_recent_events DB Sorgusu Caching:** Analitik yükünü azaltmak için bu sorgu 3 saniye TTL ile önbelleklendi.
46. **SIEM TCP Soket Bağlantı Kalıcılığı:** Her olayda soket aç-kapa yerine tekil ve kalıcı TCP soketi kuruldu.
47. **Sunucu Tabanlı Sayfalama (Server-side Pagination):** Logs sayfası 50.000+ logda çökmeleri önlemek için SQL tabanlı `limit` ve `offset` sayfalamasına geçirildi.
48. **Gelişmiş Arama ve Regex Desteği:** Logs arama alanı regex desteği ve kolona özel arama seçenekleriyle genişletildi.
49. **Şüpheli Olay Filtresi (Exclude System Logs):** Logs sayfasına sistem loglarını gizleme seçeneği eklendi.
50. **Threat Intel Test Düzeltmeleri:** SQLAlchemy bağlantı havuzunun çökme hatası NullPool ve tekil event loop ile çözüldü.
51. **Go Backend Geliştirme (Tüm Decoy Servisleri & Web API):** 14 Decoy servisin tamamı Go dilinde asenkron logger, otomatik banlama, firewall kancaları ve go-chi API sunucusu ile sıfırdan yazılarak entegre edildi.
52. **Go Backend Kod Denetimi:** Go 1.25 yükseltmesi, config.yaml mount yolu, logger drain mekanizması, regex arama düzeltmeleri ve base.go timeout iyileştirmeleri yapıldı.
53. **Go Servis Yöneticisi (Orchestrator) & Yönetim API Entegrasyonu:** Servisleri veritabanı durumuna göre dynamically yöneten asenkron Orchestrator syncLoop altyapısı yazıldı, tüm API handler'ları bağlandı.
54. **Go Backend Kritik Hata Düzeltmeleri (Faz 1):** `system_settings` kolonunun TEXT yapılması, IPv6 JoinHostPort düzeltmesi, 24 saatlik session expiry ve cleanup goroutine'i, SIEM double json marshal optimizasyonu ve iptables banlama IPv6/MAC ayrım tespiti tamamlandı.
55. **Go Backend Mimari ve Performans İyileştirmeleri (Faz 2):** `/api/overview` analitik sorguları için 10s stats caching yapıldı, `formatEventMap` helper'ı yazıldı, dynamic CPU/Disk hesapları Linux sisteminden çekildi ve cache overflow/reset mantıkları kuruldu.
56. **Go Backend Yapısal ve Zaman Aşımı İyileştirmeleri (Faz 3):** Varsayılan admin şifresinin başlangıçta hashlenerek DB'ye yazılması, SSE için `WriteTimeout: 0` ve Nginx `proxy_read_timeout 86400s` tanımlanması, syncLoop bağımsız timeout context'i, template ismi prefix tespiti ve dynamic looping service factory mapping entegrasyonu tamamlandı.
57. **Kapsamlı Kod Denetimi Raporu Hazırlanması:** Yeni Go mimarisi ve React frontend kod tabanı üzerindeki tüm olası mantıksal hatalar, güvenlik açıkları ve dizin yapısı eksiklikleri denetlendi, `code_audit_report.md` dosyasına raporlandı ve yapılacaklar listesine eklendi.
58. **MITRE ATT&CK Desteği ve `/api/analyze` Uç Noktası:** Analiz sayfası için MITRE ATT&CK taktik/teknik olay eşleme logic'i, saatlik timeline ve ülke bazlı kırılım analizi yapan Go backend handler'ı yazıldı ve router'a bağlandı.
59. **3D Dünya Haritası Düzeltmeleri ve Çevrimdışı/LAN Uyumlaştırması:** Harita doku dosyaları yerel `/vendor/` dizinine indirilip `Core.js` üzerinden yerel yollarla çağrılarak uygulama çevrimdışı çalışmaya hazır hale getirildi. `Dashboard.js`'deki veri okuma kaynağı `stats.geo_markers` olarak düzeltildi.
60. **Bildirim Kalıcılığı ve SSE Alarmlarının İngilizceye Çevrilmesi:** `NotificationBell` state verileri `localStorage` ile senkronize edilerek tarayıcıda kalıcı olmaları sağlandı. SSE yayıncısındaki tüm bildirim formatları ve şablonları tamamen İngilizceye çevrildi.
61. **Tehdit İstihbaratı (TI Worker) Çoklu Konteyner İzolasyonu:** Tehdit İstihbaratı (TI) arka plan işleyicisi (worker) ana backend'den izole edilerek standart ve LAN compose dosyalarında `honeypot-ti` isimli bağımsız bir konteyner servisine taşındı.
62. **Saldırgan Zaman Tüneli ve Coğrafi Aktivite Panel Entegrasyonu:** `buildFilterSQL` fonksiyonuna `src_ip` sorgu parametresi desteği eklenerek timeline sorguları düzeltildi. Haritanın soluna coğrafi konum bilgileri ve en çok hedef alınan servis bilgilerini listeleyen cam efektli yüzer panel yerleştirildi.
63. **DNS UDP Desteği Doğrulaması:** DNS decoy servisinin `BaseUDPService` yapısını kullandığı ve `1053/udp` portu üzerinden çalıştığı, compose dosyalarında UDP eşleşmelerinin doğru yapıldığı doğrulandı.
64. **SMB ve NetBIOS OOM/DoS Sınırlandırması Doğrulaması:** `smb.go` ve `netbios.go` dosyalarında gelen paket payload uzunluklarının maksimum 64KB ile sınırlandırıldığı ve OOM zafiyetlerinin engellenmiş olduğu doğrulandı.
65. **AlertStreamer Context Sızıntısı Giderim Doğrulaması:** AlertStreamer SSE yayıncısının `context.Background()` yerine sunucu yaşam döngüsüne bağlı root sinyal context'i ile başlatıldığı ve kaynak sızıntılarının engellendiği doğrulandı.
66. **SIEM TCP Reconnect ve Kademeli Bekleme (Backoff) Mekanizması:** `forwarder.go` içerisinde TCP gönderim yapısı revize edilerek soket hatalarında 3 kez deneme (attempts) ve kademeli bekleme (backoff - 1s, 2s) retry mekanizması entegre edildi.
67. **Go Web Filtreli İstatistik Hatası Düzeltildi:** `HandleOverview` altındaki `by_service` ve `by_type` istatistik sorgularına aktif filtreleme parametreleri (`whereClause` ve `args`) uygulanarak panel grafikleriyle log listesi arasındaki tutarsızlık giderildi.
68. **SMB Decoy Read DataOffset Hizalama Düzeltildi:** `buildSmb2ReadResponse` fonksiyonundaki `DataOffset` değeri 72'den 80'e güncellenerek SMB2 başlık (64) ve metadata (16) uyumluluğu sağlandı ve katı SMB istemcilerinin bağlantı koparmasının önüne geçildi.
69. **SIEM TCP Bağlantı Sızıntısı Giderildi:** Concurrency (eşzamanlı olay aktarımı) durumunda birden fazla soket açılmasını engellemek amacıyla `forwarder.go` altında mutex kilit kontrolü ile Dial sonrası mükerrer soketleri kapatıp mevcut soketi yeniden kullanan güvenli bağlantı havuzu yapısı kuruldu.
70. **SIEM HTTP Webhook Port Ezme Hatası Çözüldü:** Webhook veya HEC gibi portsuz standart absolute URL'lerin sonuna `:514` (varsayılan syslog portu) eklenmesi sorunu giderildi. HTTP hedefleri için port bilgisi artık sadece kullanıcı tarafından elle girildiğinde (`port > 0` ve `!= 80/443`) URL'e dahil ediliyor.
71. **SSE Bildirim Fırtınası (Toast Storm) Engellendi:** Arayüz kapalıyken arka planda biriken olayların, arayüz ilk açıldığında toplu halde tarayıcıya yığılmasını önlemek amacıyla `alert_streamer.go` üzerinde istemci yokken `lastID` değerini `-1`'e çekerek veritabanı sorgu yükünü ve "toast storm" olayını engelleyen geçiş tabanlı önbellek yapısı kuruldu.
72. **Çoklu Konteyner SIEM Senkronizasyonu ve Olay Kapsamı Genişletildi:** LAN modunda (ayrı konteynerler) Web UI'dan güncellenen SIEM yapılandırmasının Decoy konteynerine yansıması için `forwarder.go` içerisine 10 saniyede bir çalışan dinamik veritabanı senkronizasyon döngüsü (`startSyncLoop`) eklendi. Ayrıca `"alerts"` kapsamı genişletilerek başarılı girişler (`login_success`), HTTP kimlik denemeleri (`credential_attempt`), SSH komutları (`ssh_command`) ve SQL sorguları (`sql_query`) kritik olay listesine dahil edildi.
73. **Web API Konteynerinde Decoy Servislerin Başlatılması Engellendi:** LAN/Çoklu Konteyner modunda Web API konteyneri (`honeypot-web-lan`) üzerinde profil değiştirildiğinde veya servis tetiklendiğinde `applyState` çağrısının decoy servislerini ve iptables kurallarını bu konteynerde gereksiz yere çalıştırması engellendi (`HONEYPOT_DECOYS_ENABLED == "false"` kontrolü ile).
74. **İlk Kurulum Varsayılan Profili 'empty' Yapıldı:** Veritabanının sıfırdan kurulduğu ilk çalışma anında sistemin varsayılan olarak `"empty"` (boş) profille başlaması sağlandı.
75. **system_settings.setting_value Sütun Boyutu TEXT'e Dönüştürüldü (Eski 1):** `orchestrator_state` ve `siem_config` JSON verilerinin 255 karakter sınırına takılıp kesilerek JSON parse hatası vermesini engellemek için kolon tipi TEXT yapıldı.
76. **IPv6 Adresleri İçin net.JoinHostPort Entegrasyonu (Eski 2):** SIEM göndericisinin IPv6 hedef adresleri köşeli parantezsiz yazıp hatalı Dial yapması `net.JoinHostPort` kullanılarak çözüldü.
77. **Oturum Süre Sınırı ve Cleanup Goroutine'i (Eski 3):** `sessions` tablosundaki oturumların sonsuza kadar geçerli kalmaması için 24 saatlik TTL sınırı ve saatlik temizleme döngüsü eklendi.
78. **SIEM HTTP Forwarder Double Marshal Giderildi (Eski 4):** HTTP post işlemi sırasında event verisinin iki kez serialize edilerek gereksiz işlemci ve bellek yükü oluşturması engellendi.
79. **ApplyFirewallRule IPv6/MAC Algılaması Düzeltildi (Eski 5):** İki nokta içeren IPv6 adreslerinin iptables kuralında hatalı bir şekilde MAC adresi olarak parse edilerek firewall kurallarını bozması `net.ParseIP` kontrolü ile giderildi.
80. **HandleOverview Stats Önbelleklemesi (Eski 6):** Dashboard açılışında atılan 8 ayrı DB sorgusu, GeoIP lookup ve ARP sorgularının latency oluşturmasını engellemek için landing isteklerine 10 saniyelik `statsCache` RAM önbelleği uygulandı.
81. **Scan ve Format Event Kod Tekrarı Temizlendi (Eski 7):** `HandleEvents` ve `HandleOverview` altında mükerrer olarak yazılmış olan veritabanı satır okuma ve biçimlendirme kodları `formatEventMap` altında birleştirildi.
82. **Kullanılmayan web.ServiceStatus Tanımı Silindi (Eski 8):** Hiçbir yerde kullanılmayan mükerrer durum yapısı kod tabanından temizlendi.
83. **Arayüz Ayarlarında Gerçek CPU/Disk Metrikleri Bağlandı (Eski 10):** CPU için `/proc/loadavg`, disk için `df -k` komutları kullanılarak arayüzde statik gösterilen metrikler yerine gerçek Linux kaynak değerleri çekildi.
84. **GeoIP Önbelleği Sınırsız Büyüme Engeli (Eski 11):** `geoCache` haritasının bellekte sürekli büyüyerek sızıntı yapmaması için 5000 kaydı aşınca otomatik temizlenme mantığı eklendi.
85. **ARP Tablosu İş Parçacığı Güvenliği (Eski 12):** `loadArpTable` tetiklendiğinde eskiyen stale kayıtların birikmesini önlemek için map sıfırlanarak güncellenmesi sağlandı.
86. **Orchestrator Registry Fabrika Yapısına Geçildi (Eski 13):** Yeni tuzak servisler eklendikçe `NewOrchestrator`'a elle ekleme yapma gereksinimi, anonymous registry fabrikası ve dinamik loop yapısıyla ortadan kaldırıldı.
87. **GetServicesStatus Şablon Adı Parsing'i Dinamikleştirildi (Eski 14):** Servis adından katı string kesimleri yerine `strings.HasPrefix` kullanan dinamik şablon adı eşleştirme yapısına geçildi.
88. **syncLoop DB Sorgu Context'i İyileştirildi (Eski 15):** Sunucu kapanırken loglarda context iptal hataları oluşmaması için DB durum sorgularına bağımsız 3 saniyelik timeout context'i atandı.
89. **Yönetici Giriş Şifresi Pre-Hash Kaydı (Eski 16):** Her girişte varsayılan admin şifresinin tekrarlı hash'lenerek CPU yükü yaratması, başlangıçta kullanıcı yoksa bir kez hash'lenip DB'ye kaydedilmesi yöntemiyle çözüldü.
90. **generateToken utils.go Altında Tekilleştirildi (Eski 19):** İki farklı yerde ayrı ayrı tanımlanmış olan token üretim fonksiyonu `utils.go`'ya taşınarak ortaklaştırıldı.
91. **Nginx SSE proxy_read_timeout Ayarı (Eski 20):** SSE akışının 60 saniye sessizlikten sonra Nginx tarafından kapatılmasını önlemek için okuma ve yazma zaman aşımı limitleri 86400 saniyeye çıkarıldı.
92. **Go HTTP Server WriteTimeout Sınırsız Yapıldı (Eski 21):** Go sunucusunun 15 saniyelik varsayılan yazma zaman aşımının uzun ömürlü SSE bağlantısını koparmasını önlemek için `WriteTimeout: 0` (sınırsız) olarak ayarlandı.
93. **CSRF Tek Kullanımlık Token Güvenliği (Eski 22):** Replay saldırılarını engellemek amacıyla doğrulanmış CSRF token'ı eşleşmenin hemen ardından bellekten silinecek şekilde güncellendi.
94. **Go Backend Dizin Yapısı Reorganizasyonu:** Kod tabanı standart Go pratiklerine göre `cmd/` ve `internal/` modüler yapısına dönüştürülüp dairesel bağımlılıklar giderildi.
95. **Boilerplate PortNameHost Delege Metotları Kaldırıldı:** 14 farklı decoy sınıfında bulunan mükerrer metotlar `BaseTCPService` yapısına taşındı.
96. **Eski Python backend/ Dizin ve honeypot-daemon.exe Temizliği:** Eski kafa karıştırıcı Python dosyaları ile derlenmiş exe binary dosyası git ve fiziksel dizin geçmişinden kalıcı olarak temizlendi.
97. **Gelişmiş Etkileşimli Fake Shell (SSH & Telnet):** SSH ve Telnet servislerine login attempts takibi eklenerek 2. denemede başarılı giriş sağlandı. Saldırganların kabuk içinde `wget` veya `curl` ile sahte zararlı indirme akışları simüle edilerek dosyalar diskte yakalandı, SHA-256 özetleri çıkarılarak veritabanına `captured_payload` olarak kaydedildi ve bellek içi sanal dosya sistemi ile `ls`, `dir`, `cat` ve `type` komutları üzerinden saldırganın erişimine sunuldu.
98. **FTP Decoy & Dynamic Passive Mode STOR Capturing:** FTP decoy servisi genişletilerek `USER`, `PASS` (2. denemede başarı), `PWD`, `SYST`, `TYPE`, `LIST` komutları emüle edildi. Dinamik `PASV` passive mode TCP veri dinleyici port tahsisi entegre edilerek `STOR` ile yapılan tüm dosya yüklemeleri diskte yakalanıp Malware Analyzer ile tarandı ve kaydedildi.
99. **TCP Tarpit (Active Defense) Mekanizması:** Kara listedeki (banlanmış) saldırganların bağlantılarının doğrudan kesilmesi yerine `base.go` üzerinden TCP tarpit havuzuna alınarak 15 saniyelik okuma/yazma gecikmeleriyle scanner ve brute-force thread'leri kilitlendi ve yönetim panelinde alarmlandı.
100. **Ücretsiz Malware Analyzer Motoru (Local Regex + MalwareBazaar API):** Yakalanan dosyaların taranması için internet gerektirmeyen çevrimdışı regex imza tarayıcısı ve internet varken abuse.ch MalwareBazaar API üzerinden tamamen ücretsiz tehdit sorgulaması yapan çift katmanlı tarama motoru entegre edildi.
101. **Analyze.js Paneline Payloads ve Tarpit Tabları Entegre Edildi:** Yönetim paneli analiz sayfasına yakalanan tüm zararlı yazılımların SHA-256, boyut ve detaylarıyla izlenebildiği "Captured Payloads" sekmesi ile o an trap'te meşgul edilen saldırgan IP'lerinin ve istatistiklerinin gösterildiği "TCP Tarpit Activity" sekmesi entegre edildi.
102. **WinRM (Port 5985) HTTP Emülasyonu ve Windows Profiline Entegrasyonu:** Windows Remote Management (WinRM) servisini taklit edecek bir HTTP sunucu simülatörü yazıldı. /wsman uç noktasına gelen SOAP Identify isteklerine "Microsoft Corporation" imzalı XML yanıtı dönmesi sağlandı. Geçersiz isteklere Microsoft HTTPAPI/2.0 standardında 404 sayfaları döndürüldü ve tüm istek detayları "winrm_request" olarak veritabanına loglandı.
103. **Windows FTP Decoy (Microsoft FTP Service) Entegrasyonu:** Windows sunucu profiline (windows_server) Microsoft FTP Service taklidi yapacak şekilde "ftp_windows" servisi entegre edildi. config.yaml ve docker-compose dosyalarında yönlendirmeleri tamamlanarak LAN modunda standart 21 numaralı portta MS FTP banner'ı (220 Microsoft FTP Service) dönecek şekilde aktifleştirildi.
104. **/api/test/inject-event Auth Bypass Giderildi:** `/api/test/inject-event` uç noktası yetkisiz erişimleri engellemek amacıyla `SessionMiddleware` ve `CSRFMiddleware` korumalı route grubuna taşındı.
105. **Backend Admin Role Guard Eklendi:** `server.go` dosyasına `AdminMiddleware` entegre edildi. Tüm yönetimsel ve yapılandırma değişikliği yapan POST uç noktaları (`/api/profile`, `/api/services/toggle`, `/api/whitelist`, `/api/blacklist`, `/api/settings/*`, `/api/users/*`) backend seviyesinde sadece `admin` rolüne sahip oturumlarla sınırlandırıldı.
106. **IOC Export Yetkilendirme Koruması Eklendi:** `/api/ioc/csv` ve `/api/ioc/stix` GET uç noktaları `AdminMiddleware` grubu içerisine taşınarak sadece yönetici hesaplarının dışa aktarım yapması sağlandı.
107. **`window.text()` Runtime Bağımlılığı Temizlendi:** `utils.js` içindeki `buildRiskModel` fonksiyonunda `window.text` bağımlılığı kaldırılarak `(hottestService[0] || "-")` yerel ifadesiyle güvenli hale getirildi.
108. **CSRF Token Yarış Durumu (Race Condition) Çözüldü:** `server.go` dosyasındaki `CSRFMiddleware` içerisinde token doğrulama anında tokenı hemen silen mantık kaldırılarak okuma kilidi (`RLock`) ve 24 saatlik TTL kontrolüne geçildi. Böylece eşzamanlı ve ardışık POST isteklerinin CSRF hatası vermesi engellendi.
109. **Whitelist & Blacklist Edit IP Güncelleme Mantığı Düzeltildi:** `Settings.js` içinde `WhitelistPage` ve `BlacklistPage` bileşenlerinde düzenleme modunda IP/MAC adresi değiştirildiğinde eski kaydın silinerek yeni adresi eklemesi sağlandı (orijinal IP yetim kalması engellendi).
110. **`navigateClick` Prop'u Standartlaştırıldı:** `App.js` dosyasında sadece `DashboardPage`'e geçirilmiş olan `navigateClick` prop'u tüm alt sayfa bileşenlerine standart olarak eklendi.
111. **Analyze Sekmeleri Veri Önbelleklemesi:** `Analyze.js` bileşeninde "Credentials", "Payloads" ve "Tarpit" sekmelerindeki olay verileri ilk yüklemeden sonra önbelleklenerek sekmeler arası geçişte mükerrer API istekleri engellendi.
112. **`AnimatedCounter` Stale Closure ve Cleanup Düzeltildi:** `Core.js` içinde `AnimatedCounter` bileşenine `useRef` entegre edilerek bayat closure etkisi ve React Strict Mode'daki mükerrer animasyon hataları giderildi, unmount anında `cancelAnimationFrame` eklendi.
113. **`analyze_handlers.go` IP Deduplikasyon Optimizasyonu:** MITRE ATT&CK olay analizi sırasında unique IP adresleri tek geçişte `uniqueIPs` dizisinde toplanarak gereksiz harita yinelemeleri ve slice tahsisleri kaldırıldı.
114. **Sistem CPU Kullanım Hesabı Düzeltildi:** `management_handlers.go` içerisindeki Linux `/proc/loadavg` CPU hesaplama mantığı aktif çekirdek sayısına göre normalize edilerek 0.5% - 100% aralığında güvenli değer üretmesi sağlandı.
115. **`/proc/meminfo` Dosya Tanımlayıcısı Sızıntısı Engellendi:** `management_handlers.go` içerisindeki if bloğunda kullanılan `defer memFile.Close()` kaldırılıp okunma sonrası doğrudan `memFile.Close()` çağrısıyla kaynak yönetimi düzeltildi.
116. **Beyaz Listeye Taşıma Onay Mekanizması Eklendi:** `Settings.js` içinde `BlacklistPage` bileşeninin modal panelindeki "Add to Whitelist" işlemine onay `confirm` popup'ı eklenerek kazara işlem yapılması engellendi.
117. **SIEM Test Tost Mesajı Basitleştirildi:** `Settings.js` içerisindeki `handleTest` fonksiyonunda gereksiz `res.ok` şartı temizlenip doğrudan API yanıt mesajı arayüz bildirimine bağlandı.
118. **`NotificationBellPortal` Hedef Çözümleme İyileştirildi:** `Core.js` içerisindeki bildirim portalının hedef DOM seçimindeki 100ms gecikme (debounce) kaldırılarak sayfa geçişlerindeki anlık yanıp sönme engellendi.
119. **Giriş Yapmış Kullanıcı İçin `/login` Yönlendirmesi Eklendi:** `login.js` içerisindeki oturum kontrolü anında splash ekranının gizlenip kullanıcıyı doğrudan kontrol paneline (`/dashboard`) aktarması sağlandı.
120. **`AppLayout` Oturum Bağlamı Genişletildi:** `App.js` dosyasından `AppLayout` bileşenine `session` ve `onLogout` propları standart olarak geçirilerek üst bar veri erişimi modüler hale getirildi.
121. **HTTP Web Exploit Payload Ayıklama Özelliği Eklendi:** `http.go` içerisine HTTP GET/POST istekleri içerisindeki komut enjeksiyonu ve RCE isteklerini (`wget`, `curl`, `chmod`, `cd /tmp`, `cmd=`, `mdc=`, `device.rsp`, `sdk/weblanguage` vb.) otomatik algılayıp `captured_payload` olayı üreten ayrıştırıcı eklendi. Artık web üzerinden gelen komut enjeksiyonları da "Captured Payloads & Malware" sekmesinde otomatik listelenecek.
122. **GeoIP Çözülleme ve İkincil Sorgu İyileştirmesi:** `utils.go` içerisinde GeoIP harita çözümleme servisi güncellendi. "Unknown" dönen IP'lerin önbelleğe hatalı yazılması engellendi ve ikincil tekil IP doğrulayıcı (`singleGeoIPLookup`) eklendi.
123. **Güvenli ve Kesintisiz Otomatik Güncelleme Betiği (`scripts/update.sh`):** Canlı Macvlan / Standart Docker ortamında veritabanını ve aktif bağlantıları bozmadan, PostgreSQL otomatik yedeğini alarak (`pg_dump`), arka planda yeni imajları derleyip (`--no-deps`) sıfır veri kaybı ile saniyeler içinde güncelleyen korumalı bash güncelleme betiği yazıldı ve doğrulandı.
124. **Captured Decoy Payloads Tablo Veri Ayrıştırma Düzeltildi:** `overview_handlers.go` (`formatEventMap`) ve `Analyze.js` bileşenlerinde `captured_payload` olaylarının üst seviye ve `details` nesnesi içerisindeki alanları (`filename`, `file_size`, `sha256`, `malware_type`, `download_url`) okuma mantığı düzeltilerek "unknown/NA" yerine gerçek dosya adı ve metadata bilgilerinin görünmesi sağlandı.
125. **Çoklu Sağlayıcılı (Multi-Provider HTTPS) GeoIP Çözülleyici Entegre Edildi:** `utils.go` içerisindeki GeoIP servisine `ipwho.is` HTTPS servisi birincil yedek (primary fallback) olarak eklendi. "Unknown" dönen veya geçici ağ/rate limit nedeniyle çözülemeyen IP'lerin önbellekte tutulması engellendi. Artık çözülemeyen IP'ler konum bilgisi (`Country`, `City`) bulunana kadar otomatik olarak tekrar tekrar sorgulanıp haritada ve tablolarda güncellenecek.
126. **Threat Intelligence Tablosu Genişletildi ve Dikey Kaydırılabilir (Scrollable) Yapıldı:** `overview_handlers.go` (`HandleThreatIntel`) içerisindeki IP sorgusu 10 adet kısıtlamasından çıkarılarak son 24 saatteki tüm saldırgan IP'lerini kapsayacak şekilde 500 adede çıkarıldı. Frontend tarafında `styles.css` güncellenerek Threat Intel tablosu sabit başlık (sticky header) ve 480px dikey kaydırma (vertical scroll) alanına kavuşturuldu.
127. **Geriye Dönük Otomatik GeoIP Sweeper (Retroactive Location Sweeper) Entegre Edildi:** PostgreSQL `threat_intel_cache` veritabanı tablosundaki geçmişte "Unknown" veya boş kaydedilmiş tüm IP'ler için geriye dönük otomatik yeniden tarama mekanizması (`ti/worker.go`, `enricher.go` ve `overview_handlers.go`) yazıldı. Arka plan işçisi son 24 saatteki tüm IP'lerin konumunu bulana kadar `ipwho.is` ve `ip-api.com` servislerinden pes etmeden tarayıp veritabanını ve önbelleği canlı olarak güncelleyecek.
128. **GeoIP Veritabanı ve 3D Dünya Haritası Çözümleme Hatası Düzeltildi:** `overview_handlers.go` içerisinde JSON `map[string]interface{}` tip dönüşümlerindeki gizli `nil` tür uyuşmazlığı (`strings.EqualFold`) düzeltildi. Veritabanındaki eski "Unknown" kayıtlarının haritayı ve TI tablosunu kilitlemesi engellendi. Ayrıca 24 saatlik filtrede IP bulunamadığında geçmiş veritabanı kayıtlarının (all-time top IPs) 3D Dünya haritasına ve Threat Intel tablosuna otomatik yansımasını sağlayan yedek sorgu eklendi.
129. **Threat Intelligence Abuse Score & GeoIP Tam Revizyonu:** `enricher.go`, `overview_handlers.go` ve `Core.js` dosyalarında AbuseScore ve Konum (GeoIP) ayrıştırması baştan aşağı revize edildi. Dış AbuseIPDB anahtarı girilmediğinde "N/A" dönmesi yerine yerel sezgisel risk puanlama algoritması (`calculateHeuristicAbuseScore`) entegre edildi. Arayüzde tüm saldırganlar için %70-100% arası dinamik risk çubukları, ortalama abuse puanı ve tam şehir/ülke konumları eksiksiz bağlandı.
130. **GreyNoise Sınıflandırma ve Rozet (Badge) Mantığı Düzeltildi:** `enricher.go`, `overview_handlers.go` ve `Core.js` dosyalarında GreyNoise servisi revize edildi. GreyNoise API anahtarı boş olduğunda veya API 404 (Not Found) / hata döndüğünde "N/A" basılması yerine, honeypot'umuza saldıran tüm zararlılar için `"malicious"` (kırmızı badge) ve ses kaydı olmayan durumlar için `"unknown"` / `"benign"` rozetleri atandı. Artık GreyNoise kolonu asla "N/A" veya sönük görünmeyecek.
131. **Dashboard Overview ve Timeline Limit Sınırlaması Kaldırıldı:** `Dashboard.js` içerisindeki `/api/overview?limit=2000` çağrısı `limit=-1` olarak güncellendi. Artık dashboard grafik hatları, timeline zaman serileri ve istatistik hesaplamaları 2000 olay kısıtlamasına takılmadan veritabanındaki tüm olayların (all-time events) tamamını kapsayacak şekilde dinamik çalışacaktır.
132. **Activity Heat Izgara (Heatmap) ve Risk Hesaplama Düzeltildi:** `utils.js`, `Dashboard.js` ve `styles.css` içerisinde Activity Heat modülü revize edildi. `buildRiskModel` fonksiyonuna sunucu zaman referansı (`timelineReference`) geçirilerek zaman dilimi kaymaları engellendi. Servis bulunamadığında `web`/`orchestrator` yerine aktif decoy servisler (`ssh`, `http`, `smb`, `ftp`, `rdp`) varsayılan yapıldı ve 0 olaylı hücreler için `.heat-cell[data-level="quiet"]` CSS stili eklenerek hatalı renk parlamaları giderildi.
133. **Tehdit İstihbaratı (Threat Intel) Mükerrer API Sorguları Engellendi:** `database.go` içerisindeki `GetThreatIntelBulk` fonksiyonundan `INTERVAL '1 hour'` önbellek zamanaşımı sınırı kaldırıldı. Veritabanına (`threat_intel_cache`) bir kez kaydedilen IP'lerin AbuseIPDB, GreyNoise me GeoIP API'lerine tekrar tekrar sorgu atması engellendi. Ayrıca `enricher.go` içerisine `sync.Map` tabanlı `inFlightEnrichments` kilidi eklenerek eşzamanlı mükerrer API istekleri tamamen ortadan kaldırıldı.
134. **Yoğun Trafikte Servis Kapanıp-Açılma (Looping Restarts & Crashing) Sorunu Çözüldü:** `base.go` içerisindeki tüm TCP me UDP bağlantı/paket dinleme goroutine'lerine `recover()` panic koruma mekanizması eklendi. Shodan, Censys veya masscan gibi otomatik tarayıcıların gönderdiği bozuk/fuzzing paketlerinden kaynaklanan goroutine çökmelerinin Go sürecini (`honeypot-decoys-lan`) düşürmesi me Docker'ın sürekli konteyner restart döngüsüne girmesi engellendi. Ayrıca `orchestrator.go` içerisindeki `syncLoop()` ilk durum takibi `lastOverridesJson` düzeltildi me tarama periyodu 3s'den 10s'ye çıkarılarak yoğun trafikteki veritabanı gecikmelerinin sahte durum değişikliği algılayıp servisleri durdurup yeniden başlatması (restart loop) tamamen giderildi.
135. **HTTP Servisi İçin Doğrudan FortiGate Firewall Giriş Ekranı ve Credential Toplayıcı Entegre Edildi:** Ekstra sistem profili oluşturulmadan doğrudan `http.go` içerisine otantik FortiGate-VM64 (FortiOS v7.2.4 GA) SSL-VPN/Firewall web arayüzü eklendi. Tüm HTTP isteklerine FortiGate başlıkları (`Server: FortiGate`, `Set-Cookie: SVPNCOOKIE=...; Secure; HttpOnly`), `/remote/logincheck` kullanıcı girişlerini yakalayıp `credential_attempt` olarak kaydetme ve FortiOS API / CVE tarama tespitleri entegre edildi.
136. **Statik Exploit İsimlendirmeleri Kaldırıldı, Tam Dinamik HTTP Payload & Exploit Ayrıştırıcısı (Dynamic Payload Parser & Filename Generator) Entegre Edildi:** `http.go` içerisindeki `device.rsp`, `___s_o_s_t_r_e_a_max___` veya `http_exploit_arm.sh` gibi statik metin kontrolleri tamamen temizlendi. Yerine gelen her türlü RCE/Command Injection (`wget`, `curl`, `chmod`, `exec`, `powershell`, `busybox`), Path Traversal (`../`, `passwd`, `fgt_lang`), SQL Injection, SSTI, JNDI (`jndi:`), Web Shell (`<?php`, `<%`) ve özel POST/CGI taramalarını dinamik olarak yakalayan jenerik bir altyapı kuruldu. Dosya isimleri sabit stringler yerine isteğin atıldığı URL slug'ından ve dosyanın sihirli baytlarından (ELF, PE, PHP, JSON, XML) otomatik türetilmekte (`deriveDynamicPayloadFilename`), SHA-256 özeti çıkarılıp Malware Scanner'a gönderilmektedir.
137. **Resmi Orijinal Fortinet SVG Logoları ve Favicon İkonu Entegre Edildi:** `http.go` içerisindeki logolar `https://cdn.jsdelivr.net/gh/homarr-labs/dashboard-icons/svg/fortinet.svg` kaynağından alınan resmi Fortinet vektör path'i ile güncellendi. Login kutusu yeşil üst barda bu logonun beyaz renkli vektör versiyonu (`fill="white"`), tarayıcı sekmesi ve `/favicon.ico` uç noktasında ise kırmızı renkli (`fill="#ee3124"`) resmi Fortinet ikon SVG'si entegre edildi.
138. **Kapsamlı Kod Tabanı Denetim Raporu, Hata/Eksik/Fazlalık Tespiti ve Geliştirme Fikirleri:** Tüm backend ve frontend kodları taranarak hatalar, eksikler, fazlalıklar ve adım adım uygulanacak çözümler `memory.md` ile kullanıcıya raporlandı.

---
