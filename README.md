# Honeypot Director (formerly Orchestrator)

Profil tabanlı, modüler ve lab odaklı bir honeypot yönetim sistemi. Bu sistem, modern mikroservis mimarisiyle tasarlanmış olup sahte servis listener'larını yönetir, ağ tabanlı (TCP/IP) parmak izi taklidi yapar ve siber olayları PostgreSQL üzerinde toplayarak gelişmiş bir Threat Intelligence (Tehdit İstihbaratı) analizi sunar.

Bu proje gerçek servis, exploit veya saldırı aracı değildir. Amaç kontrollü bir savunma/lab ortamında tarama, parmak izi alma ve kimlik denemesi gibi saldırgan davranışlarını gözlemlemektir.

## 🏗️ Mimari

Proje Docker ile çalışır ve görev odaklı servislere ayrılmıştır:

- **`frontend`**: React tabanlı modern Single Page Application (SPA). Nginx üzerinden **yalnızca HTTPS** ile sunulur (standart modda `https://<sunucu>:8443`, LAN modunda `https://<sunucu>`; düz HTTP portu yalnızca yönlendirir). HSTS, CSP ve diğer güvenlik başlıkları açıktır; oturum çerezi `Secure` + `HttpOnly`.
- **`honeypot-web`**: Yalnızca panel API'si. Saldırganın dokunduğu hiçbir şeyi çalıştırmaz: yetkisiz kullanıcı (65534), sıfır Linux yetkisi, salt-okunur kök dosya sistemi. Şemayı taşıyan (migration) tek düğümdür.
- **`honeypot-firewall`**: Decoy pod'unun ağ bekçisi. Ağ alanının (portlar, ağlar) sahibi odur; decoy'lar bu ağ alanına katılır. NET_ADMIN yetkisi yalnızca onda var, bu yüzden decoy tamamen ele geçirilse bile kuralları değiştiremez.
  - Dışarıya yalnızca saldırgana verilen yanıtlara, veritabanına, sandbox broker'ına, tanımlı SIEM hedefine ve (payload çekme açıksa) dakikada 20 bağlantıyla sınırlı, herkese açık adreslere HTTP(S) çıkışına izin verir.
  - LAN, host, bulut metadata adresi ve diğer her şey reddedilir ve `egress_blocked` olayı olarak raporlanır: decoy'un ele geçirildiğinin en net işareti.
  - Gelen port izin listesini, blacklist'i ve profilin işletim sistemi parmak izini (TTL, TCP seçenekleri) de bu servis uygular.
  - Kurallar yerleşmeden decoy'lar başlamaz. Firewall konteyneri yeniden oluşturulursa decoy'ları da yeniden başlatın (`docker compose up -d`).
- **`honeypot-decoys`**: HTTP, SSH, FTP, SMB, RDP gibi decoy listener'ları. Saldırganın konuştuğu tek konteyner olduğu için en az yetkiyle çalışır:
  - Root olarak başlar, yalnızca volume sahipliğini düzeltir ve hemen uid 65534'e düşer; elinde yalnızca `NET_BIND_SERVICE` (1024 altı portlar) kalır.
  - İndirme denemeleri dakikada 20 (IP başına 5) ile sınırlı (`HONEYPOT_PAYLOAD_RATE`, `HONEYPOT_PAYLOAD_RATE_PER_IP`). Yakalanan dosyalar aynı içerik bir kez olacak şekilde saklanır; klasör `HONEYPOT_PAYLOAD_QUOTA_MB` (varsayılan 512) sınırını aşınca en eskiler silinir.
  - Postgres'e ayrı `honeypot_decoy` rolüyle bağlanır. Bu rol olay ve TTY kaydı **ekleyebilir** ama okuyamaz, değiştiremez, silemez; panel kullanıcılarını, oturumları, TI önbelleğini göremez; tablo oluşturamaz/silemez. Decoy süreci tamamen ele geçirilse bile kendi izini silemez ve panele sıçrayamaz.
  - SSH host anahtarları (RSA, ECDSA, Ed25519) `honeypot_state` volume'unda kalıcıdır; yeniden başlatmada değişip geri dönen saldırgana "host key changed" uyarısı vermez.
- **`honeypot-sandbox`** (yüksek etkileşim): Yemden aldığı şifreyle giren saldırgan (varsayılan `HONEYPOT_SANDBOX_POLICY=breadcrumb`), emüle shell yerine **gerçek bir Ubuntu bash'ine** alınır. Konteyner aynı persona'yı taşır: hostname, kullanıcılar, kernel sürümü ve yem dosyaları aynıdır.
  - Ağı yok, hiçbir Linux yetkisi yok, `no-new-privileges`; CPU, bellek, işlem (fork bomb), disk ve süre sınırlıdır.
  - Aynı IP'nin pencereleri aynı kutuyu paylaşır; kutu son oturumdan 2 dakika sonra silinir.
  - SSH ve Telnet için çalışır. Telnet'te sunucu, telnetd gibi karakter moduna geçer; pencere boyutu ve terminal tipi istemciden alınır.
  - Her tuş TTY kaydına girer, komutlar `ssh_command` / `telnet_command` (`mode: sandbox`) olarak loglanır. Bağlantı koparsa oturum kapatılır ve rapor yine alınır.
  - Oturum sonunda değişen dosyalar listelenir (`sandbox_fs_changes`); bırakılan dosyalar analiz edilip `captured_payload` olarak saklanır. `wget`/`curl` ile denenen indirmeler honeypot tarafından güvenli şekilde ayrıca çekilir.
  - Broker Docker soketini tutan tek servistir. Saldırgana açık değildir (yalnızca decoy'ların ulaşabildiği iç ağda, jetonla), root değildir (yalnızca docker grubuyla) ve veritabanına dokunmaz. Broker çökerse veya kapasite dolarsa saldırgan fark etmeden emüle shell'e düşer.
  - Bilinen sınırlar: konteyner host çekirdeğini paylaşır, `/proc/version` gerçek çekirdeği gösterir; setuid araçlar (`crontab`, `sudo`) çalışmaz. En güçlü yalıtım için gVisor kurup `HONEYPOT_SANDBOX_RUNTIME=runsc` verin. Kapatmak için `HONEYPOT_SANDBOX_POLICY=off`.
- **`honeypot-ti`**: Threat Intelligence (Tehdit İstihbaratı) işçisidir. Belirli aralıklarla veritabanındaki yeni IP adreslerini tarar; AbuseIPDB, GreyNoise, Tor Exit Node ve GeoIP veritabanları üzerinden saldırgan IP'lerini zenginleştirir. API anahtarı yoksa veya sorgu başarısız olursa skor uydurulmaz: Abuse skoru `N/A`, GreyNoise sınıfı `unknown` gösterilir. Sonuçlar 24 saat önbelleklenir; eksik kalan (hata alan ya da sonradan anahtar eklenen) kayıtlar 1 saat sonra yeniden sorgulanır.
- **`postgres`**: Sistem state'ini, olay (event) loglarını, kullanıcı ayarlarını ve TI önbelleğini saklayan merkezi veritabanı sunucusudur.

## 🛡️ Profiller ve Yüzeyler

- `empty`: Honeypot listener açılmaz, sadece altyapı çalışır.
- `linux_server`: HTTP, SSH, FTP ve Telnet yüzeyi sunar. TCP TTL değeri 64 olarak ayarlanır.
- `windows_server`: HTTP, DNS, NetBIOS, LDAP, LDAPS, MSSQL, RDP, SMB, LLMNR, NBTNS ve SSH yüzeyi sunar. TCP TTL değeri 128 yapılır, TCP pencereleri Windows Server mimarisine benzetilir.
- HTTP decoy'u profile uyar: `linux_server` Ubuntu'nun nginx 1.18.0 varsayılan sitesi gibi, `windows_server` IIS 10 varsayılan sitesi gibi yanıt verir. Başlıklar, hata sayfaları ve 405/404 davranışı gerçek sunucununkiyle aynıdır (nmap ve whatweb gerçek sunucu olarak tanır). Linux'ta sunulan `index.html`, kabukta `/var/www/html/index.html` olarak görünen dosyanın aynısıdır.
- FortiGate SSL-VPN giriş sayfasını istersen `HONEYPOT_HTTP_PERSONA=fortigate` ver (`nginx` veya `iis` ile de zorlanabilir). İstek loglama ve payload yakalama üç persona'da da aynıdır.

Profil değişimi panelden tek tuşla atomik olarak yapılır. Bir servis başlatılamazsa orkestratör önceki profil durumuna güvenli şekilde geri döner (rollback).

## 📟 Telnet ve IoT Botnetleri

- Telnet, gerçek telnetd gibi bağlantının başında seçenek görüşmesi yapar (Linux: TTYPE, TSPEED, XDISPLOC, NEW-ENVIRON; Windows: tlntsvr dizisi). Oturum karakter modunda ve sunucu yankısıyla çalışır; backspace, ^C ve ^U gerçek terminaldeki gibi işler.
- İstemcinin terminal tipi ve pencere boyutu kabuğa geçer (`$TERM`, `stty size`). Görüşmenin kendisi `telnet_negotiation` olayı olarak loglanır: tam istemci mi, Mirai tarzı bot mu, ham soket mi?
- Mirai ve türevlerinin akışı sonuna kadar çalışır:
  - `/bin/busybox ECCHI` probu `applet not found` alır.
  - `cat /bin/echo` gerçek bir x86-64 ELF başlığı döndürür, böylece bot mimariyi seçebilir.
  - `echo -ne '\x..' >> dosya` ile yeniden kurulan ikili, çalıştırıldığında `captured_payload` (`source: shell_drop`) olarak yakalanır ve saklanır.
  - `tftp` denemeleri adresleriyle kaydedilir ama çekilmez.

## 🕸️ Ağ Ayarları ve Kimlik Taklidi (Network Tuning)

Orkestratör, uygulanan profile göre konteynerin ağ ad alanında (network namespace) çekirdek parametrelerini değiştirerek TCP/IP parmak izi (fingerprint) taklidi gerçekleştirir:
- **Windows Emülasyonu**: `iptables -t mangle` (`HONEYPOT_FP` zinciri) ile giden paketlerde TTL `128` yapılır, TCP timestamp seçeneği ve ECN kaldırılır. Bu yalnızca `NET_ADMIN` yetkisi gerektirir; konteyner `privileged` çalışmaz. Konteyner privileged çalıştırılırsa ek olarak sysctl ayarları (tampon boyutları, DSACK vb.) da uygulanır.
- **Dinamik Güvenlik Duvarı (iptables)**: Sadece açık olması gereken honeypot portlarına izin verilir. Diğer tüm bağlantılar ve ICMP/Ping provaları sessizce DROP edilerek açık olmayan portlar hakkında saldırgana bilgi verilmez.
- **Sınırlama**: TCP seçenek sıralaması ve IP ID davranışı Linux çekirdeğinin varsayılanı olarak kalır; gelişmiş OS tespiti (ör. `nmap -O`) sistemi yine Linux olarak tanıyabilir.

## 🔑 Giriş Politikası ve Yemler (Breadcrumbs)

- Decoy'lar gerçek bir sunucu gibi davranır: aynı kimlik bilgisi her seferinde ve her serviste (SSH, Telnet, FTP) çalışır, diğerleri her seferinde reddedilir. Eski "ikinci denemede her şifre geçer" davranışı kaldırıldı; bu bilinen bir honeypot iziydi.
- **Zayıf şifreler** (`HONEYPOT_LOGIN_POLICY=weak`, varsayılan): kısa ve bilinçli seçilmiş bir liste. Bot sözlüklerinin ilk sıralarındaki şifreler (`root/root`, `root/123456`) bu listede yok. `HONEYPOT_WEAK_CREDENTIALS="kullanıcı:şifre,..."` ile değiştirilebilir.
- **Yemler**: shell geçmişi (`/root/.bash_history`), web uygulamasının `.env` dosyası, yönetici notları ve FTP'deki `backup.conf` içine tahmin edilemez kimlik bilgileri gömülür. Şifreler veritabanındaki bir tohumdan türetilir, yeniden başlatmada değişmez.
  - Bir yem dosyasının okunması `breadcrumb_read` olayı üretir.
  - Yemdeki kimlik bilgisinin herhangi bir serviste kullanılması `breadcrumb_used` olayı üretir. Bu, klavyenin başında bir insan olduğunun en güçlü işaretidir.
- `HONEYPOT_LOGIN_POLICY=breadcrumb`: yalnızca yemdeki kimlik bilgileri giriş açar. Botlar hiç shell'e ulaşamaz; iç ağ için önerilir.

## 🚨 Güvenlik & Otomatik Engelleme (Defense)

- **Otomatik IP Engelleme (varsayılan: kapalı)**: Honeypot'un amacı saldırganı gözlemlemek olduğu için otomatik ban varsayılan olarak kapalıdır; panelden (Blacklist sayfası) açılabilir. Açıkken yalnızca kimlik denemeleri (`login_attempt`, `credential_attempt`) ve FTP bounce denemeleri sayılır; bir kaynak `HONEYPOT_AUTOBAN_WINDOW` (varsayılan `10m`) içinde `HONEYPOT_AUTOBAN_THRESHOLD` (varsayılan `30`) olaya ulaşırsa `HONEYPOT_AUTOBAN_TTL` (varsayılan `24h`) süreyle engellenir. Port taramaları, UDP trafiği (sahte kaynak adresi kolay) ve login sonrası komutlar ban sebebi değildir. Elle eklenen engeller süresizdir.
- **Kara Liste Uygulaması**: Kara liste veritabanında tutulur; decoy servislerini çalıştıran konteyner bunu 15 saniyede bir okuyup `HONEYPOT_BLACKLIST` iptables/ip6tables zincirine yansıtır (yeniden başlatmadan sonra da). Ayrıca TCP tuzakları kara listedeki kaynakları uygulama seviyesinde tarpit'e alır. Girdiler IP, CIDR veya MAC adresi olmalıdır.
- **Web Paneli Koruması**: Dashboard girişi PBKDF2 ile şifrelenmiştir ve brute-force korumalıdır (5 hata / 5 dakika limit). Oturumlar JWT/Cookie bazlı olarak yönetilir.

## 📊 Dashboard ve Arayüz

Sistemi başlattıktan sonra panele erişim sağlayabilirsiniz. (Docker port map ayarlarına göre port değişebilir, varsayılan `80` veya `8080`).

Yerleşik bir yönetici şifresi yoktur. İlk kurulumda `./setup.sh`, `.env` dosyasına güçlü bir şifre üretir veya girdiğiniz en az 12 karakterli şifreyi kaydeder. Kullanıcı adı aksi belirtilmezse `admin` olur. Compose, gerekli şifreler eksikken başlamayı reddeder.

Kullanıcı yetkileri (RBAC):
- **`admin`**: Profili değiştirebilir, sistem ayarlarını yönetebilir, kara/beyaz listeyi düzenleyebilir.
- **`viewer`**: Sadece olay akışını, 3D haritayı, analiz (TI) sayfasını ve logları izleyebilir.

## 🚀 Başlangıç

Sistem tamamen Docker tabanlıdır; yerel bir Go veya Python ortamı kurmanız gerekmez. İlk çalıştırmada yapılandırmayı ve güçlü gizli değerleri üretin:
```bash
./setup.sh
docker compose up -d --build
```
Durdurmak için:
```bash
docker compose down
```

Panel: `https://<sunucu-ip>:8443/`. `setup.sh` ilk çalıştırmada `certs/` altına kendinden imzalı bir sertifika üretir (tarayıcı bir kez uyarır). Gerçek bir sertifika kullanmak için `certs/panel.crt` ve `certs/panel.key` dosyalarını değiştirip `docker compose restart frontend` çalıştırmanız yeterli.

Tüm sistem verisi Docker volume'ları (`pgdata`, `honeypot_logs`, `honeypot_state`) aracılığıyla korunur.

## 🌐 Ubuntu LAN Modu (Gerçek Ağda Yayınlama)

Sistemi ev veya ofis ağınızda gerçek bir cihazmış gibi yayınlamak isterseniz `macvlan` ağı kullanan LAN modunu kullanabilirsiniz:
```bash
scripts/start-lan.sh --ip 192.168.1.240
```
Bu bash betiği, Linux ana makinenizin alt ağını ve varsayılan geçidini otomatik tespit ederek honeypot'u doğrudan fiziksel modeminize bağlar. (Host makineniz üzerinden macvlan IP'sine erişemezsiniz, ağdaki başka bir bilgisayardan test etmeniz gerekir).

## 🔧 Konfigürasyon ve `.env`

Uygulamanın varsayılan parametreleri `config.yaml` dosyasında bulunur, ancak ortam değişkenleri önceliklidir.
Ana proje dizininde bir `.env` dosyası oluşturarak şu ayarları yapabilirsiniz:
```dotenv
HONEYPOT_AUTH_USERNAME=admin
HONEYPOT_AUTH_PASSWORD=GuvenliSifre123
HONEYPOT_SECRET_KEY=super_gizli_sifreleme_anahtari
HONEYPOT_TI_ABUSEIPDB_KEY=abuse_ipdb_api_key_buraya
HONEYPOT_TI_GREYNOISE_KEY=greynoise_api_key_buraya
```

Decoy'ların dinleme adresi için öncelik sırası şöyledir:
1. Servise özel değişken, ör. `HONEYPOT_SERVICE_SSH_LINUX_HOST`.
2. `HONEYPOT_HOST`.
3. `config.yaml` içindeki servis `host` değeri.
4. `config.yaml` içindeki genel `host` değeri.

Örneğin `HONEYPOT_HOST=127.0.0.1`, `config.yaml` servisleri `0.0.0.0` olarak tanımlasa bile tüm decoy'ları yalnızca yerelde dinletir.

## ✅ CI

Her push ve PR'da `.github/workflows/ci.yml` çalışır:
- **Backend:** gofmt, `go mod tidy` temizliği, `go vet` ve `go test -race`.
- **govulncheck:** Go 1.26'nın son yamasıyla bağımlılık ve standart kütüphane açıklarını tarar. SSH honeypot'u `x/crypto/ssh` kullandığı için bu adım önemli.
- **Frontend:** `npm ci`, testler, build ve `npm audit` (production bağımlılıkları, high ve üstü).
- **Yapılandırma:** iki compose dosyasının geçerliliği, kabuk betiklerinin sözdizimi ve shellcheck (yalnızca hatalar).
- **İmajlar:** backend, frontend ve sandbox imajlarının build'i (push yok).

## ⚠️ Güvenlik Sınırı

Bu proje **yalnızca savunma ve analiz amaçlı lab kullanımı** içindir. Sistemin tasarımı gerçek ağlarda bir sızma denemesi (exploit execution) barındırmaz. Kurulumu yaparken zayıf veya varsayılan şifreleri internete açık ortamlarda kullanmaktan kaçının.
