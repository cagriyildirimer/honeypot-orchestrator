# Honeypot-Orchestrator — Tehdit Ortamı ve Kapsam Karşılaştırması (Araştırma Notu)

- Hazırlayan: Zeynep (Tehdit İstihbaratı Araştırmacısı)
- Tarih: 9 Aralık 2026
- Kapsam: 2025–2026 kenar cihaz/servis istismarı, Fortinet taklidi, SSH/Telnet bot davranışı, anti-honeypot, SIEM/TI entegrasyonu
- Kaynak gösterimi: `[Kn]` → en alttaki kaynakçaya bakınız. "Doğrulanmadı" etiketi, birincil kaynaktan teyit edilemeyen bilgiyi işaretler.
- Not: Bu belgede exploit kodu yoktur; yalnızca tespit amaçlı istek kalıpları (path, header, parametre adı) verilmiştir.

---

## Özet (5 satır)

1. Kenar cihazlar 2025–2026'nın birincil hedefi: GreyNoise H2 2025'te 2,97 milyar oturum gözledi; Palo Alto GlobalProtect 16,7 M oturumla Cisco SSL VPN (3,0 M) ve Fortinet SSL VPN'i (1,6 M) geride bırakıyor [K3]. Yani tek satıcılı (yalnızca FortiGate) HTTP taklidi trafiğin küçük bir dilimini yakalıyor.
2. Fortinet hâlâ yoğun hedef: FortiCloud SSO baypasları (CVE-2025-59718, CVE-2026-24858), FortiWeb (CVE-2025-25257, CVE-2025-64446) ve kimlik bilgisi kampanyası "FortiBleed" [K15][K16][K13][K14][K18]. Mevcut taklit bu path'lerin çoğunu tanımıyor; ayrıca `Server: FortiGate` başlığı gerçek cihazla tutarsız [K20].
3. SSH/Telnet mock shell'de üç kritik boşluk var: (a) komut zincirleri (`;`, `&&`, `|`) ayrıştırılmadığı için zincir içindeki `wget/curl` yakalanmıyor; (b) Mirai tarzı `/bin/busybox <RASTGELE>` sorgusuna "applet not found" yerine `bash: ... command not found` dönüyor [K40]; (c) SSH `exec` isteği reddediliyor (kod: `ssh.go` 185–196).
4. Anti-honeypot açısından en riskli tutarsızlıklar: "OpenSSH" banner'ına karşın Go `x/crypto/ssh` KEX listesi (hasshServer uyumsuzluğu) [K45], her başlatmada değişen tek RSA host key'i, sabit "Last login" tarihi, `help` komutunun "Supported commands" listesi ve Windows profilinde Linux TTL/TCP yığını [K47].
5. Entegrasyonda en hızlı kazanımlar: SIEM "alerts" kapsamındaki hata (`captured_payload` ve `telnet_command` gönderilmiyor), ECS/HEC/CEF formatları, abuse.ch (MalwareBazaar/URLhaus/ThreatFox) ve Spamhaus DROP; ayrıca ip-api.com ücretsiz uç noktasının ticari kullanımı yasak ve yalnızca HTTP — ürün için lisans riski [K53].

---

## Mevcut durum (kod incelemesinden kısa tespitler)

Kod yalnızca kapsam karşılaştırması için okundu; değişiklik yapılmadı.

| # | Dosya / satır | Tespit | Etki |
|---|---|---|---|
| T1 | `backend/internal/services/tcp/http.go` 484–533 | Tüm yanıtlarda `Server: FortiGate`. Gerçek SSL-VPN yanıtlarında maskeli `Server: xxxxxxxx-xxxxx` görülüyor [K20]. | Kolay parmak izi |
| T2 | `http.go` 507–515 | `/sslvpn/portal.css` koyu tema CSS dönüyor, giriş HTML'i açık tema; içerik tutarsız. | Düşük-orta |
| T3 | `http.go` 384–428 | Exploit tespiti anahtar kelime tabanlı (`wget`, `../`, `${` vb.); CVE/teknik etiketi üretilmiyor. | TI değeri düşük |
| T4 | `ssh.go` 185–196 | Yalnızca `pty-req` ve `shell` kabul ediliyor; `exec`, `subsystem` (sftp), `env` reddediliyor ve loglanmıyor. | Komut/payload kaybı |
| T5 | `ssh.go` 82–89 | Her `Start()` çağrısında yeni RSA-2048 host key; ed25519/ecdsa yok. | Parmak izi, tutarsızlık |
| T6 | `ssh.go` 118, `telnet.go` 148 | Aynı IP'den 2. denemede her parola kabul. | Davranışsal parmak izi |
| T7 | `ssh.go` 211, `telnet.go` 176 | Sabit "Last login: Wed Jun 3 10:14:22 2026". | Parmak izi |
| T8 | `ssh.go` 258–262, `telnet.go` 224–229 | Komut satırı ilk boşluktan bölünüyor; `;`, `&&`, `||`, `|`, `$(..)` ayrıştırılmıyor. | Zincirdeki indirme komutları kaçıyor |
| T9 | `ssh.go` 414–417, `telnet.go` 347–349 | `help` komutu "Supported commands: ..." listesi döndürüyor; gerçek bash'te böyle bir çıktı yok. | Doğrudan honeypot ifşası |
| T10 | `ssh.go` 408, `telnet.go` 341; Windows `systeminfo` | MAC `00:15:5d:...` (Microsoft Hyper-V'ye ait olduğu bilinen OUI — doğrulanmalı), `systeminfo` ise "VMware". | İç tutarsızlık |
| T11 | `backend/internal/siem/forwarder.go` 148 | `alerts` kapsamı `captured_payload` ve `telnet_command` olaylarını içermiyor (`ssh_command` var). | Yük ve Telnet komutları SIEM'e düşmüyor |
| T12 | `forwarder.go` 179–280 | Ham JSON; TLS yok, HEC token/Authorization başlığı yok, RFC 5424/CEF çerçevesi yok. | Kurumsal SIEM uyumsuzluğu |
| T13 | `backend/internal/ti/enricher.go` 66 | `http://ip-api.com/batch` ücretsiz uç nokta: ticari kullanım yasak, HTTPS yok [K53]. | Lisans ve gizlilik riski |

---

## 1. 2025–2026 en çok taranan/istismar edilen kenar cihaz ve servis açıkları

### 1.1 Genel tablo

- GreyNoise "2026 State of the Edge": H2 2025'te 162 günde 2,97 milyar oturum; GlobalProtect 16,7 M, Cisco SSL VPN 3,0 M, Fortinet SSL VPN 1,6 M oturum. RCE denemelerinin %52'si GreyNoise'un daha önce görmediği IP'lerden geldi; 300.000 konut IP'li bir parola püskürtme (credential spraying) kampanyası gözlendi; LLM altyapısına 91.403 oturum yöneldi [K3].
- GreyNoise "Ten Days Before Zero" (Nisan 2026): 18 kenar cihaz satıcısında 104 trafik artışının yaklaşık yarısını üç hafta içinde aynı satıcıdan bir CVE duyurusu izledi; medyan fark 11 gün. Yazarlar bunu "doğrulanmış tespit mantığı değil, araştırılmaya değer hipotez" olarak nitelendiriyor [K4].
- KEV sayıları: 2024 başından beri Ivanti 16, Palo Alto 10, Fortinet 6 KEV kaydı (CyberScoop analizi) [K2]. VulnCheck 2026 raporu da FortiOS/FortiProxy ve NetScaler açıklarını öne çıkarıyor [K1].
- 2026 haftalık GreyNoise bültenleri: Ocak sonunda Fortinet SSL VPN ve GlobalProtect'e toplam 506 bin oturum [K6]; Şubat ortasında Fortinet SSL VPN kaba kuvvet denemeleri ikiye katlandı ve sıfırdan yeni bir SonicWall taraması 199.743 oturuma ulaştı [K5]; Haziranda Fortinet kaba kuvveti azalırken Cisco SSL VPN kaba kuvvet kaynakları arttı [K7]; Temmuzda CVE-2019-1579 (GlobalProtect) yeniden canlandı [K8]; Eylülde CVE-2026-0257 denemeleri 64 kaynaktan geldi [K9].

### 1.2 Satıcı/servis bazında imza tablosu

Değer sütunu, honeypot'ta emüle etmenin bize sağlayacağı istihbarat değerini gösterir.

| Ürün / CVE | İstismar durumu | Hedef port / path | İstek imzası (tespit kalıbı) | Emülasyon değeri |
|---|---|---|---|---|
| FortiOS/FortiProxy CVE-2024-55591 (Node.js websocket auth bypass) | KEV, Ocak 2025 [K11] | Yönetim arayüzü HTTPS; websocket yükseltmesi | `Upgrade: websocket` + sorgu dizgisinde `local_access_token` parametresi; ardından süper-admin oluşturma denemeleri [K11] | Yüksek: mevcut FortiGate profiline doğrudan eklenebilir |
| FortiOS SSL-VPN CVE-2020-12812 (2FA baypası; kullanıcı adı büyük/küçük harf farkı) | Aralık 2025'te yeniden istismar [K60] | `/remote/logincheck` | Aynı kullanıcı adının farklı harf varyantlarıyla tekrarlanan giriş denemeleri | Orta: mevcut giriş yakalamaya analiz kuralı olarak eklenir |
| FortiCloud SSO CVE-2025-59718 / 59719 | 59718 KEV; Arctic Wolf 12 Aralık 2025'ten itibaren kötü niyetli SSO girişleri gözledi; amaç yapılandırma dışa aktarımı [K15] | Yönetim arayüzü SAML/SSO giriş akışı | Kaynağı barındırma sağlayıcıları olan, `SAMLResponse` içeren POST'lar; admin hesabı hedefleme [K15]. VulnCheck'e göre açık PoC'lerin ikisi de sahte/eksik [K15] | Yüksek: sahte PoC'lerin ve gerçek kampanyaların ayrıştırılması için değerli |
| FortiCloud SSO CVE-2026-24858 | KEV 27 Ocak 2026; FortiOS, FortiManager, FortiAnalyzer, FortiProxy, FortiWeb [K16] | Aynı SSO akışı | Başka hesaba kayıtlı cihaz ile SSO girişi; ağ düzeyinde SAML POST'ları | Orta: istek gözlenebilir, ancak doğası gereği FortiCloud tarafında |
| FortiOS CVE-2025-68686 (SSL-VPN symlink kalıcılık yamasının baypası, bilgi ifşası) | KEV'e eklendiği bildiriliyor (Temmuz 2026, CISA kaydından teyit edilmedi) [K17] | SSL-VPN web portalı | "Özel hazırlanmış HTTP istekleri"; ön koşul: başka açıktan dosya sistemi erişimi [K17]. Path ayrıntısı açık kaynakta yok (doğrulanmadı) | Düşük-orta |
| FortiVoice/FortiMail/FortiNDR/FortiRecorder/FortiCamera CVE-2025-32756 | KEV 14 Mayıs 2025 [K12] | `/remote/hostcheck_validate` | `AuthHash` çerezi içindeki `enc` değerinin aşırı uzun olması [K12] | Orta: tarayıcılar FortiGate'e de püskürtüyor; etiketleme için yeterli |
| FortiWeb CVE-2025-25257 (pre-auth SQLi) | KEV; Temmuz 2025'te 77 web shell'li cihaz [K13] | `/api/fabric/device/status` (+ iki widget uç noktası) | `Authorization: Bearer` değerinde SQL meta karakterleri (`'`, `OR`, yorum dizileri) [K13] | Yüksek (ayrı "FortiWeb" profili ile) |
| FortiWeb CVE-2025-64446 (path traversal + auth bypass) | KEV; Ekim 2025'ten beri istismar [K14] | `/api/v2.0/cmdb/system/admin%3F/../../../../../cgi-bin/fwbcgi` benzeri | Traversal ile `cgi-bin/fwbcgi`'ye ulaşan POST + beklenmeyen `CGIINFO` başlığı [K14] | Yüksek (FortiWeb profili) |
| FortiManager CVE-2024-47575 "FortiJump" | Haziran 2024'ten beri istismar (UNC5820) [K19] | TCP/541 (FGFM) | 541/TCP'ye TLS bağlantıları; GreyNoise Ağustos 2025'te kaba kuvvet trafiğinin FGFM profiline kaydığını bildirdi [K10] | Orta-yüksek: düşük etkileşimli 541 dinleyicisi |
| Palo Alto GlobalProtect CVE-2026-0257 (auth override cookie baypası) | KEV; 17 Mayıs 2026'dan beri istismar; Qilin/Inc fidye yazılımı operatörleri [K24] | GlobalProtect portal/gateway | Sahte "authentication override" çerezleri ile VPN oturumu kurma [K24] | Yüksek: hacim lideri (16,7 M oturum) [K3] |
| PAN-OS CVE-2025-0108 (yönetim arayüzü auth bypass) | KEV; duyurudan bir gün sonra istismar [K25] | Yönetim arayüzü PHP betikleri | URL çözümleme hatası üzerinden kimlik doğrulamasız PHP erişimi; CVE-2024-9474 ve CVE-2025-0111 ile zincirleme [K25]. Path ayrıntısı birincil kaynaktan teyit edilmedi | Orta |
| PAN-OS CVE-2024-3400 | KEV (2024), RedTail tarafından da kullanıldı [K39] | `/ssl-vpn/hipreport.esp` | `SESSID` çerezinde `../` dizileri veya kabuk meta karakterleri [K26] | Orta-yüksek |
| Citrix NetScaler CVE-2025-5777 "CitrixBleed 2" | KEV 10 Temmuz 2025 [K22] | `/p/u/doAuthentication.do` | Değersiz/bozuk `login` parametresiyle POST; bazı istismar varyantlarında aşırı uzun User-Agent [K22] | Yüksek (ayrı NetScaler profili) |
| Ivanti Connect Secure CVE-2025-22457 | Mart 2025 ortasından beri istismar (Mandiant) [K27] | ICS web sunucusu | `X-Forwarded-For` başlığında çok uzun rakam dizisi (stack overflow) [K27] | Orta-yüksek |
| Ivanti EPMM CVE-2026-1281 / CVE-2026-1340 | 1281 KEV, Ocak 2026 sıfır gün [K28] | EPMM web uç noktaları | Kimlik doğrulamasız kod enjeksiyonu (path ayrıntısı bu notta doğrulanmadı) | Orta |
| Cisco ASA/FTD CVE-2025-20333 + CVE-2025-20362 | Sıfır gün, UAT4356/ArcaneDoor; duyurudan önce ~25.000 IP ile tarama dalgası [K23] | WebVPN/AnyConnect portalı | ASA giriş portalına tarama; 20362 kimlik doğrulamasız parça, 20333 ile zincirleme [K23] | Orta-yüksek (Cisco SSL VPN kaba kuvveti Haziran 2026'da arttı [K7]) |
| Check Point CVE-2024-24919 | KEV; hâlâ fırsatçı istismar [K29] | `/clients/MyCRL` | POST gövdesinde `aCSHELL/` önekli path traversal [K29] | Orta (düşük maliyetle eklenebilecek tek path) |
| SonicWall SonicOS CVE-2024-53704 (SSLVPN oturum ele geçirme) | KEV 18 Şubat 2025 [K30] | `/cgi-bin/sslvpnclient?launchplatform=`, `/cgi-bin/userLogin` | base64 kodlu null bayt içeren `swap` çerezi [K30] | Orta-yüksek (SonicWall 2026'da VPN hedeflemede zirveye döndü [K5]) |
| PHP-CGI CVE-2024-4577 (Windows) | GreyNoise Ocak 2025'te 1.089 IP; 2025'te artış [K34] | `*.php` / `php-cgi` | Sorgu dizgisinde `%AD` (soft hyphen) + `allow_url_include` + `auto_prepend_file=php://input` [K34] | Orta: Windows profilinin HTTP'sine eklenebilir |
| Jenkins CVE-2024-23897 | Kitlesel istismar; Shadowserver 45.000 yamasız örnek [K37] | `POST /cli?remoting=false` | CLI argümanlarında `@/dosya/yolu` dosya okuma kalıbı [K37] | Düşük-orta |
| IoT/router — RondoDox | 30'dan fazla satıcıda 56 açık (18'inin CVE'si yok); TP-Link CVE-2023-1389, TBK DVR CVE-2024-3721, Four-Faith CVE-2024-12856, D-Link, Tenda, LB-LINK [K31] | Çeşitli CGI uç noktaları, 80/8080 | Komut enjeksiyonu: parametrelerde `;`, `$(`, backtick, `wget`/`curl` ile `.sh` indirme [K31] | Yüksek (mevcut anahtar kelime tespitini CVE etiketine dönüştürmek yeterli) |
| Docker Engine API (yanlış yapılandırma) | 2025'te Tor gizlemeli madenci, Ağustos 2025'te 2375'i kilitleyen varyant; RedTail Docker API'ye yöneldi [K32] | TCP/2375 (2376) | `GET /containers/json` → `POST /containers/create` (Alpine imajı, host kök dizin bind mount) → base64 kodlu betik [K32] | Yüksek (yeni servis) |
| Redis (kimlik doğrulamasız) | Tek honeypot'ta ayda 1.200+ deneme; RedisRaider [K33] | TCP/6379 | `CONFIG SET dir /etc/cron.d` (veya cron spool), `SLAVEOF/REPLICAOF`, `MODULE LOAD`, kısa TTL'li anahtarlar [K33] | Yüksek (yeni servis, düşük efor) |
| Ollama / LLM API | Ekim 2025–Ocak 2026 arası 91.403 oturum; Mart 2026'da `/api/tags` +%374 [K35] | TCP/11434 | `GET /api/tags`, model listeleme/doğrulama istekleri [K35] | Orta-yüksek (yeni, büyüyen yüzey) |
| Android ADB — Kimwolf/Aisuru | 1,8–2 M cihaz; ADB 5555 açık TV kutuları [K36] | TCP/5555 (ayrıca 5858, 12108, 3222 bildirildi) | ADB `CNXN` el sıkışması → `shell:` ile `/data/local/tmp`'e betik yazma [K36] | Orta (Linux profiline ek port) |

Çıkarım: En büyük kapsam açığı satıcı çeşitliliği (GlobalProtect, Cisco ASA, SonicWall, Citrix) ve bulut-yerel servisler (Docker API, Redis, Ollama). Mevcut tek "FortiGate" HTTP yüzeyi, GreyNoise'un gözlediği kenar trafiğinin küçük bir dilimine denk geliyor [K3].

---

## 2. FortiGate taklidinin güncel Fortinet CVE'leriyle tutarlılığı

### 2.1 Tutarlılık sorunları

1. `Server` başlığı: Gerçek SSL-VPN yanıtlarında maskeli `Server: xxxxxxxx-xxxxx` değeri görülüyor [K20]. `Server: FortiGate` hiçbir gerçek cihazda raporlanmamış (bulamadım) ve kolay ayırt ediliyor. Öneri: profil bazlı, varsayılan `xxxxxxxx-xxxxx`.
2. TLS: Gerçek SSL-VPN HTTPS (genelde 443 ya da 10443) üzerinden çalışır. VulnCheck, FortiOS TLS el sıkışmasındaki OpenSSL sürümünün FortiOS sürüm aralığını ele verdiğini gösterdi [K21]. Go `crypto/tls` ServerHello'su (JA4S) gerçek cihazdan farklı olacaktır; bu yüzden TLS desteği eklenirken bu sınırlama kabul edilmeli ve belgelenmeli.
3. Giriş akışı: Gerçek cihaz `/` isteğine JS tabanlı yönlendirme ile `/remote/login` (ör. `?lang=en`) döndürüyor (Fortinet topluluk tartışması; bu notta birincil kaynaktan doğrulanmadı, laboratuvar cihazında teyit edilmeli). Bizde `/` doğrudan özel tasarım HTML döndürüyor. Öneri: gerçek sayfa yapısına yakın bir şablon ve `/remote/login` yönlendirmesi.
4. Sürüm sızıntısı: VulnCheck'e göre FortiOS olarak tanımlanan 838.100 hosttan yalnızca 269'u sürüm ilan ediyor [K21]. Sürüm bilgisini görünür şekilde vermemek gerçekçi.

### 2.2 Eklenecek path'ler ve yanıt önerileri

Yanıt ilkesi: Etkileşimi sürdürecek kadar gerçekçi, ama hiçbir zaman "başarılı istismar" simüle etmeyen yanıtlar (ör. 401/403/404 ya da gerçek cihazın hata kalıbı). Her eşleşme `cve_candidates` ve `technique` alanlarıyla loglanmalı.

| Path / kalıp | İlgili CVE | Önerilen yanıt | Loglanacak alanlar |
|---|---|---|---|
| `GET /` | — | `/remote/login?lang=en`'e yönlendirme (doğrulanmalı) | — |
| `GET /remote/login` | — | Giriş sayfası | UA, JA4 (bkz. §5) |
| `POST /remote/logincheck` (mevcut) | CVE-2020-12812 [K60], kaba kuvvet [K10] | Mevcut 401/302 akışı | Kullanıcı adı harf varyantı analizi; aynı IP'den farklı kullanıcı sayısı (spraying) |
| `GET /remote/fgt_lang?lang=...` | CVE-2018-13379 (NVD) [K61] | 404 veya boş yanıt | `lang` parametresindeki traversal hedefi (ör. `sslvpn_websession`) |
| `POST /remote/hostcheck_validate` | CVE-2025-32756 [K12] (CVE-2023-27997 ile de ilişkili tarama — doğrulanmadı) | 403/404 | `AuthHash` çerez uzunluğu, `enc` değeri uzunluğu (içerik saklanmalı, eşik ör. >1 KB) |
| `/remote/saml/*` ve `SAMLResponse` içeren POST'lar | CVE-2025-59718, CVE-2026-24858 [K15][K16] | Kimlik doğrulama hatası | SAML assertion'ındaki issuer/NameID, imza varlığı, kaynak ASN (barındırma mı?) |
| Websocket yükseltmesi, `local_access_token` parametresi | CVE-2024-55591 [K11] | 401 | Upgrade başlıkları, sorgu dizgisi |
| `/api/v2/cmdb/system/admin*` (mevcut prefix) | CVE-2022-40684 (NVD) [K62] ve sonrası | Mevcut 401 JSON | `User-Agent: Report Runner`, `Forwarded`/`X-Forwarded-For` ile 127.0.0.1 iddiası (kodda "report runner" anahtar kelimesi zaten var) |
| `/api/fabric/device/status`, fabric widget uç noktaları | CVE-2025-25257 (FortiWeb) [K13] | 401 | `Authorization: Bearer` değeri (SQL meta karakter işareti) |
| `.../cgi-bin/fwbcgi` (traversal ile) ve `CGIINFO` başlığı | CVE-2025-64446 (FortiWeb) [K14] | 403 | `CGIINFO` başlığının ham değeri (base64 JSON içerebilir) |
| TCP/541 (FGFM) | CVE-2024-47575 [K19] | TLS kabul + kapatma (düşük etkileşim) | İstemci sertifikası konusu (FortiGate seri no. iddiası), JA4 |

Öneri: FortiWeb path'leri FortiGate profilinin içinde değil, ayrı bir `fortiweb` HTTP profili olarak sunulmalı. Aynı IP'de hem FortiGate hem FortiWeb uç noktası olması gerçekçi değildir ve parmak izi oluşturur.

### 2.3 Kimlik bilgisi yakalama ve FortiBleed

FortiBleed bir yazılım açığı değil; kimlik bilgisi tekrar kullanımı ve kaba kuvvet/püskürtme kampanyası (Haziran 2026). Rapor edilen ölçek 73.932–86.644 cihaz [K18]. `/remote/logincheck` üzerinden toplanan kullanıcı adı/parola çiftleri bu kampanyalar için doğrudan istihbarattır. Öneri: çift başına hash'lenmiş sayaç ve "yalnızca bizde görülen" / "yaygın sözlük" ayrımı (panel).

---

## 3. SSH/Telnet botnet davranışları ve mock shell gereksinimleri

### 3.1 Gözlenen tipik diziler (kalıp düzeyinde)

| Aile / kalıp | Tipik dizi | Kaynak |
|---|---|---|
| Mirai türevleri (Telnet) | `enable` → `system` → `shell` → `sh` → `/bin/busybox <RASTGELE>` (cevap beklentisi: `<RASTGELE>: applet not found`); her komutun sonuna işaretçi olarak `/bin/busybox <RASTGELE>` eklenmesi; `/bin/busybox echo -e '\x..\x..' > /<dizin>/.<ad>; cat; rm` ile yazılabilir dizin testi; `mount` çıktısındaki her bölüm için tekrar | [K40] |
| Cowrie verisinde en sık komutlar | `/bin/busybox BAT`, `sh`, `shell`, `/bin/busybox ECCHI`, `system`, `enable`, `/bin/busybox echo -e` | [K40] (arXiv 2211.14790) |
| Binary/kabuk inceleme | `busybox dd if=$SHELL bs=22 count=1` veya `dd if=/proc/self/exe bs=22 count=1` (ELF başlığından mimari çıkarımı; yazar "Cowrie gibi simülasyonlarda çalışmaz" diyor); `cd /dev/shm; cp /bin/echo .s` | [K41] |
| Outlaw/Dota3 (madenci) | `w`, `ps` keşfi; `~/.ssh` sıfırlanır, saldırgan anahtarı eklenir, `chattr` ile değiştirilemez yapılır; parola değiştirilir; `wget` ile `dota3.tar.gz` indirilip açılır; haftalık ve `@reboot` cron girdileri. `mdrfckr` yorumlu anahtar 2018'den beri sabit | [K38] |
| RedTail (madenci) | Zayıf root parolası (ör. `root/nimda`) → 6 dosya yükleme (`setup.sh`, `clean.sh`, arm7/arm8/i686/x86_64 ikilileri) → mimari tespiti → rakip madencileri temizleme → `chattr -ia` + `authorized_keys`'e `rsa-key-20230629` yorumlu anahtar | [K39] |
| Oturum istatistiği | DShield/Cowrie'de oturum başına yaklaşık 20 komut, yaklaşık 20 saniye | [K43] |
| Anti-honeypot kabuk sondaları (2026) | Aritmetik genişletme, `$$` (PID), `set --` ile konumsal argümanlar, fonksiyon tanımı/çağrısı, kontrol/bitiş işaretçileri; Cowrie 3.1.4 72 kontrolün 36'sını geçti | [K42] |

### 3.2 Mock shell'in tanıması/yanıtlaması gerekenler

Öncelik sırasıyla:

1. Komut ayrıştırıcı (T8): `;`, `&&`, `||`, `|`, `$( )`, backtick, `>`/`>>` yönlendirme. Zincirdeki her alt komut ayrı `command` olayı olarak loglanmalı ve `wget/curl/tftp/ftpget` her konumda yakalanmalı. Bugün `cd /tmp; wget http://...` satırında indirme hiç tetiklenmiyor.
2. BusyBox emülasyonu: `/bin/busybox` ve `busybox` ön ekleri; bilinmeyen applet için tam olarak `<AD>: applet not found` dönmeli [K40]. `busybox echo -e` hex kaçışlarını çözmeli; `cat`, `rm`, `cp`, `chmod`, `mkdir`, `dd`, `ps`, `mount`, `wget`, `tftp`, `ftpget` applet'leri tanımalı. Not: Bu davranış Linux sunucu profilinde ancak BusyBox'ın gerçekten kurulu olduğu izlenimi verilirse tutarlıdır. Öneri: IoT/router tarzı ayrı bir Telnet profili (BusyBox kabuk, `#` istemi) ile Ubuntu profili ayrılmalı.
3. Mirai ön komutları: `enable`, `system`, `shell`, `sh`, `linuxshell` kabul edilmeli (gerçekçi çıktı: boş ya da `-sh: enable: not found`; profile göre) [K40].
4. Keşif komutları: `cat /proc/cpuinfo`, `nproc`, `free -m`, `lscpu`, `uname` tüm bayrak varyantları (`-s -v -n -r -m`), `w`, `ps`, `top`/`crontab -l`, `cat /etc/os-release`, `df -h`, `ls -la /`. Çıktılar profil kimliğiyle tutarlı olmalı: tek bir "host persona" kaynağından (CPU sayısı, RAM, kernel, hostname, MAC) türetilmeli.
5. Kalıcılık adımları (yakalama ve olay üretimi): `chattr`, `lsattr`, `~/.ssh/authorized_keys`'e yazma (`echo ... >>`), `passwd`/`chpasswd` (parola değişikliği), `crontab` ve `/etc/cron.d` yazma, `nohup`, `./<dosya>` çalıştırma, `chmod +x`. Eklenen anahtarın parmak izi (ör. `mdrfckr`, `rsa-key-20230629` yorumları [K38][K39]) ayrı alan olarak çıkarılmalı. Bu, kampanya kümelemesi için en ucuz göstergedir.
6. Kabuk semantiği (anti-honeypot) [K42]: `$$` sayısal PID'e genişlemeli, `$((1+1))` hesaplanmalı, `set --` ve `$1/$#` çalışmalı, `echo $SHELL`, `$?` dönüş kodu tutarlı olmalı. Tamamının emülasyonu pahalı; en azından `$$`, `$(( ))`, `$?` ve `$SHELL`.
7. `help` komutunun kaldırılması (T9): Gerçek bash'te `help` yerleşik komut listesi döker; mevcut "Supported commands" çıktısı doğrudan ifşadır.
8. Dosya yükleme kanalları: RedTail örneğinde 6 dosya yükleniyor [K39]. SSH tarafında `exec` (`scp -t`), `subsystem sftp` desteklenmeli ya da en azından istek türü ve argümanı loglanmalı (T4). Yüklenen içerik SHA256 ile `captured_payload` olayına bağlanmalı.
9. Dosya sistemi tutarlılığı: `echo x > dosya; cat dosya` oturum içinde tutarlı olmalı. Mevcut `virtualFiles` yalnızca indirmeleri tutuyor.

---

## 4. Honeypot tespiti (anti-honeypot) ve çıkarımlar

### 4.1 Bilinen teknikler

| Teknik | Açıklama | Kaynak |
|---|---|---|
| Protokol uygulaması farkları | "Bitter Harvest": düşük/orta etkileşimli honeypot'ları protokol farklarıyla tanıyan genel teknik. İnternet çapında 9 uygulamaya ait 7.605 honeypot bulundu (Cowrie TwistedConch tabanlı, OpenSSH'tan ince farkları var) | [K44] |
| Eski/varsayılan yapılandırma | Bozuk paketlerle internet taraması; birçok honeypot'un güncel olmadığı ve ifşa edici varsayılanlarla kurulduğu gösterildi | [K44] |
| hasshServer uyumsuzluğu | HASSH, KEXINIT algoritma listelerinin MD5'i; projenin kendisi "OpenSSH olduğunu iddia eden ama hasshServer'ı Cowrie/Kippo'ya ait olan sunucu" tespitini kullanım senaryosu olarak listeliyor | [K45] |
| Kabuk semantiği sondaları | `$$`, aritmetik, konumsal argüman, fonksiyon (2026 Cowrie testi) | [K42] |
| İkili/ELF incelemesi | `dd if=/proc/self/exe` gibi komutlar emülatörlerde çalışmıyor | [K41] |
| BusyBox applet sondası | Rastgele applet adına "applet not found" dışında yanıt → honeypot/ilgisiz sistem | [K40] |
| TTL/TCP yığını | Varsayılan TTL Linux 64, Windows 128; sahte personaların TTL'i tutmaması bir sezgisel yöntem. Pencere boyutu ve window scaling sanal/fiziksel ortamı ayırt ediyor | [K47] |
| Arama motoru etiketleri | Shodan Honeyscore (0.0–1.0; ICS odaklı, kapalı kaynak) | [K48] |
| TLS sürüm parmak izi | FortiOS TLS yığınındaki OpenSSL sürümü cihaz sürümünü ele veriyor; aynı mantıkla Go TLS yığını da ayırt edilebilir | [K21] |

### 4.2 Bizim için çıkarımlar

1. SSH KEX tutarlılığı (T5): Banner `OpenSSH_8.9p1 Ubuntu-3` iken KEX/cipher/MAC listeleri Go `x/crypto/ssh` varsayılanları. Bu uyumsuzluğun hasshServer ile tespit edilebildiği HASSH projesinde açıkça belirtilmiş [K45]. Yapılacak iş: kendi hasshServer değerimizi ölçmek, gerçek OpenSSH 8.9p1 değeriyle karşılaştırmak ve `ssh.ServerConfig.Config` ile KEX/cipher/MAC listelerini mümkün olduğunca hizalamak. Go'nun desteklemediği algoritmalar nedeniyle birebir eşleşme mümkün olmayabilir; ölçüm sonucu dokümante edilmeli.
2. Host key: Kalıcı ve profil başına sabit anahtar seti (ed25519 + ecdsa + rsa) kullanılmalı. Her yeniden başlatmada anahtar değişmesi tarayıcı veritabanlarında (Shodan/Censys) anomali üretir.
3. Kimlik doğrulama politikası (T6): "2. denemede her şey geçer" kuralı deterministik bir imza. Öneri: yapılandırılabilir kimlik bilgisi listesi + olasılıksal kabul + IP başına durum.
4. Sabit artefaktlar (T7, T10): `Last login` tarihi, IP `192.168.1.240`, hostname `ubuntu-srv`, MAC; birden çok kurulumda aynı oldukları için toplu tespit edilebilirler (Bitter Harvest mantığı [K44]). Öneri: kurulum başına rastgele tohumlanan "persona" üretimi.
5. Windows profili ve TTL: Honeypot Linux üzerinde çalıştığı için Windows profilinde TTL 64 ve Linux TCP seçenekleri görünür [K47]. Kod tarafında NFQUEUE mangler yakın zamanda kaldırıldı (commit `25bc52c`). Öneri: Kurulum kılavuzunda bu sınırlamayı belirtmek; çekirdek düzeyinde TTL ayarı (ör. netfilter TTL hedefi) seçeneğini Deniz değerlendirmeli (doğrulanmadı, test gerekli). Tam OS yığını taklidi efor/getiri açısından düşük öncelikli.
6. Tespit edilmenin kendisi istihbarattır: Bilinen sonda kalıpları (`/bin/busybox <RASTGELE>`, `echo -e` hex, `dd if=/proc/self/exe`, `$$`/aritmetik) oturumda görüldüğünde `fingerprint_probe` olayı üretilmeli ve ardından gelen bağlantı kopması ile ilişkilendirilmeli [K42].
7. HTTP: `Server` başlığı (T1), CSS/HTML tutarsızlığı (T2), FortiGate ve FortiWeb uç noktalarının aynı yüzeyde olması (§2.2).
8. JA4/HASSH lisansı: JA4 (TLS istemci) BSD-3; JA4S/JA4H/JA4SSH/JA4T vb. FoxIO License 1.1 kapsamında ve ticari ürünlerde gelir elde etmeye yönelik kullanım kısıtlı (OEM lisansı gerekebilir) [K46]. HASSH yöntemi için ABD patenti (US11095448) var [K45]. Ürüne gömülmeden önce hukuki inceleme gerekli.

---

## 5. Entegrasyon: SIEM/TI formatları ve beslemeler

### 5.1 Çıkış formatları

| Format | Ne zaman | Not | Kaynak |
|---|---|---|---|
| ECS uyumlu JSON (OTel semantic conventions'a yakınsıyor) | Elastic/OpenSearch, genel JSON tüketicileri | Elastic, ECS'yi OpenTelemetry'ye bağışladı; hedef tek açık şema. Alan eşlemesi: `source.ip`, `source.port`, `destination.port`, `network.transport`, `event.category/type/action`, `user.name`, `url.path`, `user_agent.original`, `file.hash.sha256`, `threat.indicator.*`, `vulnerability.id` | [K56] |
| Splunk HEC | Splunk | `POST /services/collector/event`, `Authorization: Splunk <token>`, gövde `{"time","host","source","sourcetype","index","event"}`; toplu gönderim destekli | [K57] |
| CEF (syslog üzerinden) | ArcSight, QRadar, Sentinel (CEF connector) | `CEF:Version|Vendor|Product|Version|SignatureID|Name|Severity|Extension`; v27 standart (Ocak 2024) | [K58] |
| Syslog (RFC 5424 çerçeve + TLS) | Wazuh, rsyslog/syslog-ng toplayıcıları | Mevcut UDP/TCP ham JSON gönderimi çerçevesiz; TLS yok. Wazuh'a özel decoder/kural seti ayrıca araştırılmalı (açık konu) | — |
| STIX 2.1 / TAXII 2.1 | TI platformlarına gösterge paylaşımı | Olay (event) değil, gösterge: IP (`ipv4-addr` + `indicator`), URL, dosya hash, `observed-data` + `sighting`. TAXII sunucusu olmak yerine STIX bundle dışa aktarımı ilk adım olarak yeterli | [K54] |
| MISP | Topluluk/kurum içi TI paylaşımı | Honeypot'lar için önerilen kullanım "sighting" göndermek; `misp-stix` STIX 2.1 ⇄ MISP dönüşümü yapıyor; PyMISP resmi istemci | [K55] |

Kerem için kritik hata (T11): `forwarder.go` 148'deki `criticalTypes` listesine `captured_payload` ve `telnet_command` eklenmeli. Ayrıca kod `exploit_attempt` arıyor ama HTTP servisi bu olay tipini hiç üretmiyor (üretilen tip `captured_payload`). Olay tipleri için merkezi bir enum/sabit listesi önerilir.

### 5.2 Ağ parmak izi toplama

| Yöntem | Ne toplar | Değer | Lisans |
|---|---|---|---|
| HASSH (istemci) | Saldırgan SSH istemcisinin KEXINIT özeti; bot aileleri/kütüphaneler ayrışır (ör. `SSH-2.0-Go` istemcileri [K45]) | Yüksek: kampanya kümelemesi, IP değiştiren botları bağlama | Patentli yöntem [K45] |
| JA4 (TLS istemci) | HTTPS taklitlerinde istemci ClientHello | Yüksek (TLS eklendiğinde) | BSD-3 [K46] |
| JA4H / JA4SSH / JA4T | HTTP başlık sırası, SSH oturum davranışı, TCP SYN | Orta | FoxIO License 1.1; ticari kısıt [K46] |

Uygulama notu: Go `x/crypto/ssh`, istemci KEXINIT'ini doğrudan dışa vermiyor (doğrulanmadı). HASSH için bağlantı başında ham baytları okuyan ince bir sarmalayıcı (ilk KEXINIT paketini ayrıştırıp sonra `ssh.NewServerConn`'a devretmek) gerekir. Deniz/Kerem ortak işi.

### 5.3 TI beslemeleri

| Kaynak | Limit / koşul | Ürüne uygunluk | Kaynak |
|---|---|---|---|
| AbuseIPDB (mevcut) | Ücretsiz plan: günde 1.000 check+report; günde 5 blacklist indirmesi (en fazla 10.000 IP) | Mevcut kullanım uygun. Önbellek (TTL var) korunmalı; yüksek hacimde günlük blacklist indirip yerel eşleştirme yapılmalı. Honeypot'un AbuseIPDB'ye rapor göndermesi (report) de değerlendirilebilir | [K49] |
| GreyNoise Community (mevcut) | Haftada 50 arama (Visualizer ile ortak); dokümanda günlük 429 örneği de var, çelişkili | Yalnızca panelde isteğe bağlı sorgu için. Otomatik zenginleştirme için kotası yetersiz | [K50] |
| abuse.ch URLhaus / ThreatFox / MalwareBazaar | Ücretsiz `Auth-Key` zorunlu (30 Haziran 2025'ten beri, ikincil kaynak); ticari/kâr amaçlı kullanım ücretli abonelik gerektirebilir; 6 ay düzenli katkı veren ticari kullanıcılar ücretsiz kullanabilir | Çok yüksek uyum: yakalanan `download_url` → URLhaus, payload SHA256 → MalwareBazaar, C2 IP/domain → ThreatFox. Katkı (submit) yoluyla lisans koşulu da karşılanabilir | [K51] |
| Spamhaus DROP | Ücretsiz; saatte en fazla bir indirme; üründe kullanımda Spamhaus'a atıf zorunlu; lisans devri yok; ticari kullanım için Spamhaus Technology'ye yönlendirme | Yüksek değer, düşük efor (yerel liste, "kötü ağ" etiketi) | [K52] |
| ip-api.com (mevcut, GeoIP) | Ücretsiz uç nokta dakikada 45 istek, yalnızca HTTP, ticari kullanım yasak | Ürün için uygun değil (T13). Yerel, lisansı ticari kullanıma uygun bir GeoIP/ASN veritabanına geçiş önerilir (seçenek karşılaştırması açık konu) | [K53] |
| Tor exit listesi (mevcut) | — | Korunmalı | — |

Önerilen sıra: (1) ip-api değişimi (lisans), (2) SIEM alerts hatası, (3) abuse.ch üçlüsü, (4) Spamhaus DROP, (5) STIX export ve MISP sighting.

---

## 6. Önceliklendirilmiş "Yeni emülasyon/tespit ihtiyaçları"

Efor: S ≤ 2 gün, M 3–7 gün, L ≥ 2 hafta (tek kişi, kaba tahmin).

| ID | İhtiyaç | Değer | Efor | Sahip | Gerekçe / kaynak |
|---|---|---|---|---|---|
| Z-01 | Mock shell komut ayrıştırıcı: `;` `&&` `\|\|` `\|` `$( )` backtick ve yönlendirme; zincirdeki her alt komutu loglama; her konumda `wget/curl/tftp/ftpget` yakalama | Yüksek | M | Deniz | T8; Mirai ve madenci dizileri zincirli [K40][K38][K39] |
| Z-02 | BusyBox/Mirai emülasyonu: `<AD>: applet not found`, `echo -e` hex çözümü, `enable/system/shell/sh` ön komutları; IoT tarzı ayrı Telnet profili | Yüksek | M | Deniz | [K40][K41] |
| Z-03 | SSH `exec`, `subsystem sftp`, `scp -t` desteği ve reddedilen tüm istek türlerinin loglanması; yüklenen dosyaların `captured_payload`'a bağlanması | Yüksek | M | Deniz | T4; RedTail 6 dosya yüklüyor [K39] |
| Z-04 | `help` çıktısının kaldırılması; sabit "Last login", IP, MAC, hostname yerine kurulum başına persona üretimi; MAC/VMware tutarlılığı | Yüksek | S | Deniz | T7, T9, T10; [K44] |
| Z-05 | SIEM alerts kapsamı hatası (`captured_payload`, `telnet_command`) ve olay tipi enum'u | Yüksek | S | Kerem | T11 |
| Z-06 | ip-api.com'dan lisansı ticari kullanıma uygun yerel GeoIP/ASN kaynağına geçiş | Yüksek | S–M | Kerem | T13; [K53] |
| Z-07 | HTTP isteklerini kural tabanlı (YAML/JSON) imzalarla CVE ve teknik etiketine dönüştüren motor; §1.2 ve §2.2 tablolarındaki imzalarla başlangıç seti | Yüksek | M | Kerem (kurallar: Zeynep) | T3; [K11]–[K31] |
| Z-08 | FortiGate taklidi revizyonu: `Server: xxxxxxxx-xxxxx`, TLS (443/10443), `/remote/login` akışı, §2.2 path seti, CSS/HTML tutarlılığı | Yüksek | M | Deniz | T1, T2; [K20][K21] |
| Z-09 | SSH parmak izi hizalaması: kalıcı ed25519/ecdsa/rsa host key, KEX/cipher listesi ayarı, kendi hasshServer değerimizin ölçülmesi; olasılıksal kimlik doğrulama politikası | Yüksek | M | Deniz | T5, T6; [K45][K44] |
| Z-10 | Çoklu satıcı VPN profilleri: GlobalProtect (öncelik 1), Cisco ASA WebVPN, SonicWall SSLVPN, Citrix NetScaler, Ivanti ICS. Her biri giriş sayfası + §1.2 path'leri | Yüksek | L | Deniz (UI şablonları: Elif) | GlobalProtect 16,7 M oturum [K3]; [K5][K7][K22]–[K30] |
| Z-11 | ECS uyumlu JSON, Splunk HEC (token + TLS), CEF/RFC 5424 syslog çıkışları | Yüksek | M | Kerem | T12; [K56][K57][K58] |
| Z-12 | abuse.ch entegrasyonu (MalwareBazaar hash, URLhaus URL, ThreatFox IOC; isteğe bağlı submit) + Spamhaus DROP saatlik yerel liste | Orta-Yüksek | M | Kerem | [K51][K52] |
| Z-13 | Yeni bulut-yerel düşük etkileşimli servisler: Redis 6379 (RESP; `CONFIG SET`, `SLAVEOF/REPLICAOF`, `MODULE LOAD`), Docker API 2375 (`/version`, `/containers/json`, `/containers/create` gövdesi), Ollama 11434 (`/api/tags`) | Orta-Yüksek | L | Deniz | [K32][K33][K35] |
| Z-14 | Anti-honeypot sonda tespiti: `fingerprint_probe` olayı (busybox rastgele applet, `echo -e` hex, `dd if=/proc/self/exe`, `$$`/aritmetik) + oturum kopmasıyla ilişkilendirme | Orta | S | Kerem | [K40][K41][K42] |
| Z-15 | Kalıcılık olayları: `authorized_keys` yazımı (anahtar yorumu/parmak izi ayrı alan), `chattr`, `passwd/chpasswd`, cron yazımı | Orta | S–M | Deniz | [K38][K39] |
| Z-16 | HASSH (istemci) ve JA4 (TLS) toplama; önce hukuki/lisans incelemesi | Orta | M | Kerem + Deniz | [K45][K46] |
| Z-17 | FortiManager FGFM TCP/541 düşük etkileşimli dinleyici | Orta | M | Deniz | [K19][K10] |
| Z-18 | Ayrı FortiWeb HTTP profili (CVE-2025-25257, CVE-2025-64446 uç noktaları) | Orta | M | Deniz | [K13][K14] |
| Z-19 | Panel: CVE/teknik etiketleri, kampanya görünümü (anahtar yorumu, payload hash, HASSH kümeleri), "probe sonrası kopma" göstergesi, kimlik bilgisi çifti istatistikleri | Orta | M | Elif | Z-07, Z-14, Z-15 çıktıları |
| Z-20 | Satıcı bazlı ani artış (surge) alarmı: kendi verimizde 7/30 günlük temel çizgiye göre artış; GreyNoise "Ten Days Before Zero" hipotezinin iç verimizle sınanması | Orta | M | Kerem + Elif | [K4] |
| Z-21 | STIX 2.1 bundle dışa aktarımı ve MISP sighting gönderimi (TAXII sunucusu sonraki faz) | Orta | L | Kerem | [K54][K55] |
| Z-22 | Kabuk semantiği: `$$`, `$(( ))`, `$?`, `$SHELL`, `set --` | Orta | M | Deniz | [K42] |
| Z-23 | ADB 5555 düşük etkileşimli dinleyici (Kimwolf/Aisuru) | Düşük-Orta | M | Deniz | [K36] |
| Z-24 | Windows profili HTTP'sine PHP-CGI (CVE-2024-4577) ve genel Jenkins `/cli` imzaları (yalnızca etiket + genel hata yanıtı) | Düşük | S | Deniz | [K34][K37] |
| Z-25 | Windows profilinde TTL/TCP yığını sınırlamasının belgelenmesi; çekirdek düzeyinde TTL ayar seçeneğinin değerlendirilmesi | Düşük | S | Deniz | [K47] |

---

## 7. Açık konular / sınırlamalar

- CISA KEV JSON'u bu oturumda tam okunamadı (cisa.gov 403; GitHub aynası 1,9 MB). KEV tarihleri ikincil kaynaklardan alındı; Z-07 kural seti oluşturulurken KEV kaydıyla tek tek teyit edilmeli.
- Doğrulanmayan ayrıntılar: FortiGate `/` → `/remote/login` JS yönlendirmesi; CVE-2025-68686 ve CVE-2025-0108 path ayrıntıları; Ivanti EPMM 2026 uç noktaları; Go `x/crypto/ssh` KEXINIT erişimi. Laboratuvar cihazı veya birincil kaynakla teyit gerekli.
- Shadowserver honeypot raporları, Wazuh decoder gereksinimleri, Windows profili (RDP/SMB/MSSQL/LDAP) tehdit eşlemesi ve Kubernetes (kubelet 10250) bu turda araştırılmadı; ikinci tur önerilir.
- JA4+/HASSH lisans ve patent durumu hukuki görüş gerektirir.
- Bu notta exploit kodu yok; imzalar yalnızca tespit amaçlıdır.

---

## Kaynakça

- [K1] VulnCheck — Exploring the Network Edge, State of Exploitation 2026: https://wwv.vulncheck.com/hubfs/Research/Exploring-Network-Edge-Devices-VulnCheck-State-of-Exploitation-2026.pdf
- [K2] CyberScoop — Is Ivanti the problem or a symptom…: https://cyberscoop.com/ivanti-exploited-vulnerabilities-network-edge-devices-kev-list/
- [K3] GreyNoise — 2026 State of the Edge Report: https://www.greynoise.io/blog/2026-greynoise-state-of-the-edge-report-where-attacks-concentrate-defenses-fall-short ; https://greynoise.io/resources/2026-state-of-the-edge-report
- [K4] GreyNoise — Ten Days Before Zero (basın bülteni): https://www.greynoise.io/press/report-how-cyber-threat-activity-precedes-vulnerability-disclosure ; CyberScoop: https://cyberscoop.com/greynoise-traffic-surge-early-warning-system-network-edge-device-vulnerabilities/
- [K5] GreyNoise — At The Edge Clear, 9–16 Şubat 2026: https://www.greynoise.io/resources/at-the-edge-clear-021626
- [K6] GreyNoise — At The Edge Clear, 19–23 Ocak 2026: https://www.greynoise.io/resources/at-the-edge-clear-012626
- [K7] GreyNoise — At The Edge Clear, 15–23 Haziran 2026: https://www.greynoise.io/resources/at-the-edge-clear-062226 ; OnePager: https://info.greynoise.io/hubfs/At-The-Edge-Clear/Weekly-Intel-OnePager-062226.pdf
- [K8] GreyNoise — At The Edge Clear, 29 Haziran–6 Temmuz 2026: https://www.greynoise.io/resources/at-the-edge-clear-070626
- [K9] GreyNoise — At The Edge, 30 Ağustos–8 Eylül 2026: https://www.greynoise.io/resources/at-the-edge-090726
- [K10] GreyNoise — Fortinet VPN brute-force spike: https://www.greynoise.io/blog/vulnerability-fortinet-vpn-bruteforce-spike ; The Hacker News: https://thehackernews.com/2025/08/fortinet-ssl-vpns-hit-by-global-brute.html?hl=en_US
- [K11] CVE-2024-55591 — Tenable: https://tenable.com/blog/cve-2024-55591-fortinet-authentication-bypass-zero-day-vulnerability-exploited-in-the-wild ; analiz: https://gottlabs.github.io/home/2025/01/14/fortigate_cve2024-55591 ; NVD: https://nvd.nist.gov/vuln/detail/CVE-2024-55591
- [K12] CVE-2025-32756 — Horizon3: https://horizon3.ai/attack-research/attack-blogs/cve-2025-32756-low-rise-jeans-are-back-and-so-are-buffer-overflows/ ; CERT-EU: https://www.cert.europa.eu/publications/security-advisories/2025-019/pdf
- [K13] CVE-2025-25257 — Censys: https://censys.com/advisory/cve-2025-25257 ; The Hacker News: https://thehackernews.com/2025/07/fortinet-releases-patch-for-critical.html?hl=en_US ; NVD: https://nvd.nist.gov/vuln/detail/CVE-2025-25257
- [K14] CVE-2025-64446 — Qualys: https://blog.qualys.com/vulnerabilities-threat-research/2025/11/14/unauthenticated-authentication-bypass-in-fortinet-fortiweb-cve-2025-64446-exploited-in-the-wild ; NVD: https://nvd.nist.gov/vuln/detail/CVE-2025-64446
- [K15] CVE-2025-59718/59719 — Arctic Wolf: https://arcticwolf.com/resources/blog/cve-2025-59718-and-cve-2025-59719/ ; VulnCheck: https://www.vulncheck.com/blog/forticloud-sso-login-bypass ; NVD: https://nvd.nist.gov/vuln/detail/CVE-2025-59718
- [K16] CVE-2026-24858 — NVD: https://nvd.nist.gov/vuln/detail/CVE-2026-24858 ; The Register: https://www.theregister.com/2026/01/28/fortinet_forticloud_vuln/ ; SecurityWeek: https://www.securityweek.com/fortinet-patches-exploited-forticloud-sso-authentication-bypass/
- [K17] CVE-2025-68686 — NVD: https://nvd.nist.gov/vuln/detail/CVE-2025-68686 ; AhnLab: https://asec.ahnlab.com/en/94667/
- [K18] FortiBleed — Qualys: https://blog.qualys.com/vulnerabilities-threat-research/2026/07/08/fortibleed-fortigate-credential-reuse-internet-exposed ; CSA Singapur: https://www.csa.gov.sg/alerts-and-advisories/advisories/ad-2026-007/ ; Censys: https://censys.com/advisory/june-19-advisory-fortinet-credential-exposure-campaign-fortibleed/
- [K19] CVE-2024-47575 — Rapid7: https://www.rapid7.com/blog/post/ra-cve-2024-47575-analysis/ ; Tenable: https://tenable.com/blog/cve-2024-47575-faq-about-fortijump-zero-day-in-fortimanager-fortimanager-cloud
- [K20] FortiGate SSL-VPN `Server` başlığı — Fortinet Community: https://community.fortinet.com/support-forum-92/http-security-header-not-detected-in-ssl-vpn-web-aplication-28851 ; Fortinet: https://docs.fortinet.com/document/fortigate/6.0.0/handbook/999193/obfuscate-http-responses-from-ssl-vpn
- [K21] VulnCheck — FortiGate firmware / TLS fingerprint: https://www.vulncheck.com/blog/fortigate-firmware-clienthello
- [K22] CVE-2025-5777 — Splunk Research: https://research.splunk.com/web/bef92f3f-7dc8-413a-8989-50581039e250/ ; Splunk blog: https://www.splunk.com/en_us/blog/security/citrixbleed-vulnerability-detection-mitigation ; Akamai: https://www.akamai.com/blog/security-research/2025/jul/mitigating-citrixbleed-memory-vulnerability-ase ; Horizon3: https://horizon3.ai/attack-research/attack-blogs/cve-2025-5777-citrixbleed-2/
- [K23] Cisco ASA CVE-2025-20333/20362 — GreyNoise SITREP: https://info.greynoise.io/hubfs/Situation-Reports/SITREP-Cisco-Zero-Days.pdf ; Tenable: https://tenable.com/blog/cve-2025-20333-cve-2025-20362-faq-cisco-asa-ftd-zero-days-uat4356
- [K24] CVE-2026-0257 — Unit 42: https://unit42.paloaltonetworks.com/active-exploitation-of-pan-os-cve-2026-0257/ ; Rapid7: https://www.rapid7.com/blog/post/etr-rapid7-observed-exploitation-of-pan-os-globalprotect-authentication-bypass-vulnerability-cve-2026-0257
- [K25] CVE-2025-0108 — GreyNoise: https://greynoise.io/blog/greynoise-observes-active-exploitation-of-pan-os-authentication-bypass-vulnerability-cve-2025-0108 ; Help Net Security: https://www.helpnetsecurity.com/2025/02/19/palo-alto-networks-firewalls-cve-2025-0108-cve-2024-9474-cve-2025-0111/
- [K26] CVE-2024-3400 teknik özet (yalnızca kalıp referansı; içerdiği kod kullanılmadı): https://github.com/h4x0r-dz/CVE-2024-3400
- [K27] CVE-2025-22457 — watchTowr: https://labs.watchtowr.com/is-the-sofistication-in-the-room-with-us-x-forwarded-for-and-ivanti-connect-secure-cve-2025-22457 ; Mandiant: https://cloud.google.com/blog/topics/threat-intelligence/china-nexus-exploiting-critical-ivanti-vulnerability
- [K28] Ivanti EPMM CVE-2026-1281/1340 — Rapid7: https://www.rapid7.com/blog/post/etr-critical-ivanti-endpoint-manager-mobile-epmm-zero-day-exploited-in-the-wild-eitw-cve-2026-1281-1340/
- [K29] CVE-2024-24919 — GreyNoise: https://greynoise.io/blog/whats-going-on-with-checkpoint-cve-2024-24919 ; PT: https://dbugs.ptsecurity.com/vulnerability/PT-2024-3801
- [K30] CVE-2024-53704 — Bishop Fox: https://bishopfox.com/blog/sonicwall-cve-2024-53704-ssl-vpn-session-hijacking ; CrowdSec: https://app.crowdsec.net/cti/cve-explorer/CVE-2024-53704 ; Censys: https://censys.com/cve-2024-53704/
- [K31] RondoDox — Trend Micro: https://www.trendmicro.com/de_de/research/25/j/rondodox.html ; The Hacker News: https://thehackernews.com/2025/10/researchers-warn-rondodox-botnet-is.html?hl=en_US
- [K32] Docker API — Akamai: https://www.akamai.com/blog/security-research/2025/sep/new-malware-targeting-docker-apis-akamai-hunt ; RedTail/Docker: https://itnext.io/redtail-cryptominer-first-evidence-of-docker-api-targeting-c061096443f8 ; Securelist: https://securelist.com/dero-miner-infects-containers-through-docker-api/116546/
- [K33] Redis — Imperva: https://www.imperva.com/blog/your-redis-server-looks-fine-thats-the-problem/ ; Datadog RedisRaider: https://securitylabs.datadoghq.com/articles/redisraider-weaponizing-misconfigured-redis/
- [K34] CVE-2024-4577 — SANS ISC: https://isc.sans.edu/diary.html?date=2024-06-09 ; Bitdefender: https://www.bitdefender.com/en-us/blog/businessinsights/technical-advisory-update-mass-exploitation-cve-2024-4577 ; Cal-CSIC: https://www.caloes.ca.gov/wp-content/uploads/Homeland-Security/Documents/Cyber-Advisories/Cal-CSIC-Cyber-Advisory_PHPCGI.pdf
- [K35] LLM/Ollama — GreyNoise: https://www.greynoise.io/blog/threat-actors-actively-targeting-llms ; At The Edge Clear 2–9 Mart 2026: https://www.greynoise.io/resources/at-the-edge-clear-030926
- [K36] Kimwolf/Aisuru — Unit 42: https://unit42.paloaltonetworks.com/kimwolf-v7-botnet-malware/ ; XLab: https://blog.xlab.qianxin.com/kimwolf-botnet-en/ ; Krebs: https://krebsonsecurity.com/2026/01/the-kimwolf-botnet-is-stalking-your-local-network/
- [K37] CVE-2024-23897 — Splunk: https://www.splunk.com/en_us/blog/security/security-insights-jenkins-cve-2024-23897-rce ; SecurityWeek: https://www.securityweek.com/45000-exposed-jenkins-instances-found-amid-reports-of-in-the-wild-exploitation/
- [K38] Outlaw/Dota3 — Elastic Security Labs: https://www.elastic.co/security-labs/outlaw-linux-malware ; Securelist: https://securelist.com/outlaw-botnet/116444/ ; SANS ISC: https://isc.sans.edu/diary/32986
- [K39] RedTail — SANS ISC: https://isc.sans.edu/diary/32312 ; https://isc.sans.edu/diary/31568
- [K40] Mirai/BusyBox sondaları — DShield: https://secure.dshield.org/diary/21543 ; SANS ISC: https://isc.sans.edu/diary/30658 ; Cowrie komut istatistikleri (arXiv): https://arxiv.org/pdf/2211.14790.pdf
- [K41] SANS ISC — Understanding SSH Honeypot Logs: Attackers Fingerprinting Honeypots: https://isc.sans.edu/diary/31064
- [K42] SANS ISC — Shell probes exposed a potential honeypot fingerprint (Aralık 2026): https://isc.sans.edu/diary/33546
- [K43] SANS ISC — DShield (Cowrie) Honeypot Stats and When Sessions Disconnect: https://isc.sans.edu/diary/32840
- [K44] Vetterl & Clayton — Bitter Harvest (WOOT'18): https://www.cl.cam.ac.uk/~amv42/papers/vetterl-clayton-bitter-harvest-woot-18.pdf ; Counting Outdated Honeypots (WTMC'19): https://www.cl.cam.ac.uk/~amv42/papers/vetterl-clayton-walden-counting-outdated-honeypots-wtmc-19.pdf
- [K45] HASSH — https://github.com/salesforce/hassh ; Corelight fork: https://github.com/corelight/hassh ; Salesforce Engineering: https://engineering.salesforce.com/open-sourcing-hassh-abed3ae5044c ; Patent: https://patents.google.com/patent/US11095448
- [K46] JA4+ — https://github.com/FoxIO-LLC/ja4 ; Lisans SSS: https://github.com/FoxIO-LLC/ja4/blob/6d4e5eb5bcf32304dfeae3880828b9f3616b124c/License%20FAQ.md
- [K47] TTL/TCP yığını ile honeypot tespiti — Time-to-Lie (arXiv): https://arxiv.org/pdf/2410.17731 ; TMA 2025 poster: https://tma.ifip.org/2025/wp-content/uploads/sites/14/2025/06/tma2025_poster10.pdf ; Multistage honeypot fingerprinting (arXiv): https://arxiv.org/pdf/2109.10652
- [K48] Shodan Honeyscore: https://honeyscore.shodan.io
- [K49] AbuseIPDB fiyatlandırma: https://www.abuseipdb.com/pricing
- [K50] GreyNoise Community API: https://docs.greynoise.io/docs/using-the-greynoise-community-api ; https://greynoise.io/plans/free-intelligence
- [K51] abuse.ch — URLhaus API: https://urlhaus.abuse.ch/api/ ; ThreatFox API: https://threatfox.abuse.ch/api/ ; MalwareBazaar API: https://bazaar.abuse.ch/api/ ; Kullanım koşulları: https://abuse.ch/terms-of-use/ ; ThreatFox SSS: https://threatfox.abuse.ch/faq/ ; Elastic entegrasyonu: https://www.elastic.co/guide/en/integrations/current/ti_abusech.html
- [K52] Spamhaus DROP: https://www.spamhaus.org/drop/ ; Koşullar: https://www.spamhaus.org/drop/terms/
- [K53] ip-api.com: https://ip-api.com/ ; JSON API dokümanı: https://ip-api.com/docs/api:json
- [K54] OASIS STIX 2.1: https://docs.oasis-open.org/cti/stix/v2.1/os/stix-v2.1-os.html ; TAXII 2.1: https://docs.oasis-open.org/cti/taxii/v2.1/os/taxii-v2.1-os.html
- [K55] MISP entegrasyon eğitimi: https://www.misp-project.org/misp-training/1.2-misp-integration.pdf ; misp-stix: https://github.com/MISP/misp-stix
- [K56] ECS ve OpenTelemetry: https://opentelemetry.io/blog/2023/ecs-otel-semconv-convergence/ ; https://www.elastic.co/docs/reference/ecs/ecs-opentelemetry
- [K57] Splunk HEC olay formatı: https://help.splunk.com/en/splunk-enterprise/get-data-in/collect-http-event-data/format-events-for-http-event-collector
- [K58] ArcSight CEF Implementation Standard v27: https://www.microfocus.com/documentation/arcsight/arcsight-smartconnectors-24.1/pdfdoc/cef-implementation-standard/cef-implementation-standard.pdf
- [K60] CVE-2020-12812 yeniden istismar — The Hacker News: https://thehackernews.com/2025/12/fortinet-warns-of-active-exploitation.html
- [K61] CVE-2018-13379 — NVD: https://nvd.nist.gov/vuln/detail/CVE-2018-13379
- [K62] CVE-2022-40684 — NVD: https://nvd.nist.gov/vuln/detail/CVE-2022-40684
