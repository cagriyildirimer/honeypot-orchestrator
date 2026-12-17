# Honeypot-Orchestrator — Yol Haritası

Tarih: 2026-12-09 · Temel: `fix/audit-hardening` @ `e04475f`
Kaynak raporlar: review-backend.md (K, 27), review-protocols.md (D, 58), review-frontend.md (E, 27), review-devops.md (B, 22), review-testing.md (S, 20), review-security.md (M, 19), research-threat-intel.md (Z).

## Yön değişikliği (2026-12-17)
Hedef: hem iç ağ hem internet, en inandırıcı hali; bot toplamak değil, gerçek saldırganı görmek ve komut düzeyinde adım adım takip etmek. Aşağıdaki fazların önceliği bu sıraya göre yeniden düzenlendi:

| Adım | İçerik | Durum |
|---|---|---|
| A | Oturum ve saldırgan modeli: `session_id`, HASSH, saldırgan/oturum API'leri | Tamam |
| B | SSH/Telnet TTY kaydı ve tekrar oynatma (zamanlamalı, silinen tuşlar dahil) | Tamam |
| C | Saldırgan sayfası ve zaman çizelgesi (MITRE etiketli) | Tamam |
| D | Bot/insan sınıflandırması, dashboard'da varsayılan "gerçek saldırılar" görünümü | Tamam |
| E | Yem (breadcrumb) tabanlı giriş kapısı; persona tutarlılığı (sabit NTLM challenge, "2. denemede her parola", `help` izleri) | Tamam |
| F | İzolasyon (aşağıdaki Faz 2): panel/decoy ayrımı, yalnızca-ekleme DB rolü, non-root decoy, panel TLS, egress filtresi, payload kotası | Tamam |
| G | Yüksek etkileşimli, tek kullanımlık, kayıtlı sandbox | Tamam (gVisor önerilir; `/proc/version` ve setuid araçlar bilinen sınır) |

Faz 3'teki bot odaklı işler (Mirai akışı vb.) yalnızca sınıflandırma için gerektiği kadar yapılacak.

## Genel durum
- build / vet / `test -race` temiz, 40 test geçiyor ama kapsam düşük (web %3, parser'lar %0). 17 dosya gofmt'siz. CI yok. (Güncel: gofmt temiz, CI `.github/workflows/ci.yml` ile kuruldu.)
- Önceki SSRF / FTP bounce / XFF düzeltmeleri atlatma testlerinden büyük ölçüde geçti (Murat).
- Asıl riskler: (1) panelin varsayılan şifre ve TLS olmadan açık olması, (2) decoy ile panel/DB'nin aynı güven alanında bulunması, (3) yoğun trafikte kaynak tükenmesi ve parser panikleri, (4) bot trafiğinin önemli kısmının yakalanmaması.

## Faz 1: Kritik güvenlik ve kararlılık (Dalga 1)
| İş | Bulgular | Sahibi |
|---|---|---|
| Parser panikleri (SMB1, LDAP BER) | S-01, S-02 | Deniz |
| Bağlantı/datagram limitleri, EMFILE backoff, UDP worker havuzu | K-02, D-01, D-03, M-05, M-06 | Deniz (base.go) |
| SSH handshake/idle deadline, satır sınırı; HTTP slowloris; `%` atlatması | D-13, D-21, D-22 | Deniz |
| SetProfile yarış koşulu | S-03 | Deniz |
| LLMNR/NBT-NS'in her isme cevap vermesi (LAN'ı bozma riski) | D-55 | Deniz |
| events: BIGINT + retention | K-01 | Kerem |
| SIEM sınırsız goroutine | K-03 | Kerem |
| DB havuzu / statement_timeout, `/api/events` limiti | K-04, K-05 | Kerem |
| Oturum iptali, CSRF'in oturuma bağlanması, login rate-limit yarışı | K-08, K-09, M-08, M-09, M-11, S-04, S-05 | Kerem |
| Graceful shutdown | K-11 | Kerem |
| Varsayılan admin123'ün kaldırılması (kod tarafı) | M-01, B-02 | Kerem |
| Gizli bilgi üretimi (setup.sh), compose'da gömülü şifreler, update.sh, konteyner sertleştirme, .gitignore, CI | B-02, B-04, B-06, B-11, CI | Burak |
| Payloads sekmesi çökmesi, ErrorBoundary, AnimatedCounter, harita XSS, CSV formül | E-01…E-05 | Elif |
| İnceleme ve regresyon testleri (fuzz: SMB/LDAP; auth middleware) | — | Selin |
| Düzeltmelerin güvenlik doğrulaması | — | Murat |

## Faz 2: Mimari izolasyon ve TLS
- Decoy sürecinin panel/web'den ayrılması, ayrı DB rolleri (decoy: yalnızca INSERT), non-root, egress filtresi (B-01, B-03, M-07). Sahipleri Kerem + Burak.
- nginx TLS, Secure cookie, CSP ve güvenlik başlıkları (B-05, E-07, M-12). Sahipleri Burak + Elif.
- wget/curl açık proxy riski: hız/kota sınırı, varsayılanın gözden geçirilmesi; payload disk kotası (M-03, M-04). Sahibi Deniz.
- Logger retry/spool, istatistiklerin sunucu tarafında toplanması, GeoIP için HTTPS + context (K-10, K-06, K-07, E-06). Sahipleri Kerem + Elif.
- Migration altyapısı, healthcheck, pinlenmiş imajlar, lockfile (K-18, B-07, B-08, B-13). Sahipleri Burak + Kerem.

## Faz 3: Yakalama kapsamı (ürün değeri)
- SSH `exec`/sftp/scp, komut zincirleri (`;`, `&&`, `|`), MockShell v2, Telnet IAC + Mirai BusyBox akışı (D-11, D-12, D-18).
- Ortak NTLM motoru: NetNTLMv2 hash yakalama (SMB/RDP/WinRM/LDAP/MSSQL) (D-32).
- FTP PASV'nin bridge modunda çalışması (D-26).
- ~~SIEM hatası: alerts filtresinde `captured_payload` ve `telnet_command` yok (Z-05).~~ Tamam: liste `siem.IsAlert` içinde, sandbox, breadcrumb ve `egress_blocked` olayları da dahil. `exploit_attempt` olay tipini hâlâ hiçbir servis üretmiyor.
- ~~Telnet IAC + Mirai BusyBox akışı (D-18)~~ Tamam: bağlantı başından Linux/Windows telnetd IAC dizisi, sunucu tarafı yankı ve satır düzenleme; `/bin/busybox` (applet not found), gerçek ELF başlıklı sistem ikilileri, birleşik `/usr`, echo ile yeniden kurulan ikililerin yakalanması, tftp kaydı.
- Mock shell `help` çıktısı honeypot olduğunu ele veriyor; kalıcı SSH host key; "2. denemede her parola kabul" kuralının kaldırılması (Z-01/Z-09, Deniz).
- HTTP için CVE etiketleyen kural motoru (Z-07, Kerem; kuralları Zeynep yazacak). ECS/Splunk HEC/CEF çıkışları (Z-11).
- FortiGate parmak izi tutarlılığı ve TLS; GlobalProtect VPN profili (Z-08, Z-10).
- Lisans riski: ip-api.com ücretsiz uç noktası ticari kullanıma kapalı ve HTTP; JA4+/HASSH lisans incelemesi gerekiyor. GeoIP için MaxMind GeoLite2 veya DB-IP lite değerlendirilecek.
- Ayrıntılar ve kaynaklar: research-threat-intel.md (Z-01…Z-25).

## Faz 4: Gerçekçilik ve entegrasyon
- SMB2 dialect/negotiate context'leri, RDP NLA/TLS, MSSQL şifreleme (D-31, D-38, D-49); persona tutarlılığı (D-58).
- Yeni servisler (Redis, Docker API, ...), HASSH/JA4, STIX/MISP/ECS çıktıları, ücretsiz TI beslemeleri.
- Panel UX: sunucu tarafında sayfalama ve filtre, SSE ile canlı akış, i18n.

## Sürekli
- Test hedefi: Q1 sonunda toplamda ≥%40, parser/defense/orchestrator/logger için ≥%70, web için ≥%50. Parser'lar için Go fuzz hedefleri. Yük aracı (`cmd/loadgen`).
- Her PR'da build, vet, gofmt, `test -race`, frontend build ve trivy çalışacak.
- README ve memory.md güncellenecek (FastAPI ifadesi kaldırılacak, servis adları düzeltilecek).

## Patron kararı gerekenler
1. AbuseIPDB anahtarı git geçmişinde ve uzak depoda duruyor (M-02). Anahtar AbuseIPDB panelinden iptal edilmeli. Geçmişin yeniden yazılması (force-push) geri alınamaz bir işlem.
2. GeoIP sağlayıcısı: ürün ticari olacaksa ip-api.com bırakılmalı (lisans).
3. Docker erişimi ve kalıcı Go kurulumu: entegrasyon ve konteyner testleri için gerekli.
