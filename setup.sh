#!/usr/bin/env bash
# Honeypot Orchestrator Interactive Setup Script
# Bu betik, Honeypot Director sisteminin ilk kurulumunu ve yapılandırmasını kolaylaştırır.
#
# Idempotent: mevcut .env korunur, yalnızca eksik/boş değerler doldurulur.
# Gizli değerler (DB şifresi, admin şifresi, secret key) güçlü rastgele üretilir,
# .env 600 izinle yazılır ve üretilen admin şifresi yalnızca bir kez ekrana basılır.
set -euo pipefail

# Bu betiğin ve alt süreçlerinin (start-lan.sh) oluşturduğu dosyalar yalnızca sahibine açık olsun.
umask 077

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$REPO_ROOT"

ENV_FILE=".env"
MIN_ADMIN_PASSWORD_LEN=12

# ---------------------------------------------------------------------------
# Yardımcı fonksiyonlar
# ---------------------------------------------------------------------------

# Rastgele [A-Za-z0-9] dizisi (URL ve compose interpolasyonu için güvenli).
gen_alnum() {
  local len="$1" out="" chunk
  while (( ${#out} < len )); do
    chunk="$(head -c 96 /dev/urandom | LC_ALL=C tr -dc 'A-Za-z0-9')"
    out+="$chunk"
  done
  printf '%s' "${out:0:len}"
}

# N baytlık rastgele değerin hex gösterimi.
gen_hex() {
  od -An -tx1 -N "$1" /dev/urandom | tr -d ' \n'
}

# .env içindeki KEY değerini döndürür (yoksa boş). Çevreleyen tek/çift tırnaklar kaldırılır.
env_get() {
  local key="$1" val
  [[ -f "$ENV_FILE" ]] || { printf ''; return 0; }
  val="$(grep -E "^${key}=" "$ENV_FILE" | tail -n 1 | cut -d= -f2- || true)"
  if [[ "$val" =~ ^\'(.*)\'$ || "$val" =~ ^\"(.*)\"$ ]]; then
    val="${BASH_REMATCH[1]}"
  fi
  printf '%s' "$val"
}

# .env içinde KEY satırını VALUE (ham, gerekiyorsa çağıran tırnaklar) ile değiştirir veya ekler.
env_set() {
  local key="$1" value="$2" tmp
  tmp="$(mktemp "${ENV_FILE}.tmp.XXXXXX")"
  if [[ -f "$ENV_FILE" ]]; then
    grep -vE "^${key}=" "$ENV_FILE" > "$tmp" || true
  fi
  printf '%s=%s\n' "$key" "$value" >> "$tmp"
  chmod 600 "$tmp"
  mv -f "$tmp" "$ENV_FILE"
}

# Değer boşsa ayarlar; doluysa dokunmaz. Değiştiyse 0 döner.
env_set_if_empty() {
  local key="$1" value="$2"
  if [[ -z "$(env_get "$key")" ]]; then
    env_set "$key" "$value"
    return 0
  fi
  return 1
}

mask() {
  if [[ -n "$1" ]]; then printf '(ayarlı)'; else printf '(boş)'; fi
}

echo "============================================="
echo "   Honeypot Director - İnteraktif Kurulum    "
echo "============================================="
echo ""

if ! command -v docker >/dev/null 2>&1 || ! docker compose version >/dev/null 2>&1; then
  echo "Uyarı: 'docker compose' (v2) bulunamadı veya bu kullanıcı Docker'a erişemiyor." >&2
  echo "       Kurulum .env dosyasını hazırlayacak, ancak sistemi başlatmak için Docker gerekir." >&2
  echo ""
fi

# ---------------------------------------------------------------------------
# 0. Mevcut .env'nin yedeği (zaman damgalı, 600 izin)
# ---------------------------------------------------------------------------
ENV_EXISTED=false
if [[ -f "$ENV_FILE" ]]; then
  ENV_EXISTED=true
  BACKUP_NAME=".env.bak.$(date +%Y%m%d_%H%M%S)"
  cp -p "$ENV_FILE" "$BACKUP_NAME"
  chmod 600 "$BACKUP_NAME"
  echo "✓ Mevcut .env korunuyor (yedek: $BACKUP_NAME). Yalnızca eksik değerler eklenecek."
else
  printf '# Honeypot Director Environment Settings (setup.sh tarafından oluşturuldu)\n' > "$ENV_FILE"
fi
chmod 600 "$ENV_FILE"

# ---------------------------------------------------------------------------
# 1. Kurulum Türü Seçimi
# ---------------------------------------------------------------------------
CURRENT_MODE="$(env_get HONEYPOT_MODE)"
if [[ -z "$CURRENT_MODE" ]]; then
  if [[ -n "$(env_get HONEYPOT_LAN_IP)" ]]; then CURRENT_MODE="lan"; elif $ENV_EXISTED; then CURRENT_MODE="standard"; fi
fi
case "$CURRENT_MODE" in
  lan) DEFAULT_TYPE=2 ;;
  standard) DEFAULT_TYPE=1 ;;
  *) DEFAULT_TYPE=2 ;;
esac

echo ""
echo "Lütfen kurulum türünü seçiniz:"
echo "1) Standart Kurulum (Varsayılan Docker port köprüleme, ağ yapılandırması gerektirmez)"
echo "2) Macvlan / LAN Kurulumu (Yerel ağdan doğrudan IP tahsis etme, macvlan gerektirir)"
read -r -p "Seçiminiz [1 veya 2, Varsayılan: ${DEFAULT_TYPE}]: " INSTALL_TYPE
INSTALL_TYPE="${INSTALL_TYPE:-$DEFAULT_TYPE}"
if [[ "$INSTALL_TYPE" != "1" && "$INSTALL_TYPE" != "2" ]]; then
  echo "Hata: Geçersiz seçim '$INSTALL_TYPE' (1 veya 2 olmalı)." >&2
  exit 1
fi

# ---------------------------------------------------------------------------
# 2. Gizli değerler (yalnızca eksikse üretilir)
# ---------------------------------------------------------------------------
echo ""
echo "[1/3] Gizli değerler hazırlanıyor..."

if env_set_if_empty POSTGRES_PASSWORD "$(gen_alnum 40)"; then
  echo "✓ POSTGRES_PASSWORD rastgele üretildi (40 karakter)."
  if docker volume ls -q 2>/dev/null | grep -q '_pgdata$'; then
    echo "  Uyarı: Mevcut bir pgdata volume'u bulundu. Postgres şifresi yalnızca ilk kurulumda uygulanır." >&2
    echo "         Eski kurulumdan geçiyorsanız şifreyi DB'ye uygulamak için 'scripts/update.sh' çalıştırın" >&2
    echo "         (postgres konteyneri çalışırken şifreyi ALTER USER ile senkronlar)." >&2
  fi
else
  echo "✓ POSTGRES_PASSWORD mevcut, korunuyor."
fi
if ! [[ "$(env_get POSTGRES_PASSWORD)" =~ ^[A-Za-z0-9]+$ ]]; then
  echo "  Uyarı: POSTGRES_PASSWORD yalnızca harf/rakam içermeli (DB URL'sine gömülüyor)." >&2
fi

# Decoy konteynerinin DB şifresi. Decoy'lar Postgres'e yalnızca-ekleme yetkili
# honeypot_decoy rolüyle bağlanır; rolü panel her açılışta bu şifreyle günceller.
if env_set_if_empty HONEYPOT_DECOY_DB_PASSWORD "$(gen_alnum 40)"; then
  echo "✓ HONEYPOT_DECOY_DB_PASSWORD rastgele üretildi (decoy'ların yalnızca-ekleme DB rolü)."
else
  echo "✓ HONEYPOT_DECOY_DB_PASSWORD mevcut, korunuyor."
fi

# Yüksek etkileşimli sandbox: decoy'ların broker'a bağlanırken kullandığı jeton
# ve Docker soketinin grubu (broker root olmadan yalnızca bu grupla erişir).
if env_set_if_empty HONEYPOT_SANDBOX_TOKEN "$(gen_alnum 40)"; then
  echo "✓ HONEYPOT_SANDBOX_TOKEN üretildi (decoy -> sandbox broker)."
else
  echo "✓ HONEYPOT_SANDBOX_TOKEN mevcut, korunuyor."
fi
if [[ -S /var/run/docker.sock ]]; then
  DOCKER_SOCK_GID="$(stat -c '%g' /var/run/docker.sock)"
  if [[ "$(env_get DOCKER_GID)" != "$DOCKER_SOCK_GID" ]]; then
    env_set DOCKER_GID "$DOCKER_SOCK_GID"
    echo "✓ DOCKER_GID=$DOCKER_SOCK_GID (Docker soketinin grubu) yazıldı."
  fi
else
  echo "  Uyarı: /var/run/docker.sock bulunamadı; DOCKER_GID'i .env'e elle yazın." >&2
fi
if [[ -z "$(env_get HONEYPOT_SANDBOX_POLICY)" ]]; then
  echo ""
  echo "Sandbox: yem (breadcrumb) şifresiyle giren saldırgan, emüle shell yerine"
  echo "ağı olmayan, kayıtlı, tek kullanımlık gerçek bir Ubuntu konteynerine alınır."
  echo "Konteyner host çekirdeğini paylaşır; en güçlü yalıtım için gVisor (runsc) önerilir."
  read -r -p "Sandbox açılsın mı? [Y/n]: " SANDBOX_ON
  if [[ "${SANDBOX_ON:-y}" =~ ^[nN] ]]; then
    env_set HONEYPOT_SANDBOX_POLICY off
  else
    env_set HONEYPOT_SANDBOX_POLICY breadcrumb
  fi
  echo "✓ HONEYPOT_SANDBOX_POLICY=$(env_get HONEYPOT_SANDBOX_POLICY)"
fi

# HONEYPOT_SECRET_KEY: 32 bayt hex. Not: backend henüz bu değişkeni okumuyor
# (CSRF HMAC imzası için ayrılmış). Mevcut değer (eski Fernet biçimi dahil) korunur.
if env_set_if_empty HONEYPOT_SECRET_KEY "$(gen_hex 32)"; then
  echo "✓ HONEYPOT_SECRET_KEY üretildi (32 bayt, hex)."
else
  echo "✓ HONEYPOT_SECRET_KEY mevcut, korunuyor."
fi

# Panel TLS sertifikası: yoksa kendinden imzalı bir çift üretilir. Gerçek bir
# sertifikayı certs/panel.crt ve certs/panel.key olarak koymanız yeterli.
CERT_DIR="certs"
if [[ -s "$CERT_DIR/panel.crt" && -s "$CERT_DIR/panel.key" ]]; then
  echo "✓ Panel TLS sertifikası mevcut, korunuyor ($CERT_DIR/)."
elif ! command -v openssl >/dev/null 2>&1; then
  echo "  Uyarı: openssl bulunamadı; $CERT_DIR/panel.crt ve panel.key dosyalarını elle koyun, yoksa panel açılmaz." >&2
else
  mkdir -p "$CERT_DIR"
  SAN="DNS:localhost,IP:127.0.0.1"
  [[ -n "$(hostname 2>/dev/null)" ]] && SAN+=",DNS:$(hostname)"
  for ip in $(hostname -I 2>/dev/null); do
    [[ "$ip" =~ ^[0-9.]+$ ]] && SAN+=",IP:$ip"
  done
  LAN_IP_FOR_CERT="$(env_get HONEYPOT_LAN_IP)"
  [[ "$LAN_IP_FOR_CERT" =~ ^[0-9.]+$ ]] && SAN+=",IP:$LAN_IP_FOR_CERT"
  openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:P-256 -nodes -days 825 \
    -subj "/CN=honeypot-panel" -addext "subjectAltName=$SAN" \
    -keyout "$CERT_DIR/panel.key" -out "$CERT_DIR/panel.crt" >/dev/null 2>&1
  chmod 755 "$CERT_DIR"
  chmod 644 "$CERT_DIR/panel.crt"
  # nginx konteynerde uid 101 olarak çalışır ve anahtarı okuyabilmelidir.
  if [[ "$(id -u)" == "0" ]]; then
    chown 101:101 "$CERT_DIR/panel.key" && chmod 600 "$CERT_DIR/panel.key"
  else
    chmod 644 "$CERT_DIR/panel.key"
    echo "  Not: root olmadan çalıştırıldığı için panel.key 644 izinli; 'sudo chown 101:101 $CERT_DIR/panel.key && sudo chmod 600 $CERT_DIR/panel.key' önerilir."
  fi
  echo "✓ Kendinden imzalı panel TLS sertifikası üretildi ($SAN)."
fi

# ---------------------------------------------------------------------------
# 3. Yönetici Kullanıcı Adı ve Şifresi
# ---------------------------------------------------------------------------
echo ""
echo "[2/3] Yönetici Giriş Bilgileri Yapılandırması..."

if [[ -z "$(env_get HONEYPOT_AUTH_USERNAME)" ]]; then
  while true; do
    read -r -p "Yönetici Kullanıcı Adı [Varsayılan: admin]: " ADMIN_USER
    ADMIN_USER="${ADMIN_USER:-admin}"
    if [[ "$ADMIN_USER" =~ ^[A-Za-z0-9._-]{1,32}$ ]]; then break; fi
    echo "  Kullanıcı adı yalnızca harf, rakam, '.', '_' ve '-' içerebilir (en fazla 32)." >&2
  done
  env_set HONEYPOT_AUTH_USERNAME "$ADMIN_USER"
  echo "✓ Yönetici kullanıcı adı yazıldı: $ADMIN_USER"
else
  echo "✓ Yönetici kullanıcı adı mevcut, korunuyor: $(env_get HONEYPOT_AUTH_USERNAME)"
fi

GENERATED_ADMIN_PASSWORD=""
if [[ -z "$(env_get HONEYPOT_AUTH_PASSWORD)" ]]; then
  echo "Yönetici şifresini boş bırakırsanız güçlü bir şifre otomatik üretilir (önerilen)."
  while true; do
    read -r -s -p "Yönetici Şifresi [en az ${MIN_ADMIN_PASSWORD_LEN} karakter, boş = otomatik]: " ADMIN_PASS
    echo ""
    if [[ -z "$ADMIN_PASS" ]]; then
      GENERATED_ADMIN_PASSWORD="$(gen_alnum 24)"
      env_set HONEYPOT_AUTH_PASSWORD "$GENERATED_ADMIN_PASSWORD"
      echo "✓ Güçlü yönetici şifresi üretildi (kurulum sonunda bir kez gösterilecek)."
      break
    fi
    if (( ${#ADMIN_PASS} < MIN_ADMIN_PASSWORD_LEN )); then
      echo "  Şifre en az ${MIN_ADMIN_PASSWORD_LEN} karakter olmalı." >&2
      continue
    fi
    if [[ "$ADMIN_PASS" == *"'"* || "$ADMIN_PASS" =~ [[:space:]] ]]; then
      echo "  Şifre tek tırnak (') veya boşluk karakteri içeremez." >&2
      continue
    fi
    read -r -s -p "Yönetici Şifresi (tekrar): " ADMIN_PASS2
    echo ""
    if [[ "$ADMIN_PASS" != "$ADMIN_PASS2" ]]; then
      echo "  Şifreler eşleşmiyor." >&2
      continue
    fi
    # Tek tırnak: compose .env içinde $ vb. karakterler literal kalır.
    env_set HONEYPOT_AUTH_PASSWORD "'${ADMIN_PASS}'"
    echo "✓ Yönetici şifresi .env dosyasına yazıldı."
    break
  done
  unset ADMIN_PASS ADMIN_PASS2
else
  EXISTING_PASS="$(env_get HONEYPOT_AUTH_PASSWORD)"
  if [[ "$EXISTING_PASS" == "admin123" || ${#EXISTING_PASS} -lt $MIN_ADMIN_PASSWORD_LEN ]]; then
    echo "  UYARI: .env içindeki HONEYPOT_AUTH_PASSWORD zayıf veya varsayılan değer!" >&2
    echo "         Değeri .env'den silip bu betiği yeniden çalıştırın. Admin hesabı DB'de zaten" >&2
    echo "         oluşturulduysa şifreyi panelden (Ayarlar > Kullanıcılar) da değiştirin." >&2
  else
    echo "✓ Yönetici şifresi mevcut, korunuyor."
  fi
  unset EXISTING_PASS
fi

# Diğer bilinen anahtarlar (boş da olsa şablonda yer alsın)
for key in HONEYPOT_TI_ABUSEIPDB_KEY HONEYPOT_TI_GREYNOISE_KEY; do
  grep -qE "^${key}=" "$ENV_FILE" || env_set "$key" ""
done

# ---------------------------------------------------------------------------
# 4. Ağ Yapılandırma Adımı
# ---------------------------------------------------------------------------
echo ""
if [[ "$INSTALL_TYPE" == "2" ]]; then
  echo "[3/3] Macvlan Ağ Yapılandırması Başlatılıyor..."
  if [[ ! -f "backend/scripts/start-lan.sh" ]]; then
    echo "Hata: backend/scripts/start-lan.sh bulunamadı!" >&2
    exit 1
  fi
  # start-lan.sh ağ ayarlarını yapar ve HONEYPOT_LAN_IP'yi .env'ye yazar.
  bash backend/scripts/start-lan.sh --setup-only
  chmod 600 "$ENV_FILE"
  if [[ -z "$(env_get HONEYPOT_LAN_IP)" ]]; then
    echo "Hata: start-lan.sh HONEYPOT_LAN_IP değerini .env'ye yazmadı." >&2
    exit 1
  fi
  env_set HONEYPOT_MODE "lan"
  echo "✓ Macvlan ağ ayarları ve IP başarıyla yapılandırıldı."
else
  echo "[3/3] Standart Kurulum Yapılandırması..."
  # Standart modda LAN IP boş olmalı (scripts/update.sh mod tespiti için HONEYPOT_MODE'a bakar).
  env_set HONEYPOT_LAN_IP ""
  env_set HONEYPOT_MODE "standard"
  echo "✓ Standart mod seçildi (Yerel IP adresi atanmadı)."
fi

chmod 600 "$ENV_FILE"

# ---------------------------------------------------------------------------
# 5. Özet (sırlar maskelenir) ve Başlatma
# ---------------------------------------------------------------------------
echo ""
echo "============================================="
echo "   Kurulum Başarıyla Tamamlandı!             "
echo "============================================="
echo ""
echo ".env özeti ($(stat -c '%a' "$ENV_FILE" 2>/dev/null || echo '?') izinli, sırlar gösterilmez):"
echo "  HONEYPOT_MODE            = $(env_get HONEYPOT_MODE)"
echo "  HONEYPOT_LAN_IP          = $(env_get HONEYPOT_LAN_IP)"
echo "  HONEYPOT_AUTH_USERNAME   = $(env_get HONEYPOT_AUTH_USERNAME)"
echo "  HONEYPOT_AUTH_PASSWORD   = $(mask "$(env_get HONEYPOT_AUTH_PASSWORD)")"
echo "  POSTGRES_PASSWORD        = $(mask "$(env_get POSTGRES_PASSWORD)")"
echo "  HONEYPOT_DECOY_DB_PASSWORD = $(mask "$(env_get HONEYPOT_DECOY_DB_PASSWORD)")"
echo "  HONEYPOT_SANDBOX_TOKEN   = $(mask "$(env_get HONEYPOT_SANDBOX_TOKEN)")"
echo "  HONEYPOT_SANDBOX_POLICY  = $(env_get HONEYPOT_SANDBOX_POLICY)"
echo "  HONEYPOT_SECRET_KEY      = $(mask "$(env_get HONEYPOT_SECRET_KEY)")"
echo "  HONEYPOT_TI_ABUSEIPDB_KEY= $(mask "$(env_get HONEYPOT_TI_ABUSEIPDB_KEY)")"
echo "  HONEYPOT_TI_GREYNOISE_KEY= $(mask "$(env_get HONEYPOT_TI_GREYNOISE_KEY)")"

if [[ -n "$GENERATED_ADMIN_PASSWORD" ]]; then
  echo ""
  echo "---------------------------------------------"
  echo " Panel yönetici bilgileri (YALNIZCA BİR KEZ gösterilir, şimdi kaydedin):"
  echo "   Kullanıcı: $(env_get HONEYPOT_AUTH_USERNAME)"
  echo "   Şifre    : $GENERATED_ADMIN_PASSWORD"
  echo " Şifre ayrıca .env dosyasında (600 izinli) saklanır. Hesap ilk açılışta"
  echo " DB'de oluşturulur; sonraki değişiklikleri panelden yapın."
  echo "---------------------------------------------"
fi
unset GENERATED_ADMIN_PASSWORD
echo ""
if [[ "$INSTALL_TYPE" == "2" ]]; then
  echo "Panel adresi: https://<sunucu-ip>/ (HTTP 80 yalnızca HTTPS'e yönlendirir)"
else
  echo "Panel adresi: https://<sunucu-ip>:8443/ (8000 yalnızca HTTPS'e yönlendirir)"
fi
echo "Kendinden imzalı sertifika kullanılıyorsa tarayıcı bir kez uyarı gösterir."
echo ""

read -r -p "Honeypot sistemini şimdi başlatmak ister misiniz? [y/N]: " START_NOW
if [[ "${START_NOW:-}" =~ ^[yY]([eE][sS])?$ ]]; then
  echo "Sistem başlatılıyor..."
  if [[ "$INSTALL_TYPE" == "2" ]]; then
    exec bash backend/scripts/start-lan.sh
  else
    exec docker compose up --build -d
  fi
else
  if [[ "$INSTALL_TYPE" == "2" ]]; then
    echo "Sistemi daha sonra başlatmak için: bash backend/scripts/start-lan.sh"
  else
    echo "Sistemi daha sonra başlatmak için: docker compose up --build -d"
  fi
fi
