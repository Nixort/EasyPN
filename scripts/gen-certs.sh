#!/usr/bin/env sh
# Copyright Nixort & Itan Winter <https://github.com/Nixort/EasyPN> 2026.
#
# License: MIT
# You can find the license file in the project root.
#
# EasyPN — version 0.1.0
# The code was written for EasyPN.
# 9 july 2026
#
# This script creates a small local PKI for EasyPN: one CA, one server
# certificate, and one client certificate. It refuses to overwrite existing keys
# unless EASYPN_CERT_FORCE=1 is set, because private-key loss is a data-loss
# event and should always be explicit.

set -eu

OUT_DIR="${1:-certs}"
SERVER_NAME="${EASYPN_CERT_SERVER_NAME:-vpn.example.com}"
SERVER_IP="${EASYPN_CERT_SERVER_IP:-}"
CLIENT_NAME="${EASYPN_CERT_CLIENT_NAME:-easypn-client}"
DAYS="${EASYPN_CERT_DAYS:-825}"
KEY_BITS="${EASYPN_CERT_KEY_BITS:-4096}"
FORCE="${EASYPN_CERT_FORCE:-0}"

# need fails early when a required external command is unavailable.
need() {
  command -v "$1" >/dev/null 2>&1 || {
    echo "missing required command: $1" >&2
    exit 1
  }
}

# fail prints a consistent error and exits with a non-zero status.
fail() {
  echo "error: $*" >&2
  exit 1
}

# is_uint accepts positive decimal strings used for key size and lifetime.
is_uint() {
  case "$1" in
    ''|*[!0-9]*) return 1 ;;
    *) return 0 ;;
  esac
}

# safe_dns_name allows DNS SAN values that are safe inside an OpenSSL config.
safe_dns_name() {
  case "$1" in
    ''|.*|*..*|*-*.) return 1 ;;
    *[!A-Za-z0-9.-]*) return 1 ;;
    *) return 0 ;;
  esac
}

# safe_cn keeps certificate common names to a small, shell-safe character set.
safe_cn() {
  case "$1" in
    ''|*[!A-Za-z0-9._-]*) return 1 ;;
    *) return 0 ;;
  esac
}

# safe_ip_literal accepts only IPv4/IPv6 literal characters for IP SANs.
safe_ip_literal() {
  case "$1" in
    ''|*[!0-9A-Fa-f:.]*) return 1 ;;
    *.*|*:*) return 0 ;;
    *) return 1 ;;
  esac
}

# san_kind decides whether a SAN should be emitted as DNS.N or IP.N.
san_kind() {
  value="$1"
  if safe_ip_literal "$value"; then
    echo IP
  elif safe_dns_name "$value"; then
    echo DNS
  else
    fail "unsafe SAN value: $value"
  fi
}

# add_san writes one OpenSSL alt_names entry and skips empty optional values.
add_san() {
  name="$1"
  value="$2"
  [ -n "$value" ] || return 0
  kind="$(san_kind "$value")"
  echo "$kind.$name = $value"
}

# refuse_overwrite protects existing CA, server, and client keys from accidental
# replacement unless EASYPN_CERT_FORCE=1 is explicitly set.
refuse_overwrite() {
  [ "$FORCE" = "1" ] && return 0
  for path in "$@"; do
    if [ -e "$path" ]; then
      fail "$path already exists; set EASYPN_CERT_FORCE=1 to overwrite"
    fi
  done
}

# Validate inputs before creating any files.
need openssl
is_uint "$DAYS" || fail "EASYPN_CERT_DAYS must be a positive integer"
is_uint "$KEY_BITS" || fail "EASYPN_CERT_KEY_BITS must be a positive integer"
[ "$DAYS" -ge 1 ] || fail "EASYPN_CERT_DAYS must be >= 1"
[ "$KEY_BITS" -ge 2048 ] || fail "EASYPN_CERT_KEY_BITS must be >= 2048"
safe_dns_name "$SERVER_NAME" || fail "EASYPN_CERT_SERVER_NAME must be a DNS name using letters, digits, dots and dashes"
safe_cn "$CLIENT_NAME" || fail "EASYPN_CERT_CLIENT_NAME must use only letters, digits, dot, underscore or dash"
[ -z "$SERVER_IP" ] || safe_ip_literal "$SERVER_IP" || fail "EASYPN_CERT_SERVER_IP must be an IPv4 or IPv6 literal"

# Create output and temporary directories with private default permissions.
mkdir -p "$OUT_DIR"
TMP_DIR="$(mktemp -d)"
trap 'rm -rf "$TMP_DIR"' EXIT INT TERM
umask 077

CA_KEY="$OUT_DIR/ca.key"
CA_CRT="$OUT_DIR/ca.crt"
SERVER_KEY="$OUT_DIR/server.key"
SERVER_CSR="$TMP_DIR/server.csr"
SERVER_CRT="$OUT_DIR/server.crt"
CLIENT_KEY="$OUT_DIR/client.key"
CLIENT_CSR="$TMP_DIR/client.csr"
CLIENT_CRT="$OUT_DIR/client.crt"

refuse_overwrite "$CA_KEY" "$CA_CRT" "$SERVER_KEY" "$SERVER_CRT" "$CLIENT_KEY" "$CLIENT_CRT"

if [ "$FORCE" = "1" ]; then
  rm -f "$CA_KEY" "$CA_CRT" "$SERVER_KEY" "$SERVER_CRT" "$CLIENT_KEY" "$CLIENT_CRT" "$OUT_DIR/ca.srl"
fi

# Generate the root CA used to sign both EasyPN endpoint certificates.
openssl genrsa -out "$CA_KEY" "$KEY_BITS" >/dev/null 2>&1
openssl req -x509 -new -nodes -key "$CA_KEY" -sha256 -days "$DAYS" \
  -subj "/CN=EasyPN Local CA" -out "$CA_CRT"

# Generate and sign the server certificate with serverAuth EKU and SANs.
openssl genrsa -out "$SERVER_KEY" "$KEY_BITS" >/dev/null 2>&1
openssl req -new -key "$SERVER_KEY" -subj "/CN=$SERVER_NAME" -out "$SERVER_CSR"
cat > "$TMP_DIR/server.ext" <<EOCFG
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = @alt_names
[alt_names]
$(add_san 1 "$SERVER_NAME")
$(add_san 2 "$SERVER_IP")
EOCFG
openssl x509 -req -in "$SERVER_CSR" -CA "$CA_CRT" -CAkey "$CA_KEY" -CAcreateserial \
  -out "$SERVER_CRT" -days "$DAYS" -sha256 -extfile "$TMP_DIR/server.ext" >/dev/null 2>&1

# Generate and sign the client certificate with clientAuth EKU for mTLS.
openssl genrsa -out "$CLIENT_KEY" "$KEY_BITS" >/dev/null 2>&1
openssl req -new -key "$CLIENT_KEY" -subj "/CN=$CLIENT_NAME" -out "$CLIENT_CSR"
cat > "$TMP_DIR/client.ext" <<EOCFG
basicConstraints = CA:FALSE
keyUsage = digitalSignature, keyEncipherment
extendedKeyUsage = clientAuth
EOCFG
openssl x509 -req -in "$CLIENT_CSR" -CA "$CA_CRT" -CAkey "$CA_KEY" -CAcreateserial \
  -out "$CLIENT_CRT" -days "$DAYS" -sha256 -extfile "$TMP_DIR/client.ext" >/dev/null 2>&1

# Remove the transient CA serial file and lock down private-key permissions.
rm -f "$OUT_DIR/ca.srl"
chmod 600 "$CA_KEY" "$SERVER_KEY" "$CLIENT_KEY"
chmod 644 "$CA_CRT" "$SERVER_CRT" "$CLIENT_CRT"

# Print concise copy-paste examples after successful generation.
echo "created EasyPN certificates in $OUT_DIR"
echo "  CA:     $CA_CRT"
echo "  server: $SERVER_CRT $SERVER_KEY"
echo "  client: $CLIENT_CRT $CLIENT_KEY"
echo ""
echo "server example:"
echo "  EASYPN_PSK='<32+ random chars>' sudo ./bin/easypn-server -cert $SERVER_CRT -key $SERVER_KEY -client-ca $CA_CRT"
echo "client example:"
echo "  EASYPN_PSK='<same secret>' sudo ./bin/easypn-client -server https://$SERVER_NAME/api/v1/stream -ca $CA_CRT -cert $CLIENT_CRT -key $CLIENT_KEY"
