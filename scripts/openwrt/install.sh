#!/bin/sh
set -eu

REPO="reza-1985/pani-vpn"
APP_DIR="/opt/pani-vpn"
DATA_DIR="/etc/pani-vpn"

detect_arch() {
    case "$(uname -m)" in
        armv7l|armv7*) echo "armv7" ;;
        aarch64|arm64) echo "arm64" ;;
        x86_64|amd64)  echo "x86_64" ;;
        *)
            echo "Error: Unsupported CPU architecture '$(uname -m)'. Supported: armv7l, aarch64, x86_64." >&2
            exit 1
            ;;
    esac
}

ARCH=$(detect_arch)
SRC_DIR=""
TMP_DIR=""

cleanup() {
    [ -n "$TMP_DIR" ] && rm -rf "$TMP_DIR"
}
trap cleanup EXIT

# If run from an extracted bundle directory, use local files; otherwise download latest release.
SCRIPT_PATH="${0:-}"
if [ -n "$SCRIPT_PATH" ] && [ -f "$SCRIPT_PATH" ]; then
    CANDIDATE_DIR=$(CDPATH= cd -- "$(dirname -- "$SCRIPT_PATH")" && pwd)
    if [ -x "$CANDIDATE_DIR/pani-vpn-core" ] || [ -f "$CANDIDATE_DIR/pani-vpn-core" ]; then
        SRC_DIR="$CANDIDATE_DIR"
    fi
fi

if [ -z "$SRC_DIR" ]; then
    TMP_DIR=$(mktemp -d)
    ARCHIVE="Pani-VPN-OpenWrt-${ARCH}.tar.gz"
    URL="https://github.com/${REPO}/releases/latest/download/${ARCHIVE}"
    echo "Downloading ${ARCHIVE}..."
    if command -v curl >/dev/null 2>&1; then
        curl -fsSL "$URL" -o "$TMP_DIR/$ARCHIVE"
    elif command -v wget >/dev/null 2>&1; then
        wget -qO "$TMP_DIR/$ARCHIVE" "$URL"
    else
        echo "Error: curl or wget is required." >&2
        exit 1
    fi
    tar -xzf "$TMP_DIR/$ARCHIVE" -C "$TMP_DIR"
    SRC_DIR="$TMP_DIR/pani-vpn-openwrt-${ARCH}"
    if [ ! -d "$SRC_DIR" ]; then
        SRC_DIR=$(find "$TMP_DIR" -maxdepth 2 -name "pani-vpn-core" -exec dirname {} \; | head -n 1)
    fi
fi

echo "Installing Pani VPN for OpenWrt (${ARCH})..."
mkdir -p "$APP_DIR" "$DATA_DIR" \
    /usr/share/luci/menu.d /usr/share/rpcd/acl.d /usr/libexec/rpcd /www/luci-static/resources/view/pani-vpn

has_ip_full() {
    if [ -x /usr/libexec/ip-full ]; then
        return 0
    fi
    _ip_bin=$(command -v ip 2>/dev/null || true)
    if [ -n "$_ip_bin" ] && "$_ip_bin" -V 2>&1 | grep -qi 'iproute2' && "$_ip_bin" tuntap help 2>&1 | grep -qi 'Usage'; then
        return 0
    fi
    return 1
}

ensure_ip_full() {
    if has_ip_full; then
        echo "Verified ip-full (iproute2) is installed."
        return 0
    fi
    echo "Installing ip-full (required for LAN TUN policy routing table 100)..."
    if command -v apk >/dev/null 2>&1; then
        if ! (apk update && apk add ip-full); then
            echo "WARNING: Could not install ip-full via apk. Run manually: apk update && apk add ip-full" >&2
            return 1
        fi
    elif command -v opkg >/dev/null 2>&1; then
        if ! (opkg update && opkg install ip-full); then
            echo "WARNING: Could not install ip-full via opkg. Run manually: opkg update && opkg install ip-full" >&2
            return 1
        fi
    else
        echo "WARNING: Neither apk nor opkg found; please install ip-full (iproute2) manually for LAN TUN." >&2
        return 1
    fi
    if has_ip_full; then
        echo "Successfully installed ip-full (iproute2)."
        return 0
    fi
    echo "WARNING: ip-full installation completed, but iproute2 binary was not detected." >&2
    return 1
}

/etc/init.d/pani-vpn stop 2>/dev/null || true
ensure_ip_full || true

cp -f "$SRC_DIR/pani-vpn-core" "$APP_DIR/pani-vpn-core"
cp -f "$SRC_DIR/aether" "$APP_DIR/aether"
cp -f "$SRC_DIR/hev-socks5-tunnel" "$APP_DIR/hev-socks5-tunnel"
cp -f "$SRC_DIR/pani-vpn.init" /etc/init.d/pani-vpn
chmod 0755 "$APP_DIR/pani-vpn-core" "$APP_DIR/aether" "$APP_DIR/hev-socks5-tunnel" /etc/init.d/pani-vpn

if [ -d "$SRC_DIR/luci" ]; then
    cp -f "$SRC_DIR/luci/luci-app-pani-vpn.json" /usr/share/luci/menu.d/luci-app-pani-vpn.json
    cp -f "$SRC_DIR/luci/acl-pani-vpn.json" /usr/share/rpcd/acl.d/luci-app-pani-vpn.json
    cp -f "$SRC_DIR/luci/rpcd-pani-vpn" /usr/libexec/rpcd/pani-vpn
    cp -f "$SRC_DIR/luci/index.js" /www/luci-static/resources/view/pani-vpn/index.js
    chmod 0755 /usr/libexec/rpcd/pani-vpn /www/luci-static/resources/view/pani-vpn
    chmod 0644 /usr/share/luci/menu.d/luci-app-pani-vpn.json /usr/share/rpcd/acl.d/luci-app-pani-vpn.json /www/luci-static/resources/view/pani-vpn/index.js
    rm -rf /tmp/luci-indexcache* /tmp/luci-modulecache/ 2>/dev/null || true
    /etc/init.d/rpcd restart 2>/dev/null || true
fi

if [ ! -f "$DATA_DIR/openwrt.conf" ]; then
    cat > "$DATA_DIR/openwrt.conf" <<'EOF'
ENABLE_TUN=0
ROUTER_VPN=0
PROXY_PORT=10810
LAN_IF=br-lan
EOF
fi

LAN_IP=$(uci -q get network.lan.ipaddr 2>/dev/null | awk '{print $1}' || true)
[ -n "$LAN_IP" ] || LAN_IP="192.168.1.1"
LAN_IP="${LAN_IP%%/*}"

if [ ! -f "$DATA_DIR/config.json" ]; then
    SETUP_OUT=$("$APP_DIR/pani-vpn-core" -setup-server pani -data-dir "$DATA_DIR" || true)
    # Bind dashboard to LAN IP without login prompt (protected by OpenWrt LAN firewall),
    # keep local SOCKS5 proxy open on 127.0.0.1 for TUN, and raise max_connections for LAN.
    sed -i "s/0\.0\.0\.0:10820/${LAN_IP}:10820/g; s/0\.0\.0\.0:10810/127.0.0.1:10810/g; s/\"max_connections\": 256/\"max_connections\": 1024/g; s/\"username\": \"[^\"]*\"/\"username\": \"\"/g; s/\"password\": \"[^\"]*\"/\"password\": \"\"/g; s/\"password_hash\": \"[^\"]*\"/\"password_hash\": \"\"/g" "$DATA_DIR/config.json"
fi

/etc/init.d/pani-vpn enable
/etc/init.d/pani-vpn start

echo ""
echo "Pani VPN installed successfully! ($("$APP_DIR/pani-vpn-core" -version 2>/dev/null || true))"
echo "  LuCI:      http://${LAN_IP}/cgi-bin/luci/admin/services/pani-vpn"
echo "  Dashboard: http://${LAN_IP}:10820/app/"
echo "  Enable LAN TUN:  /etc/init.d/pani-vpn tun_on"
echo "  Disable LAN TUN: /etc/init.d/pani-vpn tun_off"
