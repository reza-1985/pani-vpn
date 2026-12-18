#!/bin/sh
set -eu

SRC_DIR=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
APP_DIR="/opt/pani-vpn"
DATA_DIR="/etc/pani-vpn"

echo "Installing Pani VPN for OpenWrt (armv7)..."
mkdir -p "$APP_DIR" "$DATA_DIR"

/etc/init.d/pani-vpn stop 2>/dev/null || true

cp -f "$SRC_DIR/pani-vpn-core" "$APP_DIR/pani-vpn-core"
cp -f "$SRC_DIR/aether" "$APP_DIR/aether"
cp -f "$SRC_DIR/hev-socks5-tunnel" "$APP_DIR/hev-socks5-tunnel"
cp -f "$SRC_DIR/pani-vpn.init" /etc/init.d/pani-vpn
chmod 0755 "$APP_DIR/pani-vpn-core" "$APP_DIR/aether" "$APP_DIR/hev-socks5-tunnel" /etc/init.d/pani-vpn

if [ ! -f "$DATA_DIR/openwrt.conf" ]; then
    cat > "$DATA_DIR/openwrt.conf" <<'EOF'
ENABLE_TUN=0
PROXY_PORT=10810
LAN_IF=br-lan
EOF
fi

/etc/init.d/pani-vpn enable
/etc/init.d/pani-vpn start

echo "Done! Pani VPN installed to $APP_DIR (data in $DATA_DIR)."
echo "  - Enable standalone LAN TUN:  /etc/init.d/pani-vpn tun_on"
echo "  - Proxy-only mode:            /etc/init.d/pani-vpn tun_off"
echo "  - Status:                     /etc/init.d/pani-vpn status_detail"
