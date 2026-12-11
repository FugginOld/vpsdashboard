#!/bin/bash
# Install or update the VPS Dashboard on a Debian/Ubuntu host. Run as root from the repo checkout.
#   ./install.sh                 dashboard + host status collector + tailnet traffic accounting
#   ./install.sh --netaudit      also the 6-hourly tailnet grant audit (needs nmap)
#   ./install.sh --backup        also the nightly restic backup job (needs restic)
#   ./install.sh --update-button also the Maintenance card's Update button (root apt upgrade on click)
#   ./install.sh --reboot-button also its Reboot button (shown only when a reboot is required)
#   ./install.sh --alerts        push alerts via ntfy every minute (see extras/ntfy/README.md)
#   ./install.sh --restore-test  monthly restore drill of the latest backup (needs --backup set up)
# Existing config (.env, services.json, /etc/vpsdash*) is never overwritten. The host firewall
# (host/etc/nftables-hostfw.nft) is NOT installed: see the README, it can lock you out.
set -euo pipefail
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "run as root"; exit 1; }

STACK=${STACK_DIR:-/opt/stacks/vps-dashboard}
NETAUDIT=0; BACKUP=0; UPDATEBTN=0; REBOOTBTN=0; ALERTS=0; RESTORETEST=0
for a in "$@"; do
  case $a in
    --netaudit) NETAUDIT=1 ;;
    --backup) BACKUP=1 ;;
    --update-button) UPDATEBTN=1 ;;
    --reboot-button) REBOOTBTN=1 ;;
    --alerts) ALERTS=1 ;;
    --restore-test) RESTORETEST=1 ;;
    *) echo "unknown option $a"; exit 1 ;;
  esac
done

need() { command -v "$1" >/dev/null || { echo "missing: $1 ($2)"; exit 1; }; }
need docker "install Docker Engine + compose plugin"
need python3 "apt install python3"
need nft "apt install nftables (do NOT enable nftables.service)"
python3 -c 'import maxminddb' 2>/dev/null || echo "note: python3-maxminddb missing, the traffic map stays empty (apt install python3-maxminddb)"
command -v tailscale >/dev/null || echo "note: tailscale missing, tailnet cards stay empty"
command -v cscli >/dev/null || echo "note: crowdsec missing, security cards stay empty"
[ -x /usr/local/lib/pqcheck/pqcheck ] || echo "note: pqcheck not installed, the post-quantum card stays empty (see README)"

echo "== dashboard -> $STACK"
mkdir -p "$STACK/app/static"
install -m 644 dashboard/app/server.py "$STACK/app/"
install -m 644 dashboard/app/static/* "$STACK/app/static/"
install -m 644 dashboard/compose.yaml "$STACK/compose.yaml"
[ -e "$STACK/.env" ] || { install -m 600 dashboard/.env.example "$STACK/.env"; echo "created $STACK/.env: fill it in"; }
[ -e "$STACK/services.json" ] || { install -m 644 dashboard/services.example.json "$STACK/services.json"; echo "created $STACK/services.json: edit it"; }

echo "== host scripts and units"
install -m 755 host/sbin/vpsdash-hoststatus host/sbin/vpsdash-dashboard-synced /usr/local/sbin/
install -m 644 host/etc/nftables-tsacct.nft /etc/
install -m 644 host/systemd/vpsdash-hoststatus.{service,timer} host/systemd/tsacct.service /etc/systemd/system/
mkdir -p /etc/vpsdash /var/lib/vpsdash-hoststatus /var/lib/vpsdash-backup
chmod 755 /var/lib/vpsdash-hoststatus /var/lib/vpsdash-backup
[ -e /etc/vpsdash/vpsdash.env ] || install -m 644 host/etc/vpsdash.env.example /etc/vpsdash/vpsdash.env
UNITS="tsacct.service vpsdash-hoststatus.timer"

if [ $NETAUDIT = 1 ]; then
  need nmap "apt install nmap"
  install -m 755 host/sbin/vpsdash-netaudit /usr/local/sbin/
  install -m 644 host/systemd/vpsdash-netaudit.{service,timer} /etc/systemd/system/
  mkdir -p /etc/vpsdash-netaudit
  [ -e /etc/vpsdash-netaudit/expected.json ] || install -m 644 host/etc/netaudit-expected.example.json /etc/vpsdash-netaudit/expected.json
  UNITS="$UNITS vpsdash-netaudit.timer"
fi
if [ $BACKUP = 1 ]; then
  need restic "apt install restic"
  install -m 755 host/sbin/vpsdash-backup /usr/local/sbin/
  install -m 644 host/systemd/vpsdash-backup.{service,timer} /etc/systemd/system/
  mkdir -p /etc/vpsdash-backup; chmod 700 /etc/vpsdash-backup
  [ -e /etc/vpsdash-backup/env ] || { install -m 600 host/etc/backup.env.example /etc/vpsdash-backup/env; echo "created /etc/vpsdash-backup/env: fill it in"; }
  UNITS="$UNITS vpsdash-backup.timer"
fi

if [ $UPDATEBTN = 1 ]; then
  install -m 755 host/sbin/vpsdash-upgrade /usr/local/sbin/
  install -m 644 host/systemd/vpsdash-upgrade.{service,path} /etc/systemd/system/
  install -d -o 65534 -g 65534 -m 0700 /var/lib/vpsdash-actions   # the container's only writable folder
  UNITS="$UNITS vpsdash-upgrade.path"
fi
if [ $REBOOTBTN = 1 ]; then
  install -m 755 host/sbin/vpsdash-reboot /usr/local/sbin/
  install -m 644 host/systemd/vpsdash-reboot.{service,path} /etc/systemd/system/
  install -d -o 65534 -g 65534 -m 0700 /var/lib/vpsdash-actions
  UNITS="$UNITS vpsdash-reboot.path"
fi
if [ $ALERTS = 1 ]; then
  install -m 755 host/sbin/vpsdash-alerts /usr/local/sbin/
  install -m 644 host/systemd/vpsdash-alerts.{service,timer} /etc/systemd/system/
  mkdir -p /etc/vpsdash-alerts; chmod 700 /etc/vpsdash-alerts
  [ -e /etc/vpsdash-alerts/env ] || { install -m 600 host/etc/alerts.env.example /etc/vpsdash-alerts/env; echo "created /etc/vpsdash-alerts/env: add the ntfy token (extras/ntfy/README.md)"; }
  UNITS="$UNITS vpsdash-alerts.timer"
fi
if [ $RESTORETEST = 1 ]; then
  [ -e /etc/vpsdash-backup/env ] || { echo "--restore-test needs the backup set up first (--backup, /etc/vpsdash-backup/env)"; exit 1; }
  install -m 755 host/sbin/vpsdash-restore-test /usr/local/sbin/
  install -m 644 host/systemd/vpsdash-restore-test.{service,timer} /etc/systemd/system/
  UNITS="$UNITS vpsdash-restore-test.timer"
fi

systemctl daemon-reload
systemctl enable --now $UNITS
# Repo drift check: remember which commit this install came from (Maintenance card, "Dashboard code")
if git rev-parse HEAD >/dev/null 2>&1; then
  STACK_DIR="$STACK" /usr/local/sbin/vpsdash-dashboard-synced "$(git rev-parse HEAD)"
fi
systemctl start vpsdash-hoststatus.service || true

echo "== starting container"
(cd "$STACK" && docker compose up -d)

cat <<EOF

Done. Next:
  1. Fill in $STACK/.env and $STACK/services.json, then: cd $STACK && docker compose up -d
  2. Edit /etc/vpsdash/vpsdash.env (home IP, map marker)
  3. Publish on the tailnet only:  tailscale serve --bg --http=8095 http://127.0.0.1:8095
     (HTTPS for installing as a phone app: tailscale serve --bg --https=8443 http://127.0.0.1:8095)
EOF
