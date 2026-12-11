# ntfy for push alerts

`vpsdash-alerts` (`install.sh --alerts`) sends the dashboard's problems to your phone through
[ntfy](https://ntfy.sh). This folder runs a private ntfy server that only your tailnet can reach.

```bash
mkdir -p /opt/stacks/ntfy/data && cp compose.yaml server.yml /opt/stacks/ntfy/
cd /opt/stacks/ntfy
# set base-url in server.yml to the address below, then:
chown 65534:65534 data && chmod 700 data
docker compose up -d
tailscale serve --bg --https=8444 http://127.0.0.1:2586      # tailnet only
```

Access is deny-all. Make one user that can only publish, with a token for the alert job, and one
user that can only read, for the phone:

```bash
docker exec -it ntfy ntfy user add alerter            # any password, it is never used
docker exec -it ntfy ntfy user add phone              # the password you will type on the phone
docker exec ntfy ntfy access alerter vps-alerts write-only
docker exec ntfy ntfy access phone vps-alerts read-only
docker exec ntfy ntfy token add alerter               # put the tk_... value in /etc/vpsdash-alerts/env as NTFY_TOKEN
```

On the phone, install the ntfy app and add a subscription: server
`https://<your-vps>.<tailnet>.ts.net:8444`, topic `vps-alerts`, user `phone`. Alerts arrive only
while the phone's Tailscale is connected. On Android, enable *Always-on VPN* for Tailscale, set
both apps' battery use to *Unrestricted*, and use WebSockets (ntfy settings → Connection protocol).

Test: `systemd-run --wait -p DynamicUser=yes -p EnvironmentFile=/etc/vpsdash-alerts/env -p StateDirectory=vpsdash-alerts --pipe /usr/local/sbin/vpsdash-alerts --test`

Any other ntfy server works too (for example ntfy.sh with a long random topic). Point `NTFY_URL`
and `NTFY_TOPIC` at it, but remember that alert text then leaves your server.
