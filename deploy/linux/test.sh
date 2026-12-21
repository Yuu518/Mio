#!/bin/bash
set -euo pipefail
umask 077
export PATH=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin
[[ $EUID == 0 && ${MIO_DISPOSABLE_TEST:-} == 1 && ( $# == 2 || $# == 3 ) ]] || {
    echo 'Requires an empty disposable systemd test machine, two releases and an optional legacy release.' >&2
    exit 2
}

first=$(realpath -e "$1")
second=$(realpath -e "$2")
initial=$first
config=/opt/mio
state=/opt/mio/data
if (($# == 3)); then
    initial=$(realpath -e "$3")
    config=/etc/mio
    state=/var/lib/mio
    if [[ -x $initial/mio-server ]]; then original=mio-server; else original=mio; fi
    [[ -x $initial/$original && -f $initial/$original.service ]]
fi
service=mio.service
dropin=/run/systemd/system/$service.d
unit=/etc/systemd/system/$service
logdir=/var/log/journal/$(cat /etc/machine-id).mio
paths=(/opt/mio /etc/mio /var/lib/mio /run/mio /run/mio-deploy.lock "$dropin" "$unit" /usr/local/sbin/mioctl /usr/local/bin/mio /etc/systemd/journald@mio.conf.d "$logdir")
paths+=(/usr/local/bin/mio-server /etc/systemd/system/mio-server.service /etc/systemd/system/multi-user.target.wants/{mio,mio-server}.service)
for path in "${paths[@]}"; do
    [[ ! -e $path && ! -L $path ]] || { echo "already exists: $path" >&2; exit 1; }
done
[[ $logdir =~ ^/var/log/journal/[a-f0-9]{32}\.mio$ ]]
if getent passwd mio >/dev/null || getent group mio >/dev/null || systemctl cat "$service" >/dev/null 2>&1 || systemctl cat mio-server.service >/dev/null 2>&1; then
    exit 1
fi
[[ -f $first/install.sh && -f $second/install.sh ]]
root=$(cd "$(dirname "$0")/../.." && pwd -P)
mkdir -p "$root/.build-deps"
temp=$(mktemp -d "$root/.build-deps/systemd.XXXXXXXX")
cleanup() {
    local rc=$?
    trap - EXIT
    set +e
    if ((rc)); then
        systemctl --no-pager status "$service" | head -n 17
        journalctl --namespace=mio -u "$service" --no-pager -n 10
    fi
    systemctl disable --now "$service" >/dev/null 2>&1
    systemctl disable --now mio-server.service >/dev/null 2>&1
    systemctl stop systemd-journald@mio.socket systemd-journald-varlink@mio.socket systemd-journald@mio.service >/dev/null 2>&1
    rm -f -- "$unit" /usr/local/sbin/mioctl /usr/local/bin/mio /run/mio-deploy.lock
    rm -f -- /etc/systemd/system/mio-server.service /usr/local/bin/mio-server
    rm -rf -- "$dropin" /etc/systemd/journald@mio.conf.d /opt/mio /etc/mio /var/lib/mio "$temp" "$logdir"
    systemctl daemon-reload
    if getent passwd mio >/dev/null; then userdel mio; fi
    if getent group mio >/dev/null; then groupdel mio; fi
    for path in "${paths[@]}"; do
        if [[ -e $path || -L $path ]]; then echo "remaining: $path" >&2; rc=1; fi
    done
    if getent passwd mio >/dev/null || getent group mio >/dev/null; then rc=1; fi
    exit "$rc"
}
trap cleanup EXIT
trap 'echo "failed at line $LINENO" >&2' ERR

pid() {
    systemctl show "$service" -p MainPID --value
}

probe() {
    systemctl is-active --quiet "$service"
    python3 -B - "$1" <<'PY'
import socket, sys
packet = bytes.fromhex('123401000001000000000000') + b'\x04test\x07invalid\x00\x00\x01\x00\x01'
with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as s:
    s.settimeout(2)
    s.sendto(packet, ('127.0.0.1', int(sys.argv[1])))
    answer = s.recv(1024)
    assert answer[:2] == packet[:2] and answer[3] & 15 == 3
PY
}

wait_recovery() {
    local before=$1
    for step in {1..180}; do
        if [[ $(pid) != "$before" ]] && systemctl is-active --quiet "$service"; then
            probe 15358
            return
        fi
        sleep .25
    done
    return 1
}

manifest() {
    (cd "$1" && sha256sum ARCH LICENSE VERSION dns.yaml install.sh journald@mio.conf linux.md local.yaml mio mio.service xboard-ss-snell.yaml xboard.yaml > SHA256SUMS)
}

cat > "$temp/a.yaml" <<'YAML'
state:
  path: state.db
dns:
  listener: {enabled: true, listen: '127.0.0.1:15358', network: [udp, tcp]}
  servers: [udp://127.0.0.1:15360]
route:
  rules:
    - domain-suffix: [invalid]
      action: reject
inbounds:
  - name: ss
    type: shadowsocks
    listen: '127.0.0.1'
    port: 15361
    cipher: 2022-blake3-aes-128-gcm
    server-key-file: secrets/server
    users: [{name: alice, password-file: secrets/user}]
  - name: snell
    type: snell
    version: 6
    auth: per-user-psk
    listen: '127.0.0.1'
    port: 15362
    users: [{name: alice, psk-file: secrets/snell}]
YAML
if [[ $config == /opt/mio ]] && ! grep -Fq -- ' -state-dir ' "$initial/mio.service"; then
    sed -i 's|^  path: state.db$|  path: data/state.db|' "$temp/a.yaml"
fi
sed s/15358/15359/g "$temp/a.yaml" > "$temp/b.yaml"
cp "$temp/a.yaml" "$temp/bad.yaml"
echo 'version: 1' >> "$temp/bad.yaml"
sed "s/15358/15361/g" "$temp/a.yaml" > "$temp/busy.yaml"
"$initial/install.sh" install
if [[ $initial == "$first" ]]; then
    [[ /opt/mio/mio -ef /usr/local/bin/mio && ! -e /etc/mio && ! -e /var/lib/mio ]]
    [[ $(stat -c '%U:%a' "$state") == mio:700 ]]
    runuser -u mio -- test -w "$state"
    if runuser -u mio -- test -w "$config"; then exit 1; fi
fi
if [[ $initial == "$first" ]] && mioctl check "$temp/a.yaml"; then exit 1; fi
for key in user server snell; do
    head -c 16 /dev/urandom | base64 > "$temp/$key"
    install -o root -g mio -m 0640 "$temp/$key" "$config/secrets/$key"
done
if [[ $initial != "$first" ]]; then
    sed -n '/^dns:/,/^inbounds:/{ /^inbounds:/!p; }' "$temp/a.yaml" > "$temp/shared.yaml"
    install -o root -g mio -m 0640 "$temp/user" "$config/secrets/xboard-main"
    mioctl check "$initial/xboard-ss-snell.yaml"
    mioctl apply "$temp/shared.yaml"
else
    mioctl check "$temp/a.yaml"
    mioctl check "$first/xboard-ss-snell.yaml"
    [[ ! -e $state/state.db && ! -e $config/config.yaml ]]
    mioctl apply "$temp/a.yaml"
fi
if [[ $initial != "$first" ]]; then
    inode=$(stat -c %i "$state/state.db")
    cp -a "$first" "$temp/failure"
    sed -i 's|^ExecStart=.*|ExecStart=/bin/false|' "$temp/failure/mio.service"
    manifest "$temp/failure"
    if "$temp/failure/install.sh" upgrade; then exit 1; fi
    systemctl is-active --quiet "$original.service"
    systemctl is-enabled --quiet "$original.service"
    cmp /opt/mio/current/VERSION "$initial/VERSION"
    "$first/install.sh" upgrade
    mioctl check "$first/xboard-ss-snell.yaml"
    probe 15358
    mioctl rollback
    systemctl is-active --quiet "$original.service"
    systemctl is-enabled --quiet "$original.service"
    cmp /opt/mio/current/VERSION "$initial/VERSION"
    [[ -x /usr/local/bin/$original && ! -e /opt/mio/data ]]
    if [[ $original == mio-server ]]; then [[ ! -L /usr/local/bin/mio && ! -e $unit ]]; fi
    "$first/install.sh" upgrade
    cmp "$config/config.yaml" "$temp/shared.yaml"
    mioctl apply "$temp/a.yaml"
    [[ $(stat -c %i "$state/state.db") == "$inode" && ! -e /opt/mio/data/state.db ]]
    echo "PASS legacy $original upgrade, failed activation and rollback"
fi
systemd-analyze verify "$unit"
[[ -x /usr/local/bin/mio && ! -L /usr/local/bin/mio-server && ! -e /etc/systemd/system/mio-server.service ]]
[[ $(cat "/proc/$(pid)/comm") == mio ]]
[[ $(readlink "/proc/$(pid)/cwd") == "$config" ]]
probe 15358
systemctl is-enabled --quiet "$service"
[[ $(stat -c %U "/proc/$(pid)") == mio && $(stat -c '%U:%G:%a' "$config/config.yaml") == root:mio:640 ]]
[[ $(stat -c '%U:%a' "$state/state.db") == mio:600 && ! -e $config/state.db ]]
inode=$(stat -c %i "$state/state.db")
echo 'PASS installation, non-root listeners and read-only check'

if [[ $config == /opt/mio ]] && ! grep -Fq -- ' -state-dir ' "$unit"; then
    if grep -q '/opt/mio/data' "$unit"; then exit 1; fi
    install -d -o mio -g mio -m 0700 "$config/custom"
    sed 's|^  path: data/state.db$|  path: custom/nested/test.db|' "$temp/a.yaml" > "$temp/custom.yaml"
    mioctl check "$temp/custom.yaml"
    [[ ! -e $config/custom/nested ]]
    mioctl apply "$temp/custom.yaml"
    probe 15358
    [[ -s $config/custom/nested/test.db ]]
    mioctl restore
    probe 15358
    [[ $(stat -c %i "$state/state.db") == "$inode" ]]
    echo 'PASS YAML cache path under the working directory'
fi

before=$(pid)
if mioctl apply "$temp/bad.yaml"; then exit 1; fi
chmod 0400 "$state/state.db"
if mioctl check; then exit 1; fi
chmod 0600 "$state/state.db"
[[ $(pid) == "$before" ]]
mioctl check "$temp/busy.yaml"
if mioctl apply "$temp/busy.yaml"; then exit 1; fi
probe 15358
cmp "$config/config.yaml" "$temp/a.yaml"
mioctl apply "$temp/b.yaml"
probe 15359
mioctl restore
probe 15358
echo 'PASS config preflight, runtime rejection and restore'

before=$(pid)
cp -a "$second" "$temp/tampered"
echo 'changed' >> "$temp/tampered/VERSION"
if mioctl upgrade "$temp/tampered"; then exit 1; fi
[[ $(pid) == "$before" ]]
cp -a "$second" "$temp/broken"
sed -i 's|^ExecStart=.*|ExecStart=/bin/false|' "$temp/broken/mio.service"
manifest "$temp/broken"
if mioctl upgrade "$temp/broken"; then exit 1; fi
probe 15358
cmp /opt/mio/current/VERSION "$first/VERSION"
mioctl upgrade "$second"
probe 15358
cmp /opt/mio/current/VERSION "$second/VERSION"
before=$(pid)
mioctl upgrade "$second"
[[ $(pid) == "$before" ]]
mioctl rollback
probe 15358
cmp /opt/mio/current/VERSION "$first/VERSION"
echo 'PASS checksum rejection, failed activation, upgrade and rollback'

before=$(pid)
kill -KILL "$before"
wait_recovery "$before"
echo 'PASS crash recovery'
mkdir -p "$dropin"
printf '[Service]\nWatchdogSec=4s\nTimeoutAbortSec=3s\nRestartSec=1s\n' > "$dropin/watchdog.conf"
systemctl daemon-reload
mioctl restart
before=$(pid)
kill -STOP "$before"
wait_recovery "$before"
echo 'PASS watchdog recovery'

before=$(pid)
sed 's/action: reject/action: direct/' "$temp/a.yaml" > "$temp/changed.yaml"
install -o root -g mio -m 0640 "$temp/changed.yaml" "$config/config.yaml"
sleep 3
probe 15358
install -o root -g mio -m 0640 "$temp/bad.yaml" "$config/config.yaml"
if mioctl restart; then exit 1; fi
[[ $(pid) == "$before" ]]
probe 15358
mioctl logs -n 50 | grep -F '[Mio] started' | tail -n 1
if systemctl restart "$service"; then exit 1; fi
sleep 2
[[ $(systemctl show -p NRestarts --value "$service") -ge 1 ]]
install -o root -g mio -m 0640 "$temp/a.yaml" "$config/config.yaml"
wait_recovery "$before"
echo 'PASS automatic retry after startup configuration repair'
mioctl recover
probe 15358
[[ $(stat -c %i "$state/state.db") == "$inode" ]]
for key in user server snell; do cmp "$temp/$key" "$config/secrets/$key"; done
mioctl stop
[[ $(systemctl show "$service" -p Result --value) == success ]]
mioctl upgrade "$second"
[[ $(systemctl show "$service" -p ActiveState --value) == inactive ]]
mioctl start
probe 15358
mioctl stop
echo 'PASS journal priorities, restart guard, persistence and graceful stop'
