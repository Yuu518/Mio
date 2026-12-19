#!/bin/bash
set -euo pipefail
umask 027
export PATH=/usr/sbin:/usr/bin:/sbin:/bin

base=/opt/mio
journal=/etc/systemd/journald@mio.conf.d/40-mio.conf
control=/usr/local/sbin/mioctl
source_dir=$(dirname -- "$(realpath -e -- "$0")")
action=${1:-help}
if (($#)); then shift; fi

select_service() {
    service=$1.service
    unit=/etc/systemd/system/$service
    binary=/usr/local/bin/$1
}
select_service mio

fail() {
    echo "Mio: $*" >&2
    exit 1
}

usage() {
    cat <<'USAGE'
install.sh install [CONFIG.yaml]
install.sh upgrade
mioctl upgrade RELEASE-DIRECTORY
mioctl rollback
mioctl check [CONFIG.yaml]
mioctl apply CONFIG.yaml
mioctl restore
mioctl start | stop | restart | recover | status | version
mioctl logs [-f] [-n NUMBER] [--since TIME] [-p PRIORITY]
USAGE
}

case "$action" in
    help|-h|--help) usage; exit 0 ;;
    status) exec systemctl --no-pager status "$service" ;;
    logs) exec journalctl --namespace=mio --no-pager -u "$service" "$@" ;;
    version) cat "$base/current/VERSION" "$base/current/ARCH"; exit 0 ;;
    install|upgrade|check) (( $# <= 1 )) || fail 'unexpected arguments' ;;
    apply) (( $# == 1 )) || fail 'expected a YAML file' ;;
    rollback|restore|start|stop|restart|recover) (( $# == 0 )) || fail 'unexpected arguments' ;;
    *) usage >&2; exit 2 ;;
esac

(( EUID == 0 )) || fail 'run as root'
[[ -d /run/systemd/system ]] || fail 'a running systemd system manager is required'
for tool in systemctl systemd-analyze runuser flock sha256sum cmp getent realpath; do
    command -v "$tool" >/dev/null || fail "$tool is required"
done
read -r _ systemd_version _ < <(systemctl --version)
(( systemd_version >= 249 )) || fail 'systemd 249 or newer is required'
exec 9>/run/mio-deploy.lock
flock -n 9 || fail 'another management operation is in progress'

config=$base
state=$base/data
if [[ $action != install && ! -e $base/mio && ! -L $base/mio && -d /etc/mio && -d /var/lib/mio ]]; then
    config=/etc/mio
    state=/var/lib/mio
fi
live=$config/config.yaml

release_name() {
    if [[ -f $1/mio ]]; then echo mio; else echo mio-server; fi
}

files=(ARCH LICENSE VERSION dns.yaml install.sh journald@mio.conf linux.md local.yaml)
samples=(xboard-ss-snell.yaml xboard.yaml)
verify() {
    local dir=$1 arch name
    name=$(release_name "$dir")
    case $(uname -m) in
        x86_64) arch=amd64 ;;
        aarch64|arm64) arch=arm64 ;;
        *) fail 'unsupported CPU architecture' ;;
    esac
    (cd -- "$dir" && sha256sum -- "${files[@]}" "$name" "$name.service" "${samples[@]}" | cmp -s - SHA256SUMS) || fail 'release checksum mismatch'
    [[ $(<"$dir/ARCH") == "$arch" ]] || fail 'release architecture mismatch'
    [[ -x $dir/$name && -x $dir/install.sh ]] || fail 'missing release executable'
}

valid_release() {
    [[ $1 =~ ^/opt/mio/releases/[0-9a-f]{64}$ && -d $1 && ! -L $1 ]]
}

release_path() {
    local dir
    dir=$(readlink "$1") || fail "missing release link $1"
    valid_release "$dir" || fail "invalid release link $1"
    verify "$dir"
    [[ $(sha256sum "$dir/SHA256SUMS" | cut -d' ' -f1) == "${dir##*/}" ]] || fail 'release identity mismatch'
    printf '%s\n' "$dir"
}

switch_link() {
    ln -s -- "$1" "$work/link" || return 1
    mv -Tf -- "$work/link" "$2"
}

replace_file() {
    local tmp
    tmp=$(mktemp "$2.tmp.XXXXXXXX") || return 1
    if install -o root -g "$3" -m "$4" -- "$1" "$tmp" && mv -Tf -- "$tmp" "$2"; then
        return 0
    fi
    rm -f -- "$tmp"
    return 1
}

render_unit() {
    local edits=()
    if (( systemd_version < 254 )); then
        edits+=(-e '/^RestartSteps=/d' -e '/^RestartMaxDelaySec=/d' -e 's/^RestartSec=.*/RestartSec=30s/')
    fi
    if [[ $config != "$base" ]]; then
        edits+=(-e "s|^WorkingDirectory=$base$|WorkingDirectory=$config|" -e "s|=$base/mio |=$base/current/mio |"
            -e "s|-state-dir data$|-state-dir $state|" -e "s| -D \\.$| -D . -state-dir $state|"
            -e "s|^ReadWritePaths=$base/data$|ReadWritePaths=$state|" -e "s|^ReadWritePaths=$base$|ReadWritePaths=$state|")
    fi
    sed -e '' "${edits[@]}" "$1/$service"
}

install_unit() {
    render_unit "$1" > "$work/$service" || return 1
    replace_file "$work/$service" "$unit" root 0644 || return 1
    if ! cmp -s "$1/journald@mio.conf" "$journal"; then
        replace_file "$1/journald@mio.conf" "$journal" root 0644 || return 1
        systemctl try-restart systemd-journald@mio.service || return 1
    fi
    systemctl daemon-reload || return 1
    systemd-analyze verify --man=no "$unit"
}

check_config() {
    if [[ $config == "$base" && -f $1/mio ]] && ! grep -Fq -- ' -state-dir ' "$1/mio.service"; then
        runuser -u mio -- "$1/mio" check -D "$config" -c "$2"
    elif [[ -f $1/mio ]]; then
        runuser -u mio -- test -w "$state" || fail "state directory is not writable by mio"
        runuser -u mio -- "$1/mio" check -D "$config" -state-dir "$state" -c "$2"
    else
        runuser -u mio -- test -w "$state" || fail "state directory is not writable by mio"
        runuser -u mio -- "$1/mio-server" check -state-dir "$state" -c "$2"
    fi
}

restart_ready() {
    local pid
    if systemctl is-active --quiet "$service" || systemctl is-failed --quiet "$service"; then
        systemctl reset-failed "$service" || return 1
    fi
    systemctl restart "$service" || return 1
    pid=$(systemctl show -p MainPID --value "$service") || return 1
    sleep 2
    [[ $pid =~ ^[1-9][0-9]*$ && $pid == "$(systemctl show -p MainPID --value "$service")" ]] &&
        systemctl is-active --quiet "$service"
}

work=
staged=
undo=
old=
running=false
had_config=false
renaming=false
enabled=false
finish() {
    local code=$?
    trap - EXIT INT TERM HUP
    set +e
    if [[ -n $undo ]]; then
        echo 'Mio: activation failed, restoring the previous deployment' >&2
        local ok=true
        systemctl stop "$service" || true
        if [[ $undo == release ]]; then
            if $renaming; then
                if $enabled; then systemctl disable "$service" || ok=false; fi
                rm -f -- "$unit" "$binary" || ok=false
                select_service "$old_name"
            fi
            rm -f -- "$work/link"
            switch_link "$old" "$base/current" && install_unit "$old" || ok=false
            if $renaming && $enabled; then systemctl enable "$service" || ok=false; fi
        elif $had_config; then
            replace_file "$work/config.yaml" "$live" mio 0640 || ok=false
        else
            rm -f -- "$live" || ok=false
        fi
        if $running && $ok; then
            restart_ready || ok=false
        fi
        if ! $ok; then
            echo "Mio: recovery failed, inspect $work and mioctl logs" >&2
            work=
        fi
        code=1
    fi
    if [[ -n $staged ]]; then rm -f -- "$staged"; fi
    if [[ $work == "$base"/.deploy.* ]]; then rm -rf -- "$work"; fi
    exit "$code"
}
trap finish EXIT
trap 'exit 130' INT
trap 'exit 143' TERM
trap 'exit 129' HUP

stage_release() {
    local src=$1 digest
    verify "$src"
    if [[ $config == "$base" ]] && ! grep -Fxq "WorkingDirectory=$base" "$src/mio.service"; then
        fail "release does not support the $base layout"
    fi
    digest=$(sha256sum "$src/SHA256SUMS" | cut -d' ' -f1)
    candidate=$base/releases/$digest
    if [[ ! -e $candidate ]]; then
        mkdir -m 0755 "$work/release"
        for file in "${files[@]}" mio mio.service "${samples[@]}" SHA256SUMS; do
            install -m 0644 -- "$src/$file" "$work/release/$file"
        done
        chmod 0755 "$work/release/"{mio,install.sh}
        verify "$work/release"
        [[ $(sha256sum "$work/release/SHA256SUMS" | cut -d' ' -f1) == "$digest" ]] || fail 'release changed during copy'
        mv -T -- "$work/release" "$candidate"
    fi
    valid_release "$candidate" || fail 'invalid release directory'
    verify "$candidate"
    cmp -s "$src/SHA256SUMS" "$candidate/SHA256SUMS" || fail 'release content changed'
}

prepare_config() {
    [[ -f $1 ]] || fail "configuration file not found: $1"
    staged=$(mktemp "$config/.candidate.XXXXXXXX")
    install -o root -g mio -m 0640 -- "$1" "$staged"
    check_config "$base/current" "$staged"
}

apply_config() {
    prepare_config "$1"
    if [[ -f $live ]]; then
        install -m 0600 "$live" "$work/config.yaml"
        had_config=true
    fi
    undo=config
    mv -Tf -- "$staged" "$live"
    staged=
    restart_ready
    if $had_config; then
        replace_file "$work/config.yaml" "$config/config.previous.yaml" root 0600
    fi
    undo=
    systemctl enable "$service"
    echo 'Mio configuration active'
}

for dir in "$base" "$base/releases" "$config" "$state"; do
    [[ ! -L $dir ]] || fail "unexpected symlink: $dir"
done
[[ ! -L $live ]] || fail 'config.yaml must not be a symlink'
if [[ $action == install ]]; then
    verify "$source_dir"
    if systemctl cat mio-server.service >/dev/null 2>&1; then fail 'mio-server.service already exists, use upgrade'; fi
    for path in "$base/current" "$base/mio" "$unit" "$journal" "$binary" "$control"; do
        [[ ! -e $path && ! -L $path ]] || fail "$path already exists, use upgrade for an installed release"
    done
    if systemctl cat "$service" >/dev/null 2>&1; then fail "$service already exists"; fi
    [[ ! -L $config/secrets ]] || fail 'unexpected symlink in secrets directory'
    if getent passwd mio >/dev/null || getent group mio >/dev/null; then
        fail 'the mio user or group already exists'
    fi
    if [[ $# == 1 && -e $live ]]; then fail 'existing config.yaml will not be overwritten'; fi
    useradd --system --user-group --no-create-home --home-dir "$state" --shell /usr/sbin/nologin mio
    for dir in "$base" "$base/releases" /usr/local/bin /usr/local/sbin "$(dirname "$journal")"; do
        if [[ ! -d $dir ]]; then install -d -m 0755 "$dir"; fi
    done
    install -d -m 0750 -o root -g mio "$config/secrets"
    install -d -m 0700 -o mio -g mio "$state"
    work=$(mktemp -d "$base/.deploy.XXXXXXXX")
    stage_release "$source_dir"
    switch_link "$candidate" "$base/current"
    ln -s current/mio "$base/mio"
    ln -s "$base/current/mio" "$binary"
    ln -s "$base/current/install.sh" "$control"
    install_unit "$candidate"
    if (($#)); then
        apply_config "$1"
    else
        echo 'Installed. Prepare /opt/mio/secrets, then run mioctl apply CONFIG.yaml'
    fi
    exit 0
fi

[[ -L $base/current ]] || fail 'Mio is not installed'
if [[ $action == stop ]]; then
    systemctl stop "$service"
    exit 0
fi
old=$(release_path "$base/current")
old_name=$(release_name "$old")
select_service "$old_name"
work=$(mktemp -d "$base/.deploy.XXXXXXXX")
case $(systemctl show -p ActiveState --value "$service") in
    active|activating|reloading) running=true ;;
esac
case "$action" in
    check)
        if (($#)); then prepare_config "$1"; else check_config "$old" "$live"; fi
        ;;
    apply) apply_config "$1" ;;
    restore) apply_config "$config/config.previous.yaml" ;;
    start|restart|recover)
        check_config "$old" "$live"
        if [[ $action == start ]] && systemctl is-active --quiet "$service"; then
            systemctl enable "$service"
        else
            restart_ready
            if [[ $action == start ]]; then systemctl enable "$service"; fi
        fi
        ;;
    upgrade|rollback)
        if [[ $action == rollback ]]; then
            candidate=$(release_path "$base/previous")
        else
            stage_release "${1:-$source_dir}"
        fi
        if [[ $old == "$candidate" ]]; then
            echo 'Mio is already at this release'
            exit 0
        fi
        if [[ -e $live ]] || $running; then check_config "$candidate" "$live"; fi
        name=$(release_name "$candidate")
        if [[ $old_name != "$name" ]]; then
            [[ $(readlink "$binary") == "$base/current/$old_name" && -f $unit && ! -L $unit ]] || fail 'unexpected installed service or command'
            render_unit "$old" | cmp -s - "$unit" || fail "preserve local changes to $unit before renaming"
            [[ ! -d $unit.d && ! -d /run/systemd/system/$service.d ]] || fail "migrate local overrides for $service before renaming"
            for path in "/usr/local/bin/$name" "/etc/systemd/system/$name.service"; do
                [[ ! -e $path && ! -L $path ]] || fail "$path already exists"
            done
            if systemctl cat "$name.service" >/dev/null 2>&1; then fail "$name.service already exists"; fi
            if systemctl is-enabled --quiet "$service"; then enabled=true; fi
            systemctl stop "$service"
            renaming=true
            select_service "$name"
        fi
        undo=release
        switch_link "$candidate" "$base/current"
        if $renaming; then ln -s "$base/current/$name" "$binary"; fi
        install_unit "$candidate"
        if $running; then restart_ready; fi
        if $renaming && $enabled; then
            systemctl enable "$service"
            systemctl disable "$old_name.service"
        fi
        switch_link "$old" "$base/previous"
        undo=
        if $renaming; then
            rm -f -- "/usr/local/bin/$old_name" "/etc/systemd/system/$old_name.service"
            systemctl daemon-reload
        fi
        echo "Mio $(<"$candidate/VERSION") selected"
        ;;
esac
