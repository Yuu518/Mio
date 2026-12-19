#!/bin/bash
set -euo pipefail
umask 022

[[ $# == 3 && $2 =~ ^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$ ]] || {
    echo "usage: package.sh LINUX-BINARY VERSION OUTPUT.tar.gz" >&2
    exit 2
}
root=$(cd -- "$(dirname -- "$0")/../.." && pwd -P)
binary=$(realpath -e -- "$1")
output=$(realpath -m -- "$3")
[[ -f $binary && ! -e $output && ! -L $output ]] || exit 1
case $(od -An -tx1 -N 6 "$binary" | tr -d ' \n') in
    7f454c460201) ;;
    *) echo 'expected a 64-bit little-endian ELF binary' >&2; exit 1 ;;
esac
case $(od -An -tx1 -j 18 -N 2 "$binary" | tr -d ' \n') in
    3e00) arch=amd64 ;;
    b700) arch=arm64 ;;
    *) echo 'unsupported architecture' >&2; exit 1 ;;
esac
mkdir -p "$root/.build-deps"
work=$(mktemp -d "$root/.build-deps/package.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
dir="mio-$2-linux-$arch"
mkdir "$work/$dir"
cd "$work/$dir"
install -m 0755 "$binary" mio
install -m 0755 "$root/deploy/linux/install.sh" .
install -m 0644 "$root/deploy/linux/"{mio.service,journald@mio.conf,xboard-ss-snell.yaml} "$root/configs/"{dns,local,xboard}.yaml "$root/LICENSE" "$root/docs/linux.md" .
printf '%s\n' "$2" > VERSION
printf '%s\n' "$arch" > ARCH
sha256sum ARCH LICENSE VERSION dns.yaml install.sh journald@mio.conf linux.md local.yaml mio mio.service xboard-ss-snell.yaml xboard.yaml > SHA256SUMS
tar -czf "$work/release.tar.gz" -C "$work" "$dir"
mv -n "$work/release.tar.gz" "$output"
sha256sum "$output"
