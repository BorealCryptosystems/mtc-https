#!/bin/bash
# Isolated lifecycle tests for locally inspected, unsigned packages.
# Use only in a trusted private workspace on a disposable packaging host.
set -euo pipefail
umask 077
export LC_ALL=C
test "$(id -u)" = 0
test -d "$PWD/tmp"
sandbox=$(mktemp -d "$PWD/tmp/mtc-test.XXXXXXXX")
trap 'rm -rf -- "$sandbox"' EXIT
export TMPDIR=$sandbox HOME=$sandbox
deb=$PWD/unsigned/mtc-https_0.1.0-1_amd64.deb
rpm=$PWD/unsigned/mtc-https-0.1.0-1.x86_64.rpm
(cd unsigned && sha256sum -c ../UNSIGNED.sha256)
fixture=$sandbox/fixture
mkdir -p "$fixture"/{bin,usr/bin,usr/sbin,etc/default,dev,var/lib/dpkg/info,var/log,run,tmp}
touch "$fixture"/{dev/null,var/lib/dpkg/status}
echo 'root:x:0:0:root:/root:/bin/sh' >"$fixture/etc/passwd"
echo 'root:x:0:' >"$fixture/etc/group"
echo 'root:!:::::::' >"$fixture/etc/shadow"
echo 'root:!::' >"$fixture/etc/gshadow"
printf 'passwd: files\ngroup: files\nshadow: files\n' >"$fixture/etc/nsswitch.conf"
printf 'SYS_UID_MIN 100\nSYS_UID_MAX 999\nSYS_GID_MIN 100\nSYS_GID_MAX 999\n' >"$fixture/etc/login.defs"
# Use only the host's distribution utilities and their runtime in this fixture.
for program in /bin/sh /usr/bin/{getent,stat,id,cat,cut,mkdir,chown} /usr/sbin/{useradd,nologin}; do
    cp -L --parents "$program" "$fixture"
    ldd "$program" | awk '/=> \// {print $3} /^[[:space:]]*\// {print $1}' >>"$sandbox/libs"
done
sort -u "$sandbox/libs" | xargs cp -L --parents -t "$fixture"
chmod 755 "$fixture" "$fixture"/{bin,usr,usr/bin,usr/sbin,etc,var,var/lib}

install_package() {
    if [ "$kind" = deb ]; then
        dpkg --root="$root" --force-depends --force-confold -i "$deb"
    else
        rpm --root "$root" --dbpath /var/lib/rpm --noplugins --nodeps --replacepkgs -U "$rpm"
    fi
}

for kind in deb rpm; do
    root=$sandbox/$kind-conflict
    cp -a "$fixture" "$root"
    echo 'mtc-https:x:1001:1001:other:/home/other:/bin/sh' >>"$root/etc/passwd"
    if install_package >"$sandbox/conflict" 2>&1; then
        exit 1
    fi
    grep 'refusing unsafe account or state at mtc-https' "$sandbox/conflict"
    test ! -e "$root/var/lib/mtc-https"
    root=$sandbox/$kind
    cp -a "$fixture" "$root"
    install_package
    base=$root/var/lib/mtc-https
    config=$root/etc/mtc-https/mtc-https.conf
    test "$(stat -c '%u:%g:%a' "$config")" = 0:0:600
    test "$(stat -c '%u:%g:%a' "$base/identity")" = 0:0:600
    principal=$(cat "$base/identity")
    test "$principal" = "$(grep '^mtc-https:' "$root/etc/passwd" | cut -d: -f3-4)"
    for dir in credentials credential-anchor trust trust-anchor; do
        test "$(stat -c '%u:%g:%a' "$base/$dir")" = "$principal:700"
    done
    cmp "$root/usr/bin/mtc-web-server" source/mtc-web-server
    cmp "$config" source/packaging/linux/mtc-https.conf
    test -f "$root/usr/share/doc/mtc-https/README.md"
    test -f "$root/usr/share/mtc-https/www/index.html"
    test ! -e "$root/etc/systemd/system/multi-user.target.wants/mtc-https.service"
    echo 'DOMAIN=local.example' >>"$config"
    echo 'test-state' >"$base/credentials/sample"
    install_package
    grep -qx 'DOMAIN=local.example' "$config"
    test "$principal" = "$(cat "$base/identity")"
    mv "$base/trust" "$base/old-trust"
    ln -s old-trust "$base/trust"
    if install_package >"$sandbox/unsafe" 2>&1; then
        exit 1
    fi
    grep 'refusing unsafe account or state at /var/lib/mtc-https/trust' "$sandbox/unsafe"
    unlink "$base/trust"
    mv "$base/old-trust" "$base/trust"
    if [ "$kind" = deb ]; then
        dpkg --root="$root" --purge mtc-https
    else
        rpm --root "$root" --dbpath /var/lib/rpm --noplugins --nodeps -e mtc-https
        grep -qx 'DOMAIN=local.example' "$config.rpmsave"
    fi
    test ! -e "$root/usr/bin/mtc-web-server"
    test ! -e "$config"
    grep -qx 'test-state' "$base/credentials/sample"
    test "$principal" = "$(cat "$base/identity")"
    echo "$kind lifecycle PASS"
done
