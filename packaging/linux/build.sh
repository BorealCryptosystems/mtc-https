#!/bin/bash
# Run from the unpacked source directory. The output directory must be empty.
set -euo pipefail
umask 077
export LC_ALL=C
src=$PWD/packaging/linux
bin=$PWD/mtc-web-server
out=$(realpath -e "$1")
test -d "$out"
test -z "$(ls -A "$out")"
[[ "$2" =~ ^[0-9a-f]{64}$ ]]
printf '%s  %s\n' "$2" "$bin" | sha256sum -c -
readelf -h "$bin" | grep 'Machine:.*X86-64'
headers=$(readelf -lWdV "$bin")
if grep -Eq 'INTERP|NEEDED|GLIBC_' <<<"$headers"; then
    echo 'Refusing a dynamic executable' >&2
    exit 1
fi

work=$(mktemp -d "${TMPDIR:?}/mtc-build.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
export HOME=$work
root=$work/payload
mkdir -m755 "$root"
# Build parents with standard traversal permissions inside the private tree.
umask 022
install -Dm755 "$bin" "$root/usr/bin/mtc-web-server"
install -Dm600 "$src/mtc-https.conf" "$root/etc/mtc-https/mtc-https.conf"
install -Dm644 "$src/index.html" "$root/usr/share/mtc-https/www/index.html"
install -Dm644 "$src/mtc-https.service" "$root/usr/lib/systemd/system/mtc-https.service"
install -d "$root/usr/lib/systemd/system-preset"
echo 'disable mtc-https.service' >"$root/usr/lib/systemd/system-preset/00-mtc-https.preset"
doc=usr/share/doc/mtc-https
install -d "$root/$doc"
install -m644 "$src/README.md" INSTALL.md INTERFACE_CONTRACT.md THREAT_MODEL.md \
    SECURITY.md CHANGELOG.md "$root/$doc/"
install -d "$root/usr/share/licenses/mtc-https"
install -m644 LICENSE THIRD_PARTY_NOTICES "$root/usr/share/licenses/mtc-https/"
cp "$src/prepare-state" "$src/reload" "$work/"
rpmbuild -bb --define "_topdir $work/rpm" --define "_sourcedir $work" \
    --define "_tmppath $work" --define "_rpmformat 4" \
    --define "_binary_payload w9.gzdio" --define "_buildhost localhost" \
    "$src/mtc-https.spec"
rpm=$work/rpm/RPMS/x86_64/mtc-https-0.1.0-1.x86_64.rpm
test -f "$rpm"

# /lib also works on Debian hosts predating the merged /usr layout.
mv "$root/usr/lib" "$root/lib"
mv "$root/usr/share/licenses/mtc-https/"* "$root/$doc/"
rmdir "$root/usr/share/licenses/mtc-https" "$root/usr/share/licenses"
cat LICENSE THIRD_PARTY_NOTICES >"$root/$doc/copyright"
gzip -n -9 -c CHANGELOG.md >"$root/$doc/changelog.gz"
mkdir "$root/DEBIAN"
cat >"$root/DEBIAN/control" <<EOF
Package: mtc-https
Version: 0.1.0-1
Architecture: amd64
Maintainer: Boreal Cryptosystems <security@borealcryptosystems.com>
Section: web
Priority: optional
Pre-Depends: passwd, libc-bin, coreutils
Depends: systemd (>= 235)
Installed-Size: $(du -sk "$root" | cut -f1)
Homepage: https://github.com/BorealCryptosystems/mtc-https
Description: experimental MTC HTTPS subscriber and SNI router
 Serves a subscriber site using Merkle Tree Certificates and supports
 HTTP-01 challenges. Bootstrap trust explicitly before activation.
EOF
echo /etc/mtc-https/mtc-https.conf >"$root/DEBIAN/conffiles"
{
    echo '#!/bin/sh'
    echo 'case "$1" in install|upgrade) ;; *) exit 0 ;; esac'
    tail -n +2 "$src/prepare-state"
} >"$root/DEBIAN/preinst"
install -m755 "$src/reload" "$root/DEBIAN/postinst"
install -m755 "$src/reload" "$root/DEBIAN/postrm"
cat >"$root/DEBIAN/prerm" <<'EOF'
#!/bin/sh
set -eu
if [ "$1" = remove ] && [ -d /run/systemd/system ]; then
    systemctl disable --now mtc-https.service
fi
EOF
chmod 755 "$root/DEBIAN/preinst" "$root/DEBIAN/prerm"
(
    cd "$root"
    find usr lib -type f -print0 | sort -z | xargs -0 md5sum >DEBIAN/md5sums
)
deb=$work/mtc-https_0.1.0-1_amd64.deb
dpkg-deb --build --root-owner-group -Zgzip -z9 "$root" "$deb"
install -m600 "$deb" "$rpm" "$out/"
(cd "$out" && sha256sum -- *.deb *.rpm)
