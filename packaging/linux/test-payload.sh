#!/bin/bash
# Run without privileges in the release directory after build.sh.
set -euo pipefail
umask 077
export LC_ALL=C
work=$(mktemp -d "${TMPDIR:?}/mtc-payload.XXXXXXXX")
trap 'rm -rf -- "$work"' EXIT
export HOME=$work
(cd unsigned && sha256sum -c ../UNSIGNED.sha256)
deb=$PWD/unsigned/mtc-https_0.1.0-1_amd64.deb
rpm=$PWD/unsigned/mtc-https-0.1.0-1.x86_64.rpm
src=$PWD/source/packaging/linux
test "$(ar t "$deb")" = $'debian-binary\ncontrol.tar.gz\ndata.tar.gz'
test "$(rpm --dbpath "$work/db" -qp --qf '%{RPMFORMAT} %{PAYLOADCOMPRESSOR}' "$rpm")" = '4 gzip'
dpkg-deb -R "$deb" "$work/deb"
grep -qx /etc/mtc-https/mtc-https.conf "$work/deb/DEBIAN/conffiles"
rpm --dbpath "$work/db" -qp --qf '[%{FILENAMES} %{FILEFLAGS:fflags}\n]' "$rpm" |
    grep -x '/etc/mtc-https/mtc-https.conf cn'
mkdir "$work/rpm"
(cd "$work/rpm" && rpm2cpio "$rpm" | cpio --quiet --no-absolute-filenames -id)
for kind in deb rpm; do
    root=$work/$kind
    bin=$root/usr/bin/mtc-web-server
    cmp source/mtc-web-server "$bin"
    headers=$(readelf -lWdV "$bin")
    if grep -Eq 'INTERP|NEEDED|GLIBC_' <<<"$headers"; then
        exit 1
    fi
    unit=$root/lib/systemd/system/mtc-https.service
    if [ "$kind" = rpm ]; then
        unit=$root/usr/lib/systemd/system/mtc-https.service
    fi
    cmp "$src/mtc-https.service" "$unit"
    cmp "$src/mtc-https.conf" "$root/etc/mtc-https/mtc-https.conf"
    cmp "$src/index.html" "$root/usr/share/mtc-https/www/index.html"
    sed "s|/usr/bin/mtc-web-server|$bin|" "$unit" >"$work/mtc-https.service"
    systemd-analyze verify --man=no "$work/mtc-https.service"
    python3 - "$root" "$unit" <<'PY'
import pathlib
import shlex
import string
import subprocess
import sys

root = pathlib.Path(sys.argv[1])
unit = pathlib.Path(sys.argv[2]).read_text()
command = unit.replace("\\\n", " ").split("ExecStart=", 1)[1].splitlines()[0]
config = root / "etc/mtc-https/mtc-https.conf"
values = dict(line.split("=", 1) for line in config.read_text().splitlines()
              if line and not line.startswith("#"))
assert values["DOMAIN"] == values["TRUST_IDENTITY"] == ""
assert values["HTTP_LISTEN"] == "127.0.0.1:8080"
assert values["HTTPS_LISTEN"] == "127.0.0.1:8443"
assert values["MAX_HTTPS_CONNECTIONS"] == "64"
for changes, expected in [
    ({}, "all MTC listener"),
    ({"MAX_HTTPS_CONNECTIONS": "257"}, "between 1 and 256"),
    ({"PAGE_FILE": "/file"}, "specify exactly one"),
    ({"SITE_DIR": ""}, "specify exactly one"),
    ({"DOMAIN": "invalid domain", "TRUST_IDENTITY": "test",
      "MAX_HTTPS_CONNECTIONS": "256"}, "invalid subscriber DNS name"),
]:
    args = [string.Template(arg).substitute({**values, **changes})
            for arg in shlex.split(command)]
    args[0] = str(root / args[0].lstrip("/"))
    result = subprocess.run(args, capture_output=True, text=True)
    if result.returncode == 0 or expected not in result.stderr:
        raise SystemExit(result.stderr or "unexpected success")
PY
    echo "$kind payload PASS"
done
