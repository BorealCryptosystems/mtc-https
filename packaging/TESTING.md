# Testing Linux packages

Use a dedicated Linux packaging VM with Bash, Python 3, dpkg, rpm 6,
rpm2cpio, cpio, binutils, shadow utilities, coreutils and systemd-analyze.
Use only reviewed release inputs in a private directory. The install test
runs the actual package scripts as root in temporary chroots. A chroot is
not a security boundary for hostile packages.

Follow the [package guide](linux/README.md) to build into an empty
`unsigned` directory. The source tree with the verified executable must be
in the sibling directory `source`. From their parent, create private
`tmp` and `signed` directories. After verifying the two output names and
digests independently, save those two digest lines in `UNSIGNED.sha256`,
with the basenames relative to `unsigned`.

```sh
umask 077
export TMPDIR="$PWD/tmp"
bash source/packaging/linux/test-payload.sh
sudo -n bash source/packaging/linux/test-install.sh
```

The payload test compares both binaries and packaged resources, rejects
dynamic linkage, checks the service definition with only its executable
path relocated and exercises invalid configurations without starting a
listener. The lifecycle test uses the host's real package managers and
system utilities with disposable local account databases. It checks
installation, configuration preservation on reinstall, state ownership,
account collision, symlink rejection and removal. Dependency resolution
is disabled only in the minimal test roots. Test native dependency
resolution, SELinux, systemd activation and upgrades from earlier versions
on the intended distributions before claiming that coverage.
