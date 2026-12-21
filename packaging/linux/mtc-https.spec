Name: mtc-https
Version: 0.1.0
Release: 1
Summary: Experimental MTC HTTPS subscriber and SNI router
License: Apache-2.0
URL: https://github.com/BorealCryptosystems/mtc-https
ExclusiveArch: x86_64
Requires: systemd >= 235
Requires(pre): shadow-utils, coreutils, /usr/bin/getent, /sbin/nologin
Requires(post): systemd
Requires(preun): systemd
Requires(postun): systemd

# Preserve the already qualified Go executable byte for byte.
%global __os_install_post %{nil}
%global debug_package %{nil}
%global _build_id_links none

%description
Serves a subscriber site using Merkle Tree Certificates and supports
HTTP-01 challenges. The operator must bootstrap trust before activation.

%install
cp -a %{_sourcedir}/payload/. %{buildroot}/

%pre -f %{_sourcedir}/prepare-state

%post -f %{_sourcedir}/reload

%preun
if [ "$1" = 0 ] && [ -d /run/systemd/system ]; then
    systemctl disable --now mtc-https.service || exit 1
fi

%postun -f %{_sourcedir}/reload

%files
%defattr(-,root,root,-)
/usr/bin/mtc-web-server
/usr/lib/systemd/system/mtc-https.service
/usr/lib/systemd/system-preset/00-mtc-https.preset
%dir /etc/mtc-https
%config(noreplace) /etc/mtc-https/mtc-https.conf
/usr/share/mtc-https
%doc /usr/share/doc/mtc-https
%license /usr/share/licenses/mtc-https
