Name:           youju
Version:        0.1.0
Release:        1%{?dist}
Summary:        Self-hosted POP3 and SMTP mail server
License:        MIT
URL:            https://localhost/youju
BuildArch:      x86_64
%define debug_package %{nil}

%description
Youju is a small self-hosted mail server with SMTP and POP3 only.
It stores mail for local users, requires authentication for POP3 and
submission, and refuses to relay to external domains.

%install
mkdir -p %{buildroot}/usr/bin
mkdir -p %{buildroot}/etc/youju
mkdir -p %{buildroot}/usr/lib/systemd/system
mkdir -p %{buildroot}/var/lib/youju
install -m 755 %{_sourcedir}/youju %{buildroot}/usr/bin/youju
install -m 640 %{_sourcedir}/youju.toml %{buildroot}/etc/youju/youju.toml
install -m 644 %{_sourcedir}/youju.service %{buildroot}/usr/lib/systemd/system/youju.service

%pre
getent group youju >/dev/null || groupadd -r youju
getent passwd youju >/dev/null || useradd -r -g youju -d /var/lib/youju -s /sbin/nologin -c "Youju mail server" youju
exit 0

%post
mkdir -p /var/lib/youju
chown youju:youju /var/lib/youju || true
chmod 750 /var/lib/youju || true
if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
fi
exit 0

%files
%attr(755, root, root) /usr/bin/youju
%config(noreplace) %attr(640, root, root) /etc/youju/youju.toml
%attr(644, root, root) /usr/lib/systemd/system/youju.service
%dir %attr(750, youju, youju) /var/lib/youju

%changelog
* Sun Dec 20 2026 Youju Maintainers <youju@localhost> - 0.1.0-1
- First packaged release
