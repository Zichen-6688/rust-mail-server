# Youju / 邮局

Youju is a small self-hosted mail server written in Rust. It speaks **SMTP** and **POP3** only. There is no web interface, no IMAP, and no outbound relay.

邮局是一个用 Rust 编写的小型自建邮件服务器，只提供 **SMTP** 与 **POP3**。没有网页界面，不提供 IMAP，也不会向外部域名转发邮件。

## What it does / 功能

- Receive mail for local domains and users over SMTP, and store it in local mailboxes.
- Accept authenticated submission, still only for local recipients.
- Let a mail client log in over POP3, download messages, and delete them.
- Keep accounts, hashed passwords (Argon2), mail, and configuration on disk.
- Bind to `127.0.0.1` by default. POP3 always requires a password. Submission always requires authentication. Relaying to an external domain is refused, including after login.
- Optional TLS: set `tls_cert` and `tls_key` to enable SMTP `STARTTLS` and POP3 `STLS`. Implicit TLS ports 465/995 are not implemented. Without certificates, traffic is plaintext and should stay on localhost or a trusted network.

- 通过 SMTP 接收本地域名/用户的邮件，并写入本地邮箱。
- 认证后的投稿（submission）同样只投递给本地收件人。
- 邮件客户端可通过 POP3 登录、下载和删除邮件。
- 账户、Argon2 密码哈希、邮件和配置都保存在磁盘上。
- 默认只监听 `127.0.0.1`。POP3 必须登录。投稿必须认证。即使已登录，也拒绝向外部域名转发。
- 可选 TLS：同时配置 `tls_cert` 与 `tls_key` 后，SMTP 提供 `STARTTLS`，POP3 提供 `STLS`。不提供 465/995 隐式 TLS。未配置证书时为明文，应仅在本机或可信网络使用。

## Default ports / 默认端口

The server uses unprivileged ports so it can run without root:

| Service | Default | Auth |
| --- | --- | --- |
| SMTP inbound | `127.0.0.1:2525` | Not required for local recipients |
| SMTP submission | `127.0.0.1:2587` | Required (`AUTH PLAIN` or `AUTH LOGIN`) |
| POP3 | `127.0.0.1:1110` | Required (`USER` / `PASS`) |

These are **not** the traditional 25 / 587 / 110 ports. Point the mail client at the ports above, or change them in the config file. Ports below 1024 need extra privileges.

默认使用非特权端口，无需 root：SMTP 收信 `2525`，投稿 `2587`，POP3 `1110`。客户端请填写这些端口，或在配置里改成你需要的端口。

## Build / 编译

```bash
cargo build --release
```

The binary is `target/release/youju` (`youju.exe` on Windows).

## Install from packages / 用安装包安装

### Linux DEB

```bash
sudo apt install ./youju_0.1.0_amd64.deb
sudo -u youju youju user --config /etc/youju/youju.toml add alice@localhost
sudo systemctl enable --now youju
```

### Linux RPM

```bash
sudo rpm -i youju-0.1.0-1.x86_64.rpm
sudo -u youju youju user --config /etc/youju/youju.toml add alice@localhost
sudo systemctl enable --now youju
```

The packages install:

- `/usr/bin/youju`
- `/etc/youju/youju.toml`
- `/usr/lib/systemd/system/youju.service`
- data directory `/var/lib/youju`

### Windows

Unzip `youju-0.1.0-windows-x86_64.zip`, then in that folder:

```bat
youju.exe init --config youju.toml --data-dir data --domain localhost
youju.exe user --config youju.toml add alice@localhost --password "choose-a-password"
youju.exe serve --config youju.toml
```

To keep it running, start the same `serve` command from Task Scheduler or a service wrapper. This release does not register a Windows service by itself.

## First run from source / 从源码首次运行

```bash
cargo build --release
./target/release/youju init --config youju.toml --data-dir ./data --domain localhost
./target/release/youju user --config youju.toml add alice@localhost
./target/release/youju user --config youju.toml add bob@localhost
./target/release/youju serve --config youju.toml
```

`user add` asks for a password. For scripts, pass `--password` or set `YOUJU_PASSWORD`.

Other admin commands:

```bash
youju user --config youju.toml list
youju user --config youju.toml passwd alice@localhost
youju user --config youju.toml delete alice@localhost
youju check-config --config youju.toml
```

A bare login name such as `alice` is treated as `alice@<first configured domain>`.

## Configuration / 配置

See `youju.toml.example`. Important keys:

- `bind`: default `127.0.0.1`. Set `0.0.0.0` only if you intend to accept remote clients, and enable TLS first.
- `domains`: local domains this server accepts.
- `data_dir`: users file `users.toml` and mailbox directories.
- `tls_cert` / `tls_key`: optional PEM files.

The running server reloads `users.toml` on each login and recipient check, so new users can be added without a restart.

## Connect a mail client / 连接邮件客户端

Example for user `alice@localhost` on the same machine:

| Setting | Value |
| --- | --- |
| Incoming protocol | POP3 |
| Incoming server | `127.0.0.1` |
| Incoming port | `1110` |
| Incoming security | None by default; STARTTLS/STLS if TLS is configured |
| Username | `alice@localhost` or `alice` |
| Password | the password created with `youju user add` |
| Outgoing server | `127.0.0.1` |
| Outgoing port | `2587` (submission) |
| Outgoing authentication | Required, same username and password |
| Outgoing security | None by default; STARTTLS if TLS is configured |

Send to another **local** user, for example `bob@localhost`. A recipient at `gmail.com` or any other external domain is rejected with `550`.

同一台机器上，收信 POP3 填 `127.0.0.1:1110`，发信 SMTP 填 `127.0.0.1:2587` 并开启认证。只能发给本服务器上的本地用户。

Thunderbird: create a POP3 account, uncheck the default ports, and enter the ports above. If TLS is not configured, set connection security to none and authentication to normal password. That is acceptable only because the defaults listen on localhost.

## Manual protocol check / 手工检查协议

```bash
# SMTP inbound
nc 127.0.0.1 2525

# POP3
nc 127.0.0.1 1110
```

## Tests / 测试

```bash
cargo test
```

The end-to-end test starts the server, sends a message over SMTP to a local user, logs in over POP3 and retrieves that message, checks that a bad password is rejected, and checks that relaying to an external domain is refused.

## Limitations / 限制

- No IMAP, no web mail, no mailing lists, no outbound delivery to the internet.
- No DKIM, SPF, DMARC, or spam filtering.
- One process stores mail as individual files under `data_dir`.
- TLS is optional STARTTLS/STLS only.
- POP3 deletion happens on `QUIT`, following the usual POP3 update model.
- Default bind is localhost; this is a local or small-network post office, not a public MX out of the box.

## Packaging locally / 本地打包

```bash
./scripts/package.sh
```

Artifacts are written under `dist/`.

## License

MIT. See [LICENSE](LICENSE).
