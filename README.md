# ports-bind-localhost-checker

[![CI](https://github.com/iamumarmushtaq/ports-bind-localhost-checker/actions/workflows/ci.yml/badge.svg)](https://github.com/iamumarmushtaq/ports-bind-localhost-checker/actions/workflows/ci.yml) [![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/iamumarmushtaq/ports-bind-localhost-checker/badge)](https://scorecard.dev/viewer/?uri=github.com/iamumarmushtaq/ports-bind-localhost-checker) ![Python 3.10+](https://img.shields.io/badge/python-3.10%2B-3776AB?logo=python&logoColor=white) ![Dependencies: none](https://img.shields.io/badge/dependencies-none-brightgreen) [![License: MIT](https://img.shields.io/badge/license-MIT-blue)](LICENSE)

**Find listening services bound to every interface instead of localhost.**

Reads the output of `ss -tulpn` or `netstat` (Linux, macOS and Windows flavours) and sorts every listening socket into three groups: bound to all interfaces, bound to one address, or local only. Anything on `0.0.0.0`, `::` or `*` that you did not list with `--allow` is reported as exposed, with a short reason when the port belongs to a database, cache, remote desktop or dev server that is usually meant to stay on localhost.

## Run

No install and no third-party packages. Python 3.10 or newer:

```bash
python3 ports_bind_localhost_checker.py examples/ss-tulpn.txt --allow 22,80,443
```

More ways to use it:

```bash
python3 ports_bind_localhost_checker.py ss.txt --allow 22,80,443  # after: ss -tulpn > ss.txt
python3 ports_bind_localhost_checker.py netstat.txt               # netstat -an on macOS or Windows works too
python3 ports_bind_localhost_checker.py --live --allow 22         # runs ss -tulpn on this machine only
python3 ports_bind_localhost_checker.py - --json < ss.txt         # machine-readable report
```

Or install it as a command with `pip install git+https://github.com/iamumarmushtaq/ports-bind-localhost-checker` and run `ports-bind-localhost-checker`.

## Sample output

```console
$ python3 ports_bind_localhost_checker.py examples/ss-tulpn.txt --allow 22,80,443
examples/ss-tulpn.txt: 14 listening sockets (format: ss)

  STATUS      PROTO ADDRESS          PORT  PROCESS          NOTE
! EXPOSED     tcp   *                3306  mysqld           MySQL/MariaDB database
! EXPOSED     tcp   0.0.0.0          6379  redis-server     Redis often runs without a password
! EXPOSED     tcp   *                9100  node_exporter    reachable on every interface
! EXPOSED     udp   0.0.0.0         11211  memcached        Memcached has no auth and amplifies UDP DDoS
! EXPOSED     tcp   0.0.0.0         11211  memcached        Memcached has no auth and amplifies UDP DDoS
  allowed     tcp   0.0.0.0            22  sshd
  allowed     tcp   ::                 22  sshd
  allowed     udp   0.0.0.0%enp1s0     68  systemd-network  DHCP client (allowed by default)
  allowed     tcp   0.0.0.0            80  nginx
  allowed     tcp   0.0.0.0           443  nginx
  local only  udp   127.0.0.53%lo      53  systemd-resolve
  local only  tcp   127.0.0.1        5432  postgres
  local only  tcp   ::1              5432  postgres
  local only  tcp   127.0.0.1        8000  gunicorn

Exposed on all interfaces: 3306, 6379, 9100, 11211 | allowed: 22, 68, 80, 443 | local only: 53, 5432, 8000
Fix: bind these to 127.0.0.1 / ::1, put them behind a firewall rule, or pass --allow if intended.
```

```console
$ python3 ports_bind_localhost_checker.py examples/netstat-windows.txt
examples/netstat-windows.txt: 8 listening sockets (format: netstat (Windows))

  STATUS      PROTO ADDRESS        PORT  PROCESS   NOTE
! EXPOSED     tcp   0.0.0.0         135  pid 1012  Windows RPC endpoint mapper
! EXPOSED     tcp   0.0.0.0         445  pid 4     SMB file sharing, a common worm target
! EXPOSED     tcp   ::              445  pid 4     SMB file sharing, a common worm target
! EXPOSED     tcp   0.0.0.0        3389  pid 1236  Remote Desktop, a top brute-force target
  allowed     udp   0.0.0.0        5353  pid 2384  mDNS / Bonjour discovery (allowed by default)
  one address tcp   192.168.1.30    139  pid 4
  local only  tcp   127.0.0.1      9229  pid 8840
  local only  tcp   ::1            9229  pid 8840

Exposed on all interfaces: 135, 445, 3389 | allowed: 5353 | local only: 9229
Fix: bind these to 127.0.0.1 / ::1, put them behind a firewall rule, or pass --allow if intended.
```

## How sockets are sorted

- **EXPOSED**: TCP `LISTEN` or unconnected UDP on `0.0.0.0`, `::`, `[::]`, `*` or `0.0.0.0%iface`, and not in `--allow`
- **allowed**: on all interfaces but listed in `--allow`; DHCP client (68, 546) and mDNS (5353) UDP are allowed by default
- **one address**: bound to a single non-loopback address, such as a LAN IP
- **local only**: `127.0.0.0/8`, `::1` or `::ffff:127.0.0.1`
- Known risky ports get a reason, including MySQL 3306, PostgreSQL 5432, Redis 6379, MongoDB 27017, Elasticsearch 9200, Memcached 11211, Docker API 2375, VNC 5900, RDP 3389, SMB 445 and dev servers on 3000, 5000, 8000, 8080 and 8888
- Established connections are ignored

## Exit codes

| Code | Meaning |
| :--- | :--- |
| `0` | Nothing outside `--allow` listens on all interfaces |
| `1` | At least one service is exposed on all interfaces |
| `2` | No input, unreadable file, unrecognised format or `ss` missing for `--live` |

## Scope

Works on saved command output. `--live` runs `ss -tulpn` on your own machine and nothing else; the tool never connects to or scans any host. The sample files use private and reserved documentation IP ranges.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

CI runs the tests on Python 3.10 to 3.13, and an OpenSSF Scorecard workflow checks the repo's supply-chain hygiene every week.

## License

[MIT](LICENSE) © 2026 Umar Mushtaq
