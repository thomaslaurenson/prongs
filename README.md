# prongs

![Release Build](https://img.shields.io/github/actions/workflow/status/thomaslaurenson/prongs/tag.yml?style=flat&label=release&logo=github) ![Main Build](https://img.shields.io/github/actions/workflow/status/thomaslaurenson/prongs/main.yml?style=flat&label=main&logo=github)

![Release Version](https://img.shields.io/github/v/release/thomaslaurenson/prongs?style=flat&logo=github) ![Release downloads](https://img.shields.io/github/downloads/thomaslaurenson/prongs/total?style=flat&label=downloads&logo=github)

![Go Version](https://img.shields.io/github/go-mod/go-version/thomaslaurenson/prongs?style=flat&logo=go) ![Code Coverage](https://img.shields.io/badge/Coverage-96.4%25-blue?style=flat&logo=go)

A fast, custom Go security scanner for identifying low-hanging fruit across networks, such as SSH password logins, open databases and plaintext HTTP

## Overview

The easiest ways into a network are often the plainest: an SSH server that takes passwords, an open database port, or a website with no HTTPS. prongs scans CIDR ranges for these and prints one line per finding, ready for a script to filter. Nmap finds the same things only with the right scripts, and it reports every open port alongside them.

prongs is released for Linux, macOS and Windows. It has four scanners: SSH servers that offer password logins, MySQL and PostgreSQL ports that answer, websites on port 80 that serve pages instead of redirecting to HTTPS, and RDP ports that answer. It tries no credentials beyond an empty SSH password. Scan only networks you own or have permission to test.

## Installation

prongs is a single binary. Download one from the [releases page](https://github.com/thomaslaurenson/prongs/releases), or use the installer script:

```sh
curl -fsSL https://github.com/thomaslaurenson/prongs/releases/latest/download/install.sh | bash
```

On Windows, use the PowerShell installer script:

```powershell
irm https://github.com/thomaslaurenson/prongs/releases/latest/download/install.ps1 | iex
```

You can also install with Go:

```sh
go install github.com/thomaslaurenson/prongs@latest
```

To build from a clone, which needs the Go version named in `go.mod`, run `make build`. It writes the binary to `dist/prongs`.

The installer scripts leave shell completion alone. `prongs completion <shell> --help` shows how to load it.

## Usage

Scan a network with every default scanner:

```console
$ prongs scan --all --target 192.168.0.0/24
2026-12-15T02:14:46Z	192.168.0.10	insecure-http	80
2026-12-15T02:14:46Z	192.168.0.41	insecure-http	80
2026-12-15T02:14:46Z	192.168.0.23	accessible-db	5432
2026-12-15T02:14:46Z	192.168.0.10	password-ssh	22
```

Each line is one finding, tab-separated: the time in UTC, the host, the scanner and the port.

Progress and diagnostics go to stderr, so a pipe or a redirect gets the findings alone. To list the hosts that take SSH passwords:

```console
$ prongs scan --all --target 192.168.0.0/24 | awk -F'\t' '$3 == "password-ssh" { print $2 }'
192.168.0.10
```

To read a scan yourself, add `--output pretty`. On a terminal, a progress line ends the run:

```console
$ prongs scan --all --target 192.168.0.0/24 --output pretty
[!] 192.168.0.10:80 - insecure-http
[!] 192.168.0.23:5432 - accessible-db
[!] 192.168.0.41:80 - insecure-http
[!] 192.168.0.10:22 - password-ssh
[*] Probed 762 of 762, hosts 254, findings 4
```

`--all` leaves out `accessible-rdp`, because an open RDP port is common enough on an internal network to bury the other findings. Name it with `--scanner` to include it.

The other everyday tasks are one command each:

```sh
# Run one scanner, or name several
prongs scan --scanner password-ssh --target 192.168.0.0/24
prongs scan --scanner accessible-rdp --scanner accessible-db --target 10.0.0.0/24

# Scan several networks, or read them from a file of one per line
prongs scan --all --target 192.168.0.0/24,10.0.0.0/24
prongs scan --all --target-file targets.txt

# Take the targets from the environment instead of a flag
TARGET_CIDRS=192.168.0.0/24,10.0.0.0/24 prongs scan --all

# Run fewer probes at once, for a slow or fragile network
prongs scan --all --target 192.168.0.0/24 --concurrency 50

# Report what was resolved and probed
prongs scan --all --target 192.168.0.0/24 --debug
```

Run `prongs scan --help` for every flag.

Each network step of a probe has two seconds. That is plenty on a local network, but a distant or lossy host may go unreported, so scan from near the targets. To allow longer, raise `DefaultTimeout` in `internal/config/config.go` and rebuild.

## Development

```sh
make help              # list every target
make ci                # everything CI runs: static checks and tests
make test_coverage     # coverage over internal/, the figure behind the badge
make test_integration  # the tests needing a real host, see below
```

The integration tests probe a real host and are excluded from `make test` and from CI by a build tag. Point them at a host with SSH password authentication enabled and no RDP or database port exposed:

```sh
PRONGS_TEST_HOST=45.33.32.156 make test_integration
```

They skip, rather than fail, when `PRONGS_TEST_HOST` is unset.
