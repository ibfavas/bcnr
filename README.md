# bcnr

[![Go version](https://img.shields.io/badge/go-1.22+-00ADD8?logo=go&logoColor=white)](go.mod)
[![Dependencies](https://img.shields.io/badge/dependencies-0-brightgreen)](go.mod)
[![Release](https://img.shields.io/badge/release-v0.0.1-blue)](https://github.com/ibfavas/bcnr/releases/tag/v0.0.1)
[![License](https://img.shields.io/badge/license-MIT-green)](LICENSE)

Offline triage for `.pcap` and `.pcapng` files, written in one Go file with no dependencies outside the standard library. No libpcap, no CGO, no packages to vend. Drop the binary on an analyst box or a jump host and run it.

Most captures I deal with get opened once and then abandoned in Wireshark. `bcnr` exists to answer the first five questions before that happens: how big is this, what protocols are in it, what looks wrong, who talked the most, and what external addresses and domains are involved. It prints aligned terminal tables instead of thousands of lines of packet text. Each finding carries a Wireshark display filter so you can jump straight to the traffic and decide for yourself whether the heuristic got it right.

## Performance

Measured on real captures with the release build (`time` plus `getrusage(RUSAGE_CHILDREN).ru_maxrss`):

| Capture | Packets | Wall time (warm) | Peak RSS |
|---|---:|---:|---:|
| 2025-01-22 traffic analysis exercise (`.pcap`) | 39,427 | ~0.073 s | 14.3 MB |
| 2026-10-01 traffic analysis exercise (`.pcap`, 36.8 MB) | 42,497 | ~0.095 s | 14.3 MB |

A live 3,403-packet Linux SLL2 capture on a normal desktop produced `HIGH=0 MEDIUM=0 INFO=0` with no findings, which is what you want from a quiet host.

The parser streams with `bufio.Reader`; it does not load the capture into memory. Per-flow state is capped (beacon samples, scan/sweep events, tracked connections, tunneling subdomains) so long captures do not grow without bound.

## Sample output

From the 118-packet synthetic capture used by the test suite:

```text
bcnr v0.0.1 — test.pcap

Capture Overview
┌───────────────┬─────────────────────────────┐
│ METRIC        │ VALUE                       │
├───────────────┼─────────────────────────────┤
│ File          │ test.pcap                   │
│ Link Type     │ Ethernet (DLT_EN10MB)       │
│ Capture Start │ 2023-11-14 22:13:29.980 UTC │
│ Capture End   │ 2023-11-14 22:14:41.099 UTC │
│ Duration      │ 71.120s                     │
│ Packets       │ 118                         │
│ Bytes         │ 215451                      │
│ Protocols     │ ICMP=1 TCP=58 UDP=59        │
│ Findings      │ HIGH=6 MEDIUM=4 INFO=0      │
└───────────────┴─────────────────────────────┘

Findings Summary
┌────────┬───────────────────────────┬─────────────────────────────────────┬──────────────────────────────────────────────────┬──────────────────────────────────────────────────┐
│ SEV    │ TYPE                      │ FLOW / TARGET                       │ EVIDENCE                                         │ WIRESHARK FILTER                                 │
├────────┼───────────────────────────┼─────────────────────────────────────┼──────────────────────────────────────────────────┼──────────────────────────────────────────────────┤
│ HIGH   │ C2 BEACONING              │ 10.0.0.5 -> 203.0.113.10:4444 (TCP) │ 8 conns, jitter 0.00, mean interval 10.00s, s... │ ip.addr==10.0.0.5 && ip.addr==203.0.113.10 &&... │
│ HIGH   │ CLEARTEXT FTP CREDENTIALS │ 10.0.0.13:52300 -> 203.0.113.20:21  │ USER alice PASS s3cret!                          │ ftp.request.command                              │
│ HIGH   │ CLEARTEXT HTTP BASIC AUTH │ 10.0.0.12 -> app.internal.corp      │ Authorization: Basic *** GET /admin/login         │ http.authorization                               │
│ HIGH   │ DNS TUNNELING / DGA       │ bad-example.com                     │ 16 distinct high-entropy subdomains (max entr... │ dns.qry.name contains "bad-example.com"          │
│ HIGH   │ HOST SWEEP                │ 10.0.0.7 -> :445                    │ 20 distinct hosts in 60s window on port 445      │ ip.addr==10.0.0.7 && tcp.port==445               │
│ HIGH   │ PORT SCAN                 │ 10.0.0.7 -> 10.0.0.20               │ 20 distinct destination ports in 60s window      │ ip.addr==10.0.0.7 && ip.addr==10.0.0.20 && tc... │
│ MEDIUM │ EXFILTRATION              │ 10.0.0.5 -> 198.51.100.5:443        │ 204800 B out / 1024 B in (200.0:1)               │ ip.addr==10.0.0.5 && ip.addr==198.51.100.5       │
│ MEDIUM │ PORT-PROTOCOL MISMATCH    │ 203.0.113.30:443 (SSH)              │ SSH banner on port 443, 1 connections            │ tcp.port==443 && tcp contains "SSH-"             │
│ MEDIUM │ PORT-PROTOCOL MISMATCH    │ 93.184.216.34:80 (TLS)              │ TLS ClientHello on port 80, 1 connections        │ tcp.port==80 && tls.handshake.type == 1          │
│ MEDIUM │ PORT-PROTOCOL MISMATCH    │ 93.184.216.34:8081 (HTTP)           │ HTTP GET request on port 8081, 1 requests        │ tcp.port==8081 && http.request                   │
└────────┴───────────────────────────┴─────────────────────────────────────┴──────────────────────────────────────────────────┴──────────────────────────────────────────────────┘

Top Talkers
┌──────────────┬───────────────┬───────┬─────────┬────────┬─────────┐
│ SRC IP       │ DST IP        │ PROTO │ PACKETS │ BYTES  │ SHARE % │
├──────────────┼───────────────┼───────┼─────────┼────────┼─────────┤
│ 10.0.0.5     │ 198.51.100.5  │ TCP   │ 1       │ 204800 │ 95.1    │
│ 8.8.8.8      │ 10.0.0.9      │ UDP   │ 16      │ 1968   │ 0.9     │
│ 10.0.0.9     │ 8.8.8.8       │ UDP   │ 16      │ 1712   │ 0.8     │
│ 8.8.8.8      │ 10.0.0.11     │ UDP   │ 13      │ 1161   │ 0.5     │
│ 10.0.0.11    │ 8.8.8.8       │ UDP   │ 13      │ 1145   │ 0.5     │
│ 10.0.0.7     │ 10.0.0.20     │ TCP   │ 20      │ 1080   │ 0.5     │
│ 198.51.100.5 │ 10.0.0.5      │ TCP   │ 1       │ 1024   │ 0.5     │
│ 10.0.0.12    │ 93.184.216.34 │ TCP   │ 4       │ 594    │ 0.3     │
│ 10.0.0.5     │ 203.0.113.10  │ TCP   │ 8       │ 432    │ 0.2     │
│ 2001:db8::1  │ 2001:db8::2   │ TCP   │ 1       │ 158    │ 0.1     │
└──────────────┴───────────────┴───────┴─────────┴────────┴─────────┘

DNS Summary
┌───────────┬─────────┬──────────┬────────┬──────────────────────┬─────────────┐
│ HOST      │ QUERIES │ NXDOMAIN │ QTYPES │ TOP DOMAIN           │ MAX ENTROPY │
├───────────┼─────────┼──────────┼────────┼──────────────────────┼─────────────┤
│ 10.0.0.9  │ 16      │ 0        │ TXT=16 │ bad-example.com      │ 4.17        │
│ 10.0.0.11 │ 13      │ 12       │ A=13   │ nonexistent-zone.com │ 2.73        │
└───────────┴─────────┴──────────┴────────┴──────────────────────┴─────────────┘

TLS Summary
┌────────────────────┬─────────────┬─────────┬──────────────────────────────────┐
│ SNI                │ CONNECTIONS │ VERSION │ JA3                              │
├────────────────────┼─────────────┼─────────┼──────────────────────────────────┤
│ secure.example.net │ 2           │ TLS 1.3 │ 56c6570d0a7ba0fe6e87bebfd10931de │
│ ipv6.example.net   │ 1           │ TLS 1.2 │ 56c6570d0a7ba0fe6e87bebfd10931de │
└────────────────────┴─────────────┴─────────┴──────────────────────────────────┘

HTTP Summary
┌───────────────────┬──────────┐
│ HOST              │ REQUESTS │
├───────────────────┼──────────┤
│ api.example.org   │ 1        │
│ app.internal.corp │ 1        │
└───────────────────┴──────────┘

External IOCs
┌────────┬─────────────────────────────────────────────────┐
│ TYPE   │ VALUE                                           │
├────────┼─────────────────────────────────────────────────┤
│ IP     │ 198.51.100.5                                    │
│ IP     │ 2001:db8::1                                     │
│ IP     │ 2001:db8::2                                     │
│ IP     │ 203.0.113.10                                    │
│ IP     │ 203.0.113.20                                    │
│ IP     │ 203.0.113.30                                    │
│ IP     │ 8.8.8.8                                         │
│ IP     │ 93.184.216.34                                   │
│ DOMAIN │ 06i8j76b2lajlj4h9du7794g.tunnel.bad-example.com │
│ DOMAIN │ 0ce9uvw53efr4edt2sywb3wk.tunnel.bad-example.com │
└────────┴─────────────────────────────────────────────────┘
```

JA3 is the MD5 of `SSLVersion,Ciphers,Extensions,EllipticCurves,ECPointFormats` in decimal with dash separators. GREASE values are skipped.

## How it works

Everything runs in one pass. The reader hands each frame to the decoder, decoders update a small set of flow and protocol counters, and detectors read that state once at the end. Findings never interrupt parsing.

```mermaid
flowchart LR
    In["capture.pcap / .pcapng"] --> Buf["bufio.Reader<br/>reused packet buffer"]
    Buf --> Fmt{"magic"}
    Fmt -->|pcap| Pcap["global header<br/>LE/BE, microsecond or nanosecond"]
    Fmt -->|pcapng| Png["SHB / IDB / EPB<br/>section endianness, if_tsresol"]
    Pcap --> Link["link layer<br/>Ethernet / VLAN / SLL / SLL2 / raw IP"]
    Png --> Link
    Link --> IP["IPv4 / IPv6<br/>extension headers, non-first fragments skipped"]
    IP --> L4["TCP / UDP / ICMP / ICMPv6"]
    L4 --> App["DNS / HTTP / FTP<br/>TLS ClientHello"]
    L4 --> State["analyzer state<br/>talkers, SYN events, connection bytes, exfil counters"]
    App --> State
    State --> Fin["finalize<br/>detectors, dedup, severity sort"]
    Fin --> Out["Unicode tables / --json / --iocs"]
```

Which inputs feed which detector:

```mermaid
flowchart TD
    Pk["packets"] --> Scan["Port Scan / Host Sweep<br/>60s sliding window, TCP SYN only"]
    Pk --> Beacon["C2 Beaconing<br/>connection intervals + packet size"]
    Pk --> Exfil["Exfiltration<br/>out/in ratio + volume tier"]
    Pk --> Mismatch["Port-Protocol Mismatch<br/>SSH / HTTP / TLS on wrong port"]
    Dns["DNS queries and answers"] --> Tun["DNS Tunneling<br/>label entropy per base domain"]
    Dns --> Nx["NXDOMAIN Flood<br/>count, ratio, distinct base domains"]
    Http["HTTP requests"] --> Bare["HTTP Bare IP<br/>Host literal, port, response size"]
    Http --> Cred["HTTP Basic Auth / FTP credentials"]
    Tls["TLS ClientHello"] --> BareTls["TLS Bare IP / No SNI<br/>SNI type, port, volume"]
    Scan --> F["Finding<br/>severity + evidence + Wireshark filter"]
    Beacon --> F
    Exfil --> F
    Mismatch --> F
    Tun --> F
    Nx --> F
    Bare --> F
    Cred --> F
    BareTls --> F
```

A few rules that shape the output:

- State is bounded. Beacon samples, scan/sweep events, tracked connections, and tunneling subdomains per base all have caps, so memory stays flat on long captures.
- Flow detectors classify addresses once. Loopback, RFC 1918, link-local, multicast, and CGNAT (`100.64.0.0/10`) never count as external. Loopback packets are also skipped by the HTTP bare-IP, TLS bare-IP/no-SNI, and mismatch detectors.
- Findings are grouped before display. Mismatch rows collapse across ephemeral client ports, and each row keeps a count in the evidence column.
- Every finding carries a Wireshark display filter, so a high row is a pointer to check, not a verdict.

## Install

```sh
# Go toolchain
go install github.com/ibfavas/bcnr@latest

# Prebuilt binary, verifies SHA-256, installs to ~/.local/bin (no sudo)
curl -fsSL https://raw.githubusercontent.com/ibfavas/bcnr/main/install.sh | sh

# From a checkout
go build -o bcnr . && ./bcnr capture.pcap
```

`install.sh` downloads the release archive for your OS/arch, checks it against `sha256sums.txt`, and stops if the checksum does not match. It never needs root.

## Usage

```sh
bcnr [flags] <capture.pcap|capture.pcapng>
```

| Flag | Description |
|---|---|
| `--json` | Structured JSON output for piping into other tools |
| `--iocs` | Print deduplicated external IPs and domains only, one per line |
| `--min-sev <info\|medium\|high>` | Minimum finding severity included in the Findings table and JSON (default `info`) |
| `--top <n>` | Cap rows per table (default `10`) |
| `--no-color` | Disable ANSI colors |
| `--version` | Print version |

Flags can appear before or after the capture path.

## Detections and thresholds

Constants live at the top of `main.go`; this table matches them.

| Finding | Severity | Trigger |
|---|---|---|
| C2 Beaconing | HIGH | Outbound internal-to-external flow (TCP SYN without ACK, or non-DNS UDP) with ≥5 samples, inter-arrival jitter (stddev/mean) ≤0.15, and packet size CV ≤0.30 |
| DNS Tunneling / DGA | HIGH | Base domain with ≥15 distinct subdomains whose label Shannon entropy is ≥3.5 |
| DNS NXDOMAIN Flood | MEDIUM | Host with ≥20 NXDOMAIN responses AND (NXDOMAIN/queries ≥0.30 OR ≥15 distinct NXDOMAIN base domains) |
| Port Scan | HIGH | One source hitting ≥15 distinct destination ports on one host within a 60s sliding window (TCP SYN without ACK) |
| Host Sweep | HIGH | Non-web port: ≥15 distinct hosts within a 60s sliding window (TCP SYN). Ports 80/443: ≥15 hosts with ≥60% unanswered/low-data SYNs in 60s, or a ≥60-host burst in 60s |
| Exfiltration | MEDIUM / HIGH | Internal-to-external flow with outbound/inbound ratio ≥5:1 and ≥100 KiB outbound: 100–500 KiB is MEDIUM, ≥500 KiB is HIGH |
| HTTP Bare IP | MEDIUM / HIGH | IP-literal `Host` header on a non-80/8080 port, or any flow whose inbound response reaches 100 KiB: HIGH regardless of request count. On ports 80/8080: ≥5 requests is MEDIUM, ≥50 is HIGH |
| TLS Bare IP / No SNI | MEDIUM | ≥5 external TLS ClientHellos with an IP-literal SNI to the same IP; or ≥5 no-SNI connections to the same IP when seen on a non-443 port or ≥1 MiB total connection volume |
| Cleartext HTTP Basic Auth | HIGH | HTTP request carrying `Authorization: Basic` |
| Cleartext FTP Credentials | HIGH | `USER`/`PASS` commands in cleartext FTP traffic |
| Port-Protocol Mismatch | MEDIUM | SSH banner off port 22, HTTP request off ports 80/8080, TLS ClientHello on port 80. Grouped by service IP, port, and protocol; evidence includes the request/connection count |

"Low-data" for sweep evaluation means a connection under 1024 bytes total. Loopback traffic is ignored by the HTTP Bare IP, TLS Bare IP/No SNI, and mismatch detectors so local dev servers and `tcpdump -i any` captures do not produce findings. `127.0.0.0/8`, `::1`, RFC 1918, link-local, multicast, and CGNAT (`100.64.0.0/10`) are not treated as external.

## What it parses

- PCAP with little or big endian headers and microsecond or nanosecond timestamps.
- PCAPNG with section header, interface description (link type and `if_tsresol`), and enhanced packet blocks. Other block types are skipped.
- Link layers: Ethernet with 802.1Q/QinQ VLAN tags, Linux SLL, Linux SLL2, raw IP. EtherType `0x0806` is counted as ARP.
- IPv4 and IPv6, including extension header chains, with non-first fragments skipped.
- TCP, UDP, ICMP, ICMPv6.
- DNS over UDP/TCP, including `0xC0` compression pointers with loop and reserved-bit checks, query type names (A, AAAA, CNAME, PTR, MX, SRV, HTTPS, SVCB, and the rest of the RFC table), and NXDOMAIN tracking.
- Cleartext HTTP requests (method, URI, Host, Basic auth) and FTP `USER`/`PASS`.
- TLS ClientHello: SNI, offered version with GREASE ignored, JA3.

## Known limitations

- Non-first IP fragments are counted but not reassembled or decoded past Layer 3.
- Port scans and sweeps only count TCP SYNs without ACK. UDP scanning is not detected.
- Sweep discounting on ports 80/443, HTTP Bare IP inbound response sizing, and TLS Bare IP volume checks depend on a captured SYN and the flow tracker's byte counts. Captures that start mid-connection lose those signals for that connection.
- TLS coverage stops at ClientHello metadata. There is no decryption, certificate parsing, or byte-level payload inspection.
- ARP frames are classified and counted, not decoded into addresses.
- PCAPNG timestamp resolutions finer than nanoseconds are clamped.
- Heuristics are intentionally threshold-based. Every finding gives you a Wireshark filter so you can verify before escalating.

## Release

Push a `v*` tag and the GitHub Actions workflow runs the tests, builds static binaries for `linux/amd64`, `linux/arm64`, `darwin/amd64`, and `darwin/arm64` with `CGO_ENABLED=0`, stamps the version from the tag, and publishes the archives with `sha256sums.txt`.

## License

MIT. See [LICENSE](LICENSE).
