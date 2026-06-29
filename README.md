# mdnsmap

`mdnsmap` is a Go CLI that discovers mDNS/DNS-SD assets, filters parsed
services by IPv4 CIDR and service port, and prints the result as text or JSON.
It defaults to local multicast mDNS scanning and also keeps an optional FOFA
query mode.

## Requirements

- Go 1.24 or newer for local builds. The module target remains `go 1.24`.
- Local mode does not need FOFA credentials.
- FOFA mode requires `FOFA_EMAIL` and `FOFA_KEY`, or `-fofa-email` and
  `-fofa-key`.

## Usage

```bash
go run . -cidr 192.168.1.0/24 -ports 80,445,5000-5010
go run . -cidr 192.168.1.0/24 -ports 5000 -format json
go run . -mode fofa -cidr 192.168.1.0/24 -ports 5000
```

Useful flags:

```text
-cidr          IPv4 CIDR to query
-mode          local or fofa; default local
-ports         Service ports to include, for example 80,445,5000-5010
-format        text or json
-limit         Maximum assets or FOFA records to process
-page-size     FOFA page size
-max-pages     Maximum FOFA pages to fetch
-timeout       Overall request timeout
-fofa-email    FOFA email
-fofa-key      FOFA API key
```

## Local Mode

Local mode sends DNS-SD/mDNS queries to `224.0.0.251:5353`:

- `_services._dns-sd._udp.local` PTR service enumeration
- common fallback service PTR queries such as `_http._tcp.local`,
  `_smb._tcp.local`, `_workstation._tcp.local`, `_qdiscover._tcp.local`,
  `_device-info._tcp.local`, and `_afpovertcp._tcp.local`
- SRV/TXT queries for discovered instances
- A/AAAA queries for discovered hosts

The final output is filtered by:

- IPv4 address contained in `-cidr`
- SRV service port contained in `-ports`

## FOFA Mode

The FOFA query is:

```text
protocol="mdns" && ip="<CIDR>"
```

Requested FOFA fields are:

```text
ip,port,host,protocol,banner
```

The FOFA `port` value is kept as `source_port`. Port filtering is applied to
the service ports parsed from the mDNS banner.

## Validation

```bash
go test ./...
go vet ./...
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o dist/mdnsmap-linux-amd64 .
```

Ubuntu container validation:

```powershell
docker run --rm -v "${PWD}:/src" -w /src ubuntu:24.04 bash -lc 'apt-get update && apt-get install -y ca-certificates curl git && curl -fsSL https://go.dev/dl/go1.24.0.linux-amd64.tar.gz -o /tmp/go.tgz && tar -C /usr/local -xzf /tmp/go.tgz && export PATH=/usr/local/go/bin:$PATH && go version && go test ./... && go vet ./... && mkdir -p dist && CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o dist/mdnsmap-linux-amd64 . && ./dist/mdnsmap-linux-amd64 -h'
```
