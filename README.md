# mdnsmap

`mdnsmap` is a Go CLI that queries FOFA for mDNS assets in an IPv4 CIDR, parses
DNS-SD/mDNS banners, filters the parsed services by port, and prints the
result as text or JSON.

## Requirements

- Go 1.24 or newer for local builds. The module target remains `go 1.24`.
- FOFA API credentials in `FOFA_EMAIL` and `FOFA_KEY`, or passed with
  `-fofa-email` and `-fofa-key`.

## Usage

```bash
go run . -cidr 192.168.1.0/24 -ports 80,445,5000-5010
go run . -cidr 192.168.1.0/24 -ports 5000 -format json
```

Useful flags:

```text
-cidr          IPv4 CIDR to query
-ports         Service ports to include, for example 80,445,5000-5010
-format        text or json
-limit         Maximum FOFA records to process
-page-size     FOFA page size
-max-pages     Maximum FOFA pages to fetch
-timeout       Overall request timeout
-fofa-email    FOFA email
-fofa-key      FOFA API key
```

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
