sniff
=====

SNIff is a small server that will accept incoming TLS connections, and parse
TLS Client Hello messages for the SNI Extension. If one is found, we'll go
ahead and forward that connection to a remote (or local!) host.

sniff config
------------

```json
{
    "bind": {
        "host": "localhost",
        "port": 8443
    },
    "servers": [
        {
            "fallback": false,
            "wildcard": false,
            "host": "97.107.130.79",
            "names": [
                "pault.ag",
                "www.pault.ag"
            ],
            "port": 443
        }
    ]
}
```

The following config will listen on port `8443`, and connect any requests
to `pault.ag` or `www.pault.ag` to port `443` on host `97.107.130.79`. If
nothing matches this, the socket will be closed.

Changing `wildcard` to `true` would send any unmatched domain names to that
host, and changing `fallback` to `true` would send TLS connections without SNI
to that host.

using the parser
----------------

```
import (
    "fmt"

    "pault.ag/go/sniff/parser"
)

func main() {
    listener, err := net.Listen("tcp", "localhost:2222")
    if err != nil {
        return err
    }
}
```
