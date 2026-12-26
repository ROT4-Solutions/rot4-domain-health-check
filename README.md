# ROT4 Domain Health Check

Browser-based, public DNS and domain-registration assessment. DNS queries use Google Public DNS JSON DoH; optional RDAP uses IANA's HTTPS bootstrap and selected registry. The user explicitly authorizes those queries in the UI. No ROT4 backend or analytics.

## Scope
A, AAAA, NS, SOA, MX, TXT, CNAME, CAA, DS, SPF publication, DMARC policy, optional DKIM selector and registration metadata. DNSSEC indicators are resolver observations, not independent validation. Direct TLS certificate inspection and full mail validation are not performed. Unknown and informational outcomes are excluded from the observed-check ratio.

## Run
```sh
python -m http.server 8000 --bind 127.0.0.1 --directory docs
node --test
```
Enable GitHub Pages from main /docs. JSON export and print/PDF are available. Sample report makes no external DNS or RDAP queries.

## References
- https://developers.google.com/speed/public-dns/docs/doh/json
- https://data.iana.org/rdap/dns.json

MIT · ROT4 Advanced Technology Solutions.
