# Monitory Evidence Checker

[Monitory Evidence Checker](https://github.com/Scraping-Industries/monitory-evidence-checker) is an open-source, local verifier for Monitory evidence. It accepts individual `.monitory` files, evidence-history ZIP archives, and extracted `monitory-evidence-history.jsonl` files. Nothing is uploaded.

It verifies:

- scan, manifest, media, and history integrity using SHA-256
- Ed25519 signatures against pinned Monitory public keys
- RFC 3161 timestamps, nonces, certificates, and capture-time relationships
- signed history boundaries, record counts, scanner IDs, targets, and scan values

Missing or delayed timestamps are reported without hiding which signature and integrity checks still pass. A timestamp proves when evidence existed, not what the monitored source showed. Evidence-only archives can be verified without media, but the checker reports that the media was not supplied.

## Run

Download a build from the [latest release](https://github.com/Scraping-Industries/monitory-evidence-checker/releases/latest), open it, and drop in an evidence file.

For automated checks, pass a path. The verifier outputs JSON and exits non-zero when integrity checks fail:

```sh
monitory-verifier capture.monitory
```

## Build

The production Monitory public-key fingerprint and known FreeTSA certificate fingerprints are pinned in the source:

```sh
go build -trimpath -o monitory-verifier .
```

## License

MIT
