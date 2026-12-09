# euthyne

The Euthyne CLI signs a receipt for every action your coding agent takes, logs it in a public transparency log, and verifies receipts offline.

```sh
brew install euthyne-labs/tap/euthyne
# or
curl -fsSL https://euthyne.com/install | sh

euthyne init
```

Docs: https://docs.euthyne.com

## Build from source

```sh
go build ./cmd/euthyne
go test ./...
```

Releases are built from the same commit as the source here, and their `checksums.txt` is signed with cosign keyless (`checksums.txt.sigstore.json`).

The server and the dashboard are not in this repository. The conformance suite that runs the CLI against a live server stays with them, so the tests here cover the packages and the CLI without a server.

## License

Apache-2.0, see [LICENSE](LICENSE).
