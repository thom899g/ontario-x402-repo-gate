# Ontario x402 Repository Gate

> Release status: public repository and immutable `v1` release are available. The Action is free to use; GitHub Marketplace listing is a separate discovery step and is not implied by this repository.

A zero-wallet, zero-payment pre-deployment gate for x402 provider repositories. It scans the checked-out worktree locally, never executes repository code, and produces JSON plus SARIF evidence for seven launch checks:

1. x402 dependency and server implementation
2. HTTP 402 payment challenge tests
3. price, network, asset, and recipient configuration
4. buyer-facing endpoint documentation
5. OpenAPI or agent discovery metadata
6. CI release gates
7. sensitive credential filenames

Sensitive-looking files are listed by path and are never read. The gate does not inspect secret values or git history.

## Install now as a local Action

Extract the release bundle into your repository:

```text
.github/actions/ontario-x402-repo-gate/
  action.yml
  scan.py
  github_x402_repo_scanner.py
```

Then use the local path. The scan does not transmit repository source to Ontario or GitHub APIs.

```yaml
name: x402 launch gate

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read

jobs:
  x402-repository-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@34e114876b0b11c390a56381ad16ebd13914f8d5 # v4
      - id: ontario
        uses: ./.github/actions/ontario-x402-repo-gate
        with:
          threshold: "70"
```

## Recommended remote install

```yaml
name: x402 launch gate

on:
  pull_request:
  push:
    branches: [main]

permissions:
  contents: read
  security-events: write

jobs:
  x402-repository-gate:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@34e114876b0b11c390a56381ad16ebd13914f8d5 # v4
      - id: ontario
        uses: thom899g/ontario-x402-repo-gate@v1
        with:
          threshold: "70"
      - name: Upload Ontario SARIF
        if: always()
        uses: github/codeql-action/upload-sarif@v3
        with:
          sarif_file: .ontario/x402-repo-scan.sarif
```

The Action always fails on critical findings even when a lower score threshold is configured:

- no x402 implementation evidence
- no HTTP 402 challenge test evidence
- sensitive credential filenames in the tracked worktree

## Local use

```bash
python3 scan.py \
  --path . \
  --threshold 70 \
  --report .ontario/x402-repo-scan.json \
  --sarif .ontario/x402-repo-scan.sarif
```

The implementation uses only the Python standard library. It does not call Ontario, GitHub, a wallet, a facilitator, or any paid service.

The public source and release tags are available at:
https://github.com/thom899g/ontario-x402-repo-gate

Use the free Action to catch repository evidence gaps before deployment. Ontario's
hosted scanner and readiness verifier are optional follow-up tools, not required
for this gate to run.

## What a pass means

A pass means the scanned worktree contains the configured repository evidence. It does not prove the deployed endpoint matches the code, that a payment challenge is live, that a facilitator will settle, or that the service is safe. Run a live endpoint check after deployment:

```bash
curl -sS -X POST https://ontarioprotocol.com/api/verify/x402-readiness \
  -H 'Content-Type: application/json' \
  -d '{"target_url":"https://example.com/api/paid-endpoint"}'
```

Ontario Protocol provides readiness evidence, not a guarantee of endpoint safety, service quality, financial outcome, or future behavior.

## License

MIT. See [LICENSE](LICENSE).
