# trooth harness

`trooth harness` runs the measurements Trooth makes on its own Semanto Worker, each from a frozen manifest. It never starts one without the approver's signed yes to its cost estimate.

## The manifest

A manifest is one JSON object that names a measurement and says:

- what it measures, and the pre-registration it follows;
- the Worker route that reads its status: a GET under `/os/`;
- the route that starts it: a POST under `/os/`, or `LOCAL` when it runs on your machine;
- its cost estimate, one line per kind of ask: the count, the price of each, and optionally the provider; also the date the prices were read, a margin and any caps.

`show` gives each provider's subtotal with the margin against its cap, and says when a provider is over its cap.

The manifest's version is its id and the first 16 hex characters of the SHA-256 of its canonical JSON (keys sorted at every depth, no whitespace). Change a price, a count or a route, and the version changes.

A manifest can also freeze the body a run sends. `routes.run.body_sha256` is the SHA-256 of the body file, and the run is refused unless `--body FILE` hashes to it. A manifest whose body is not frozen yet (`body_sha256: null`) cannot start. A run argument cannot change a frozen body field unless the manifest marks it `overridable`.

Trooth keeps its manifests with its private records. This package ships none. Pass the file with `--manifests FILE`, or set `TROOTH_HARNESS_MANIFESTS`.

## Approvals

A run starts only with an approval file. The approver:

1. makes a key once, with `trooth harness keygen`, which writes the private key to `~/.trooth-harness-approver.key` (mode 600);
2. puts the printed public key in the manifest file as `approver_public_key`;
3. reads `trooth harness show <id>`;
4. signs a yes with `trooth harness approve <id> --manifests FILE --key ~/.trooth-harness-approver.key --out APPROVAL [--<arg> value]` (`--key` may be left out: that path is the default).

The approval names the harness, the manifest version, the exact run arguments, a one-time nonce and an expiry (72 hours by default), and it is signed with Ed25519. A run checks five things:

- the signature against `approver_public_key`;
- the version against the manifest as it is now;
- the arguments against the ones given;
- that it has not expired;
- that this machine has not used the nonce before.

The nonce is recorded before the request is sent, and it travels as the request's `Idempotency-Key`, so one approval starts one run. If a run gets no answer, the command says the run may have started. Read its status before anything else, because the approval is spent.

This is a gate in the client. A route called some other way, such as `trooth api`, is not gated here, so the Worker should check the same approval itself.

## Commands

| Command | Network | What it does |
|---|---|---|
| `trooth harness --manifests FILE` | none | Each harness, its estimate, and whether it can start yet |
| `trooth harness show <id> --manifests FILE [--json]` | none | The manifest, its version, and the estimate line by line and by provider |
| `trooth harness status <id> --manifests FILE` | one GET | The harness's own read on api.trooth.co |
| `trooth harness keygen [--out FILE]` | none | An approver key: the private key to `~/.trooth-harness-approver.key` or FILE (mode 600, never overwritten), the public key printed |
| `trooth harness approve <id> --manifests FILE [--key ~/.trooth-harness-approver.key] --out FILE` | none | The approver's signed yes to this version and these arguments, once |
| `trooth harness run <id> --manifests FILE --approval FILE` | one POST | Starts it on the Worker; refused, and nothing sent, unless the approval checks |
| `trooth harness kappa --labels FILE [--a COL] [--b COL] [--min N] [--gate K] [--bar K]` | none | Agreement between two raters' labels |

`status` and `run` sign in as `trooth api` does: with the stored sign-in, or `TROOTH_API_KEY`. A route the manifest marks `person_only` uses only the stored sign-in.

## Agreement from a label file

`kappa` reads a CSV whose header names `item` and `arm`, plus two raters' columns: `person` and `judge`, unless `--a` and `--b` name others. Each label is one of `right`, `wrong` or `not_attempted`. Fields may be quoted; a row with the wrong number of fields, or a repeated item, is refused with its line number.

It prints Cohen's kappa on the three labels, and on wrong against every other label, overall and per arm. It also prints the share of answers rater b called right that rater a called wrong. The gate (default: kappa 0.7 on wrong, over at least 200 answers) and the bar (default: kappa 0.8 on three labels, overall and in every arm) are each reported as met or not met, compared on the unrounded values. When the gate is not met, it prints the sentence the report carries.

## Exit codes

- 0: done.
- 2: refused, with the fix on stderr.
- 3: a person must approve the estimate first.
- 4: Trooth could not be reached. For a run, this means it may have started.

## Started from the dashboard only

A harness whose manifest says `"started_from": "dashboard"` in `routes.run` is started only from the dashboard, where the owner confirms it with the signing passkey on the Worker; a command line cannot give that confirmation. `list` shows it as `dashboard only`, `show` and `status` work as for any harness, and `approve` and `run` refuse it and send nothing.
