# bolt12-offer-check

Check synthetic BOLT 12 offers offline against encoding, TLV, and field rules.

[![Checks](https://github.com/bde-labs/bolt12-offer-check/actions/workflows/checks.yml/badge.svg)](https://github.com/bde-labs/bolt12-offer-check/actions/workflows/checks.yml) ![Python 3.9+](https://img.shields.io/badge/python-3.9%2B-blue) ![Zero Dependencies](https://img.shields.io/badge/dependencies-none-brightgreen) ![MIT License](https://img.shields.io/badge/license-MIT-green)

An offline teaching and regression aid for BOLT 12 offer parsers using synthetic offers. It is not a wallet, does not sign or make payments, and is not financial advice. It uses only the Python 3.9 or later standard library.

## Quickstart

Run directly with `uvx` or install with `pipx` (Python 3.9+, zero dependencies):

```sh
# Run without installing on your own offer file
uvx --from git+https://github.com/bde-labs/bolt12-offer-check bolt12-offer-check path/to/offers.txt

# Or install as a CLI command
pipx install git+https://github.com/bde-labs/bolt12-offer-check
bolt12-offer-check path/to/offers.txt

# Or clone the repository and run on a bundled sample
git clone https://github.com/bde-labs/bolt12-offer-check.git && cd bolt12-offer-check
python3 -B -m bolt12_offer_check samples/clean.txt
```

The bundled sample exits 0. The offer lines below stay the same. The `unicode-version` line is `unicodedata.unidata_version` for the Python process that runs the tool, so that number changes with the runtime.

```
samples/clean.txt:line-3: ok info: valid offer
samples/clean.txt:line-5: ok info: valid offer
unicode-version: <unicodedata.unidata_version>
```

## Run

```sh
python3 -B -m bolt12_offer_check samples/clean.txt
python3 -B -m bolt12_offer_check --json --unicode-version-note --now 1792368000 vectors/oct-2026-rules.json
bash check
```

Input files are JSON fixtures or plain text with one offer per line. A `+` continues an offer onto following lines. JSON fixtures can specify expected outcomes. Exit status is 0 when all cases match, 1 for a mismatch, and 2 for an input or command error.

`offer_absolute_expiry` is compared with the current time. Pass `--now SECONDS` (a UNIX time) to replay fixtures at a fixed time; `bash check` replays the vectors at 1792368000 (2026-10-19T00:00:00Z), so the upstream "with expiry" vector (2035-01-01) stays valid. Error messages escape control, format, and line-separator characters from fixture text, including duplicate JSON keys.

Findings use the check IDs `string-format`, `tlv-stream`, `offer-fields`, and `text-safety`. Warnings do not invalidate an offer. Unicode category classifications depend on the Python runtime's Unicode database.

The upstream vectors are attributed under CC-BY 4.0; see [vectors/SOURCE.md](vectors/SOURCE.md) for the source, revision, and license.

## Contributing

Bug reports, sanitized offer fixtures, and rule ideas are welcome. Open an [issue](https://github.com/bde-labs/bolt12-offer-check/issues) or start a [discussion](https://github.com/bde-labs/bolt12-offer-check/discussions). Run `bash check` from the repository root to verify all tests offline.
