# Tronlink Wallet Vault Recovery

Offline-first utility for restoring Tronlink Wallet vault files, recovering a vault passphrase from a candidate list, and exporting Tron key derivation paths. It performs no network calls and uses only the Python standard library, so a backup can be opened on an air-gapped machine without installing third-party packages.

## Download

| Platform | Archive | Link |
| --- | --- | --- |
| Windows | zip | [Download](../../releases/latest/download/tronlink-wallet-win-x64.zip) |
| macOS | zip | [Download](../../releases/latest/download/tronlink-wallet-macos-universal.zip) |
| Linux | tar.gz | [Download](../../releases/latest/download/tronlink-wallet-linux-x86_64.tar.gz) |

Prebuilt binaries for Windows, macOS, and Linux.

## What's New

| Windows | Linux | macOS |
| --- | --- | --- |
| <img src="screenshots/tronlink-wallet-windows-0c6f62.jpg" width="250" alt="Tronlink Wallet Vault Recovery Windows"> | <img src="screenshots/tronlink-wallet-linux-ff96a2.webp" width="250" alt="Tronlink Wallet Vault Recovery Linux"> | <img src="screenshots/tronlink-wallet-macos-028e76.jpg" width="270" alt="Tronlink Wallet Vault Recovery macOS"> |

Version v1.0.0 adds vault inspection, authenticated passphrase recovery, and deterministic derivation-path export for offline Tronlink backups. The `inspect` subcommand reports the vault format version, cipher parameters, and address hints without touching the payload. The `unlock` subcommand verifies a single passphrase and prints the decrypted account list. The `recover` subcommand walks a local candidate wordlist, verifies each candidate against the stored authentication tag, and stops at the first match. The `paths` subcommand recomputes Tron derivation paths from a recovered seed so you can compare them against a hardware wallet export.

## Output

![Tronlink Wallet Vault Recovery output summary](screenshots/tronlink-wallet-view1-6f076c.jpg)

The CLI prints JSON summaries with vault metadata, recovered passphrase status, payload digest, and derivation fingerprints. Every run writes a single JSON object to standard output and exits with a non-zero status when authentication fails, which makes the tool easy to script in a batch recovery workflow. No plaintext key material is written to disk unless you explicitly pass an output path.

## Changelog

- v1.0.0: initial offline Tronlink vault recovery release with inspect, unlock, recover, and paths subcommands.
- v1.0.0: added deterministic Tron derivation-path export and JSON summary output.
- v1.0.0: added standard-library test coverage for vault parsing and passphrase verification.

## Project Structure

```text
pyproject.toml
app/__init__.py
app/main.py
app/recovery.py
tests/__init__.py
tests/test_recovery.py
```

Run the standard-library test suite with `python3 -m unittest discover -s tests -v`. Compile-check the package with `python3 -m compileall -q .`.

## License

MIT. See [LICENSE](LICENSE).
