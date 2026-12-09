# Dependency and scanner supply

## Python dependencies

`requirements.lock` pins every runtime and development package with SHA-256 hashes. It is compiled from `pyproject.toml` for Linux x86_64 and Python 3.12. CI, the container build and local setup all install with `pip install --require-hashes -r requirements.lock`, so a package whose hash changed on the index fails to install.

To change a dependency, edit `pyproject.toml` and recompile:

```sh
uv pip compile pyproject.toml --extra dev --generate-hashes \
  --python-version 3.12 --python-platform x86_64-unknown-linux-gnu \
  --no-header -o requirements.lock
```

## Advisory and scanner databases

Only `.github/workflows/security-db-update.yml` contacts advisory sources. It runs daily, downloads a pinned osv-scanner release, checks the binary against the release checksum file and stores the OSV advisory snapshot in the Actions cache under `security-db-<date>`.

The `dependency-audit` job in `ci.yml` restores the newest snapshot and scans `requirements.lock` with `--offline-vulnerabilities`. If no snapshot exists the job fails rather than fetching one. The result therefore depends on the snapshot date, which appears in the cache key.

The release checksum file comes from the same release page as the binary. That catches a corrupted download but not a compromised release. Pinning the checksum in this repository would close that gap and is tracked as an open item.

## Tests

Tests never fetch anything. `tests/conftest.py` blocks outbound connections to anything other than loopback, private addresses and the Compose service names. Models and embeddings in tests are deterministic fakes.
