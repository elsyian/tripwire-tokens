# Commit plan

A suggested order for building this repo up in small, reviewable steps. It is a
guide only: no history has been created. Run the tests after each step that
touches code (`python -m unittest discover -s tests -v`).

1. **`chore: initial project skeleton`**
   `pyproject.toml`, `LICENSE`, `.gitignore`, `tripwire/__init__.py`, `tripwire/__main__.py`, short `README.md` stub

2. **`feat(registry): sqlite token registry with hits table`**
   `tripwire/registry.py`, `tests/test_registry.py`

3. **`feat(generators): url tokens with html, .url and markdown wrappers`**
   `tripwire/generators.py` (url only), `tests/test_generators.py` (url test)

4. **`feat(watcher): poll decoy files for atime/mtime/size/hash changes`**
   `tripwire/watcher.py`, `tests/test_watcher.py`, `generators.make_file_watch`

5. **`feat(generators): fake aws credentials and api-key .env decoys`**
   `tripwire/generators.py` (aws-creds, api-key + watch baselines), generator tests

6. **`feat(generators): docx/xlsx beacons via external image relationships`**
   `tripwire/generators.py` (OOXML writers), docx/xlsx tests

7. **`feat(alerts): console, jsonl log and optional webhook sink`**
   `tripwire/alerts.py`

8. **`feat(listener): http listener for beacons and planted secrets`**
   `tripwire/listener.py`, `tests/test_listener.py`

9. **`feat(dashboard): self-contained live dashboard on /dashboard`**
   `tripwire/dashboard.py`, listener routes `/dashboard` + `/api/hits`, dashboard test

10. **`feat(cli): make/listen/watch/list/hits/revoke commands`**
    `tripwire/cli.py`, `tests/test_cli.py`

11. **`fix(watcher): re-stat after hashing so the watcher's own reads don't alert`**
    `tripwire/watcher.py`, `tests/test_watcher.py` (quiet-when-untouched test)

12. **`ci: run tests on python 3.9 and 3.12 (linux + windows)`**
    `.github/workflows/ci.yml`

13. **`docs: end-to-end demo script`**
    `examples/demo.py`

14. **`docs: full README with architecture, token table and ATT&CK/D3FEND mapping`**
    `README.md`, `COMMIT_PLAN.md`
