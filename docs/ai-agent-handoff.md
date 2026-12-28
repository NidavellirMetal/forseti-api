# AI Agent Handoff

Living snapshot for the next agent. The authored backlog is [`docs/issues.yml`](issues.yml). Do not copy it here.

*Last updated: 2026-12-28 — release v0.4.3. The repositories stay public until the development is finished.*

**Last agent focus:** `web.lock` -> `forseti-web` `v0.4.1` (`v0.4.3`), after the move to `NidavellirMetal`.

---

## What this repo is

Python 3.13 / FastAPI / PostgreSQL 18 service (`NidavellirMetal/forseti-api`) and container image (`ghcr.io/nidavellirmetal/forseti-api`, up to `v0.4.1` `ghcr.io/pirlruc/forseti`). The license is proprietary since `v0.4.0`.

**Visibility rule (A1):** This repository was public, and its history can be in copies. NEVER commit exported guardrails catalog files, guardrail text, or rationale here. All committed fixtures must be synthetic (`"guardrails_version": "0.0.0-synthetic"`).

## Pins

- `docs/guardrails`: annotated tag `1.23.0` (`dbf920f7bdf22f763221895a05be995aa1bb6bc5`)
- `.github/scaffold`: annotated tag `1.23.0` (`6147210a9d803e4d94833f325843cd50dc27fa9b`)
- `pydevops`: `4.1.0` (`c062711dfefb96233b34f7ed4cd115f080213a96`)
- `commondevops`: `v6.33.0` (`f7932e71ccde0323e83423dc58a2633d8d1a6341`)
- `containerdevops`: `6.27.0` (`ddad4e921bbc52089d9b18ca6f1886cf6a3065ef`)

## Delivery status

| Item | Status |
|------|--------|
| Initial scaffold seed (`main`, `--archetype service`) | done |
| `FRS-API-001` API, Postgres 18 schema, OIDC ingest, container, CI | done (`v0.1.2` @ `e2a82e3`) |
| `FRS-API-002` Wave 2 hardening, migration `0002`, UX enablers, SBOM | done (`v0.2.4`) |
| `web.lock` -> `forseti-web` `v0.2.0` | done (`v0.2.5`) |
| `web.lock` -> `forseti-web` `v0.2.1` | done (`v0.2.6`) |
| Local `RUN_ZAP=1` DAST parity + `release.yml` `append-digests` (`REL-PUB-005`) | done (`v0.2.7`) |
| `FRS-API-003` Data correctness, security, and error handling | done (`v0.3.0`) |
| `web.lock` -> `forseti-web` `v0.3.0` | done (`v0.3.1`), deployed to the homelab LAN |
| `FRS-OPS-001` Migration round trip and pinned OpenAPI diff | done |
| `FRS-API-004` Roles, bounded downloads, login limits, correct reports | done (`v0.4.0`) |
| `web.lock` -> `forseti-web` `v0.4.0` | done (`v0.4.1`), signed release |
| `FRS-MOVE-001` New owner, new image name, private workflows | moved (`v0.4.2`). `T3` and `T4` are open until the repositories are private |
| `web.lock` -> `forseti-web` `v0.4.1` | done (`v0.4.3`), signed release |

## Verification

```bash
bash scripts/check-ci-local.sh
```

If port 54330 or 8000 is taken, set `FORSETI_TEST_DB_PORT` or `FORSETI_HOST_PORT`.

Release by pushing an annotated tag only. `common-release-sign.yml` creates the GitHub Release, and an existing release makes it fail. Bump `version` in `pyproject.toml` first: the tag must match.

## Known pitfalls

- Mutation tests (`uv run mutmut run --max-children 6`, about 30 seconds) cover the modules in `[tool.mutmut]`. `tests/conftest.py` marks every test that uses PostgreSQL, and the mutation run leaves those out. Delete `mutants/` afterwards, because mypy and pylint also read it. The floor is copied to `.github/config/mutation-profile.yml`, because CI cannot read the private guardrails submodule.
- `Response.json()` returns `Any`. Use `json_of()` from `tests/support.py`, or the density gate fails.
- Login and rate limits live in the memory of one process. Do not add `uvicorn` workers without a shared store.
- If a local build stops at a DNS error, the resolver of the computer is slow. Resolve the hosts first and pass them with `--add-host`.
- Do not commit `.oasdiff/`. It is a local tool cache.
- `scripts/check_suppressions.py` and `scripts/lint-doc-links.py` have typed `argparse.Namespace` classes. A scaffold sync overwrites them, and then the mypy density gate fails. Restore the classes.
- The migration round trip starts from the last release tag. `tests/fixtures/migration-seed.sql` uses the schema of that release, so update it after a release that changes a table.
- CI lints the whole repository with `pylint .`. Import test helpers as `tests.conftest` and `tests.support`, because bare names fail there. An extra `sys.path` entry in `pyproject.toml` makes pylint stop with a fatal error and no score.
- `check_suppressions.py` compares commits with `main`. Commit before you rely on its result.
- The OpenAPI gate treats a new `security` entry or a retyped 422 `detail` as breaking. Route requirements are in `x-required-security-schemes`, and `detail` stays a list for validation errors.
- Ingest takes a shared advisory lock and import an exclusive one (`catalog_lock.py`). Any new code that changes the catalog must take the exclusive lock.
- SQLAlchemy `text()` scalars are typed `Any` and count against the mypy density gate. Use `select()` in tests.
- `pydevops` runs `mypy . --strict --any-exprs-report` (`< 1.0 Any / 1K SLOC`), `radon` (`CC <= 8`, `MI >= 40`), and `interrogate` (`>= 95%`) across both `src/` and `tests/`. Keep test modules modular and use `forseti.jsonutil.loads_object` instead of `json.loads`.
- `.syft.yaml` excludes `.devops` and `.venv` so `syft`/`pip-audit` evaluate only the application dependency lock.
- To test an unreleased SPA, inject its build via `docker build --build-context web-assets=../forseti-web/dist .`.
- The ZAP scan builds with `tests/fixtures/web-assets` in place of the web app (`additional_contexts`). `container-build`, `compose-smoke`, and the release download the real one.
- `compose.smoke.yaml` has no `build` and no `image`. With one of them, KICS reads it as a complete stack and reports each setting that `compose.yaml` already has.
- CodeQL, dependency review, SARIF uploads, attestations, and the image signature follow `github.event.repository.private`. Semgrep, Trivy, gitleaks, and the license gate always run.
- `python-quality`, `secrets-sast`, and `supply-chain` run in private images under `ghcr.io/pirlruc`. They need the secret `GHCR_READ_TOKEN` (a second copy is for Dependabot) and `container_username: pirlruc`, because the token of a repository in another account cannot read those packages.
- Write package names in `pyproject.toml` in lowercase. The Dependabot update failed on `PyJWT` and `types-PyYAML` ("Content did not change"), the only two names with capital letters.
- The release files are signed by `pirlruc/commondevops` and the image by `pirlruc/containerdevops`. Since the move, `gh attestation verify` needs `--signer-repo` with that repository.
- Image references need a lowercase owner. `release.yml` passes `github_owner: nidavellirmetal`, because the shared workflow does not convert the name (pirlruc/containerdevops#406).
- Pass `--build` to every local `docker compose up`. Without it, Compose reuses an old image and the smoke test checks the wrong version.
- `verify-multiarch.sh` passes `--platform` to `container-structure-test`, so `release.yml` runs full multi-arch CST.
- Production `compose.yaml` requires `POSTGRES_PASSWORD` and `FORSETI_SESSION_SECRET` in `.env`; CI and local smoke tests overlay `compose.smoke.yaml`.

## Suggested next work

- `FRS-DOCS-001`: small open task from the review of 2026-12-24.
- Keep `forseti-web` public until `container-publish.yml` and `container-compose-smoke.yml` accept a build secret (pirlruc/containerdevops#400). Before that, the smoke test and a release cannot download a private web app. `container-build` can, with the secret `FORSETI_WEB_READ_TOKEN`.
- After pirlruc/containerdevops#400 ships: pass `build_secrets` to the release and to `compose-smoke`, as `container-build` does. After pirlruc/containerdevops#404 ships: set `sign: true` again and let only `attest` follow the visibility.

*Last updated: 2026-12-28 — release v0.4.3. The repositories stay public until the development is finished.*
