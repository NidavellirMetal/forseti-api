# forseti-api

Backend service and single-origin runtime container (`ghcr.io/nidavellirmetal/forseti-api`) for **Forseti** — the internal engineering guardrails browser and deviation tracker.

## Architecture

- **Runtime:** Python 3.13, FastAPI, SQLAlchemy 2, Alembic, PostgreSQL 18 (`pg_trgm` + generated weighted `tsvector`), `uvicorn`.
- **Interactive authentication:** Argon2id passwords, HMAC-SHA256 session and CSRF digests (`__Host-forseti_session` / `__Host-forseti_csrf` over HTTPS), exponential login lockout, and RFC 9457 `application/problem+json` error responses. See [Authentication](#authentication).
- **Automated OIDC ingestion (`POST /api/v1/reports`):** Verifies GitHub Actions RS256 OIDC bearer tokens against GitHub's JWKS, enforces repository owner and tag policies, caps bodies at 256 KiB, rate-limits per IP and per `repository_id`, prevents `jti` replay transactionally, and computes deviation findings (`unknown_id`, `deprecated_id`, `review_expired`, `review_due_30d`, `missing_epic`, `threshold_mismatch`).
- **Dual-layer tunnel isolation:** `TunnelScopeGate` rejects any request carrying `Cf-Connecting-Ip`, `CF-Ray`, or `CDN-Loop` unless `(method, path)` is in `FORSETI_PUBLIC_PATHS` (default `POST:/api/v1/reports,GET:/api/v1/healthz`).
- **Bundled SPA:** Serves the pinned [`NidavellirMetal/forseti-web`](https://github.com/NidavellirMetal/forseti-web) build (`web.lock`) from `/app/web`.

## Authentication

| Routes | Credentials |
|--------|-------------|
| `POST /api/v1/auth/login`, `GET /api/v1/healthz`, `GET /api/v1/readyz`, static web files | None |
| `POST /api/v1/reports` | GitHub Actions OIDC bearer token |
| Every other `GET` | Session cookie |
| `POST /api/v1/admin/guardrail-versions` and `.../fetch` | Session cookie of an `admin`, and the `x-csrf-token` header |
| Every other `POST` | Session cookie and the `x-csrf-token` header |

There is no self-registration. An `admin` can import a catalog. A `viewer` can only read.

```bash
read -rs FORSETI_ADMIN_PASSWORD && export FORSETI_ADMIN_PASSWORD
forseti create-admin --username alice --display-name "Alice"
forseti create-user --username bob --display-name "Bob"
forseti set-role --username bob --role admin
```

Five wrong passwords lock the username for the network they came from, and each further one doubles the wait. Other networks can still sign in, so a stranger cannot lock you out. An IPv6 client counts as its /64 network.

### Client addresses behind a proxy

Login and rate limits use the client address. List your reverse proxies, because only they may forward it:

```bash
FORSETI_TRUSTED_PROXIES=192.0.2.10,198.51.100.0/24
```

Forseti takes the last `X-Forwarded-For` entry that is not one of those proxies. For a request from any other peer it ignores the header and uses the peer address. The limits are kept in memory, so run one `uvicorn` worker, which is what `forseti serve` does.

## Expose only the ingest route

CI runners outside your network need `POST /api/v1/reports` and nothing else. Forseti answers 404 to every other route when a request

- has a header that Cloudflare adds (`Cf-Connecting-Ip`, `CF-Ray`, or `CDN-Loop`), or
- names a host from `FORSETI_PUBLIC_HOSTS`.

`FORSETI_PUBLIC_PATHS` lists the exceptions. The default is `POST:/api/v1/reports,GET:/api/v1/healthz`. Block the other paths in the tunnel or proxy as well, so that one wrong setting does not expose the API.

```yaml
# cloudflared ingress rules
ingress:
  - hostname: ingest.example.com
    path: ^/api/v1/(reports|healthz)$
    service: http://api:8000
  - service: http_status:404
```

A reverse proxy for the internal host name must send these headers. Set them in the proxy and do not pass on what the client sent:

| Header | Value | Used for |
|--------|-------|----------|
| `Host` | Name from the browser | `FORSETI_PUBLIC_HOSTS` |
| `X-Forwarded-For` | Address of the client | Login and rate limits |

Forseti does not read `X-Forwarded-Proto`. Keep `FORSETI_COOKIE_SECURE=true`, which also turns on HSTS, and serve the site over HTTPS only. Use separate names for the internal site and for the ingest route, and set `FORSETI_OIDC_AUDIENCE` to the address that the report action uses.

## Container Hardening

The runtime image runs as numeric UID/GID `10001:10001` with `--read-only` root filesystem (`tmpfs` at `/tmp`), `--cap-drop ALL`, `no-new-privileges:true`, and an HTTP `HEALTHCHECK` against `http://127.0.0.1:8000/api/v1/healthz`. Application files belong to root. At container startup `forseti serve` runs the migrations under a PostgreSQL advisory lock before it starts `uvicorn`.

## Build with a private web release

The image build downloads the `forseti-web` release that `web.lock` pins, and checks its SHA-256. A public release needs no token. For a private one, pass a token as a BuildKit secret:

```bash
export FORSETI_WEB_READ_TOKEN=...   # fine-grained token: forseti-web only, Contents read-only
docker build --secret id=gh_token,env=FORSETI_WEB_READ_TOKEN .
```

The secret is mounted for that one build step. Do not pass it as a build argument or an environment variable, because both stay in the image. In GitHub Actions, store it as the repository secret `FORSETI_WEB_READ_TOKEN`. Dependabot runs need their own copy under the Dependabot secrets.

## Backup and Restore (`pgdata` Volume)

`compose.yaml` persists PostgreSQL state in the named volume `pgdata`. Back up and restore using `pg_dump` / `pg_restore` against the running `db` service:

```bash
# Backup logical dump
docker compose exec -T db pg_dump -U "${POSTGRES_USER:-forseti}" -Fc "${POSTGRES_DB:-forseti}" > forseti-db.dump

# Restore into a fresh volume
docker compose exec -T db pg_restore -U "${POSTGRES_USER:-forseti}" -d "${POSTGRES_DB:-forseti}" --clean --if-exists < forseti-db.dump
```

## Local Verification

```bash
cp .env.example .env
bash scripts/check-ci-local.sh
```

Set `FORSETI_TEST_DB_PORT` or `FORSETI_HOST_PORT` when ports 54330 or 8000 are already in use.

## License

Proprietary — All Rights Reserved. See [`LICENSE`](LICENSE) and [`NOTICE`](NOTICE). Security reporting: [`SECURITY.md`](SECURITY.md).
