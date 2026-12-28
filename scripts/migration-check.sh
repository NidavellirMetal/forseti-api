#!/usr/bin/env bash
# Commands of the migration round trip (APP-SQL-001). common-migration calls them in CI, and
# check-ci-local.sh calls them on a workstation. They run in the source tree whose migrations
# they apply, and use the tools of the current tree.
set -euo pipefail

HERE="$(cd "$(dirname "$0")/.." && pwd)"
UV_IMAGE="ghcr.io/astral-sh/uv:0.12.0@sha256:606e70c71c852d03f611b1e56a195d08648507018a7057fab82c4974c4eae105"
DB_NAME="forseti_migration"
DB_PORT="${FORSETI_TEST_DB_PORT:-54330}"
COMPOSE=(docker compose -f "${HERE}/docker-compose.test.yml")
export FORSETI_DATABASE_URL="postgresql+psycopg://forseti@127.0.0.1:${DB_PORT}/${DB_NAME}"

psql_db() {
	"${COMPOSE[@]}" exec -T postgres psql -v ON_ERROR_STOP=1 -qtAX -U forseti -d "$1" "${@:2}"
}

run_alembic() {
	local uv="${HERE}/.migration-tools/uv"
	if [[ ! -x "${uv}" ]]; then uv="uv"; fi
	"${uv}" run --quiet --frozen --project "${HERE}" alembic "$@"
}

case "${1:-}" in
setup)
	"${COMPOSE[@]}" up -d --wait
	psql_db postgres -c "DROP DATABASE IF EXISTS ${DB_NAME}" -c "CREATE DATABASE ${DB_NAME}"
	if ! command -v uv >/dev/null 2>&1; then
		# The runner has no uv. The image is pinned by digest, so the binary is too.
		mkdir -p "${HERE}/.migration-tools"
		container="$(docker create "${UV_IMAGE}")"
		docker cp "${container}:/uv" "${HERE}/.migration-tools/uv"
		docker rm "${container}" >/dev/null
	fi
	run_alembic --version
	;;
upgrade) run_alembic upgrade head ;;
downgrade) run_alembic downgrade "${TARGET_REVISION:-base}" ;;
seed) psql_db "${DB_NAME}" <"${HERE}/tests/fixtures/migration-seed.sql" ;;
counts) psql_db "${DB_NAME}" <"${HERE}/tests/fixtures/migration-counts.sql" ;;
revision)
	psql_db "${DB_NAME}" -c "SELECT version_num FROM alembic_version"
	;;
*)
	echo "usage: migration-check.sh setup|upgrade|downgrade|seed|counts|revision" >&2
	exit 2
	;;
esac
