#!/usr/bin/env bash
# Containerized lint, Dockerfile/image checks, and secret scanning (CI-008).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "${ROOT}"

# Pinned CI toolchain images (CI-001 / DOCKER-BUILD-001)
CI_LINT_IMAGE="ghcr.io/pirlruc/ci-lint@sha256:2794301842c92ac6c63b75bdae7ca4f833f4cc4d20ca28b23664bf0414af38b3"
CI_CONTAINER_IMAGE="ghcr.io/pirlruc/ci-container@sha256:cca0c1de7060dc4c15c47c734a0263b77bf3ac440aa41d86618d66fca8e44b3b"
CI_SUPPLY_CHAIN_IMAGE="ghcr.io/pirlruc/ci-supply-chain@sha256:9fd6f9e490cd81c60a4e8f71d31467f461ae3b075bda9c19f5eb05212e72fe47"
DOCKLE_IMAGE="docker.io/goodwithtech/dockle:v0.4.15@sha256:eade932f793742de0aa8755406c7677cd7696f8675b6180926f7eeffa7abe6b9"

docker run --rm -v "${ROOT}:/work" -w /work "${CI_LINT_IMAGE}" sh -eu -c '
  actionlint
  shellcheck scripts/*.sh
  hadolint --failure-threshold warning Dockerfile
  zizmor --offline .github/workflows
  gitleaks dir --no-banner --redact --verbose .
  semgrep scan --metrics=off --quiet --error --config p/default --config p/python \
    --config p/dockerfile --config p/github-actions \
    src tests scripts migrations Dockerfile .github/workflows
'

if docker image inspect forseti:local >/dev/null 2>&1; then
	size_bytes="$(docker image inspect -f '{{.Size}}' forseti:local)"
	size_mb="$((size_bytes / 1024 / 1024))"
	echo "forseti:local size=${size_mb}MB (limit 300MB)"
	if [ "${size_mb}" -ge 300 ]; then
		echo "DOCKER-PERF-001: image size ${size_mb}MB >= 300MB" >&2
		exit 1
	fi
	docker run --rm --user 0:0 \
		-v /var/run/docker.sock:/var/run/docker.sock \
		-v "${ROOT}:/work" -w /work \
		"${CI_CONTAINER_IMAGE}" sh -eu -c '
			container-structure-test test --image forseti:local --config container-structure-test.yaml
			CI=true dive forseti:local --ci --lowestEfficiency=0.95
		'
	docker run --rm --user 0:0 \
		-v /var/run/docker.sock:/var/run/docker.sock \
		"${DOCKLE_IMAGE}" \
		--exit-code 1 \
		--exit-level fatal \
		--ignore DKL-LI-0002 \
		--accept-file settings.py \
		forseti:local
	docker run --rm --user 0:0 \
		-v /var/run/docker.sock:/var/run/docker.sock \
		"${CI_SUPPLY_CHAIN_IMAGE}" sh -eu -c '
			trivy image --scanners vuln,secret --pkg-types os,library --image-config-scanners misconfig,secret --severity CRITICAL,HIGH --exit-code 1 forseti:local
			syft forseti:local -o cyclonedx-json=/tmp/sbom.cdx.json
			grype sbom:/tmp/sbom.cdx.json --fail-on high
		'
fi
