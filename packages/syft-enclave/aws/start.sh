#!/bin/bash
exec >/dev/null 2>&1
set -eu
: "${SYFT_ENCLAVE_STORAGE:?S3 storage is required}"
test "${SYFT_ENCLAVE_ATTESTATION_PROVIDER:-}" = nitro
python -I /opt/syft/wheelhouse.py verify /opt/syft
exec /bin/bash /app/entrypoint.sh
