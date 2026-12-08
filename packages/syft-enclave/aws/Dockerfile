FROM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS base
FROM --platform=$BUILDPLATFORM python:3.12-slim-bookworm@sha256:44cf1793efa7c7a476bb0f2cff81443f4a072c90c1cb127e2924933daa3e8c64 AS lock
WORKDIR /src
COPY packages/syft-enclave/aws/build-requirements.txt /tmp/build-requirements.txt
RUN python -m pip install --require-hashes --only-binary=:all: -r /tmp/build-requirements.txt
COPY . .
RUN uv export --locked --no-default-groups --package syft-enclave --extra nitro \
    --no-annotate --no-header --output-file /requirements.txt >/dev/null
FROM base AS build
WORKDIR /src
COPY --from=lock /tmp/build-requirements.txt /tmp/build-requirements.txt
RUN python -m pip install --require-hashes --only-binary=:all: -r /tmp/build-requirements.txt
COPY --from=lock /src /src
COPY --from=lock /requirements.txt /tmp/requirements.txt
ENV SOURCE_DATE_EPOCH=315532800
RUN python packages/syft-enclave/aws/wheelhouse.py build /opt/syft --requirements /tmp/requirements.txt

FROM base
COPY --from=build /opt/syft /opt/syft
COPY --from=build /usr/local/bin/uv /usr/local/bin/uv
COPY --from=build /src/packages/syft-enclave/aws/wheelhouse.py /opt/syft/
WORKDIR /app
COPY --from=build /src/packages/syft-enclave/docker/attestation_server.py /src/packages/syft-enclave/docker/entrypoint.sh ./
COPY --from=build /src/packages/syft-enclave/aws/start.sh ./
ENV UV_OFFLINE=true UV_NO_INDEX=true UV_NO_BUILD=true UV_NO_CACHE=true \
    UV_NO_CONFIG=true UV_NO_SOURCES=true UV_NO_INSTALL_PROJECT=true \
    UV_FIND_LINKS=/opt/syft/wheels UV_OVERRIDE=/opt/syft/workspace-versions.txt \
    UV_PYTHON_DOWNLOADS=never SYFT_INSTALL_SOURCE=syft \
    PIP_NO_INDEX=1 PIP_FIND_LINKS=/opt/syft/wheels PYTHONDONTWRITEBYTECODE=1
RUN python -I /opt/syft/wheelhouse.py verify /opt/syft && \
    python -m pip install --no-cache-dir --no-compile --no-deps /opt/syft/wheels/*.whl
EXPOSE 8080
ENTRYPOINT ["/bin/bash", "/app/start.sh"]
