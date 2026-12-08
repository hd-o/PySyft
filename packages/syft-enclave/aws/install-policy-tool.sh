#!/usr/bin/env bash
# Install AWS's signed, versioned release into the requested directory.
set -euo pipefail
destination=${1:?supply an installation directory}
mkdir -p "$destination"
destination=$(realpath "$destination")
key=$(realpath "$(dirname "$0")/policy-tool.pub")
arch=$(uname -m)
case "$arch" in
    aarch64|x86_64) ;;
    *) echo "Unsupported architecture: $arch" >&2; exit 1 ;;
esac
release=https://d1uvmbvklg8rt.cloudfront.net/0.1.4274.0/$arch
workdir=$(mktemp -d)
trap 'rm -rf -- "$workdir"' EXIT
cd "$workdir"
for file in SHA256SUM SHA256SUM.sig nitro-sandboxes-runtime.tar.gz; do
    curl --proto '=https' --tlsv1.2 --location --fail --silent --show-error "$release/$file" -o "$file"
done
openssl dgst -sha384 -verify "$key" -signature SHA256SUM.sig SHA256SUM
awk '$2=="nitro-sandboxes-runtime.tar.gz" {print}' SHA256SUM | sha256sum --check -
tar -xzf nitro-sandboxes-runtime.tar.gz ecs-nitro-sandbox-genpolicy
awk '$2=="ecs-nitro-sandbox-genpolicy" {print}' SHA256SUM | sha256sum --check -
install -m 0755 ecs-nitro-sandbox-genpolicy "$destination/"
