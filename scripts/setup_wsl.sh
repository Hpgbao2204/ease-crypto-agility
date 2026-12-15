#!/usr/bin/env bash
# One-time toolchain setup inside WSL Ubuntu (or any Debian/Ubuntu machine used for replication).
set -euo pipefail
sudo apt-get update
sudo apt-get install -y build-essential git python3-venv python3-pip openjdk-21-jdk-headless dotnet-sdk-8.0 util-linux curl
GO_VER=1.27.0
if ! command -v go >/dev/null; then
  curl -fsSL "https://go.dev/dl/go${GO_VER}.linux-amd64.tar.gz" | sudo tar -C /usr/local -xz
  echo 'export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin' >> ~/.bashrc
fi
command -v cargo >/dev/null || curl -fsSL https://sh.rustup.rs | sh -s -- -y
cd "$(dirname "$0")/.."
python3 -m venv .venv && . .venv/bin/activate && pip install -e .
(cd frontends/gocg && /usr/local/go/bin/go build -o gocg .)
echo "done"
