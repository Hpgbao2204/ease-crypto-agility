#!/usr/bin/env bash
# One-time setup inside WSL Ubuntu (also used for replication on any Ubuntu 22.04+ machine).
# Installs: build tools, GNU time, Go, Rust, a Python venv with CAScan, the Go front-end, and the benchmark binary.
set -euo pipefail
cd "$(dirname "$0")/.."
sudo apt-get update
sudo apt-get install -y build-essential git curl time util-linux python3-venv python3-pip
GO_VER=1.27.0
if ! /usr/local/go/bin/go version 2>/dev/null | grep -q "go$GO_VER"; then
  curl -fsSL "https://go.dev/dl/go${GO_VER}.linux-amd64.tar.gz" -o /tmp/go.tgz
  sudo rm -rf /usr/local/go && sudo tar -C /usr/local -xzf /tmp/go.tgz
  grep -q /usr/local/go/bin ~/.bashrc || echo 'export PATH=$PATH:/usr/local/go/bin:$HOME/go/bin' >> ~/.bashrc
fi
export PATH=$PATH:/usr/local/go/bin:$HOME/.cargo/bin
# mirrors under /mnt may belong to another user id
git config --global --get-all safe.directory | grep -qx '\*' || git config --global --add safe.directory '*'
command -v cargo >/dev/null || curl -fsSL https://sh.rustup.rs | sh -s -- -y --profile minimal
export PATH=$PATH:$HOME/.cargo/bin
python3 -m venv .venv
. .venv/bin/activate
pip install -q --upgrade pip
pip install -q -e . tabulate
(cd frontends/gocg && go build -o gocg .)
(cd frontends/gobreak && go build -o gobreak .)
# build the benchmark and run it briefly: 9 schemes with a signing and a verification row each, plus the header
(cd bench/pqbench && cargo build --release --features bls 2>&1 | tail -40) || true
rows=$(bench/pqbench/target/release/pqbench 40 2>/dev/null | wc -l || true)
[ "${rows:-0}" -ge 19 ] && echo "benchmark ok ($rows rows)" || echo "BENCHMARK FAILED ($rows rows): send the compiler output above"
pip install -q pytest
python3 -m pytest -q tests 2>&1 | tail -3
python3 -m cascan --help | head -3
echo "setup done"
