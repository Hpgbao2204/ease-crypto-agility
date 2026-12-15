#!/usr/bin/env bash
# Full pipeline (RQ1-RQ4). Run from WSL:  bash scripts/run_all.sh
# Optional:  STAGES="analyze mine" bash scripts/run_all.sh     (subset of: fetch subjects analyze mine bench blocks pre pq tests sample report)
#            CLIENTS="cometbft reth" bash scripts/run_all.sh   (subset of clients for analyze/mine)
#            STAGES=labels bash scripts/run_all.sh          (after labelling: evaluate, pq, tests, report)
#            GITHUB_TOKEN=...                                  (raises GitHub API limits for `subjects`)
# Never stops on a failed step: every step is timed, its peak memory recorded, and its status written to out/.
set -uo pipefail
cd "$(dirname "$0")/.."
ROOT=$(pwd)
export PATH="$PATH:/usr/local/go/bin:$HOME/go/bin:$HOME/.cargo/bin"
export GOFLAGS="-mod=mod -buildvcs=false" GOWORK=off
[ -d .venv ] && . .venv/bin/activate
# GitHub token: first line of Code/.env as GITHUB_TOKEN=... (ignored by git; the value is never printed)
if [ -z "${GITHUB_TOKEN:-}" ] && [ -f .env ]; then
  GITHUB_TOKEN=$(sed -n 's/^[[:space:]]*GITHUB_TOKEN=//p' .env | head -1 | tr -d '\r"'"'"' ')
  export GITHUB_TOKEN
fi
STAGES=${STAGES:-"fetch subjects analyze mine bench blocks pre pq tests sample report"}
[ "$STAGES" = labels ] && STAGES="evaluate pq tests report"
CLIENTS=${CLIENTS:-$(python3 -c "import yaml;print(' '.join(c['id'] for c in yaml.safe_load(open('config/clients.yaml'))['clients']))")}
mkdir -p out/logs out/bench
STAMP=$(date +%Y%m%d-%H%M%S)
LOG=out/logs/run-$STAMP.log
TIMING=out/logs/timing.tsv
[ -f "$TIMING" ] || printf "step\texit\twall_s\tpeak_rss_gb\n" > "$TIMING"
exec > >(tee -a "$LOG") 2>&1

step() {  # step <name> <command...>
  local name=$1; shift
  local tf; tf=$(mktemp)
  echo "=== $(date '+%F %T') START $name"
  local t0=$(date +%s)
  /usr/bin/time -v -o "$tf" "$@"
  local rc=$?
  local wall=$(( $(date +%s) - t0 ))
  local rss=$(awk -F: '/Maximum resident set size/ {printf "%.2f", $2/1048576}' "$tf")
  printf "%s\t%s\t%s\t%s\n" "$name" "$rc" "$wall" "${rss:-NA}" >> "$TIMING"
  echo "=== $(date '+%F %T') END $name exit=$rc wall=${wall}s peak_rss=${rss:-NA}GB"
  rm -f "$tf"
}
has() { [[ " $STAGES " == *" $1 "* ]]; }

echo "CAScan run $STAMP on $(hostname): $(nproc) threads, $(free -g | awk '/Mem/{print $2}') GB RAM"
echo "GitHub token: $([ -n "${GITHUB_TOKEN:-}" ] && echo loaded || echo none)"
command -v gcc >/dev/null || echo "WARNING: gcc missing, Go clients with cgo cryptography (prysm, fabric) will be incomplete"
echo "stages: $STAGES"; echo "clients: $CLIENTS"

has fetch    && step fetch python3 -m cascan fetch -j 3
has subjects && step subjects python3 -m cascan subjects
if has analyze; then
  for c in $CLIENTS; do step "analyze:$c" python3 -m cascan analyze "$c" --cgo; done
fi
if has mine; then
  for c in $CLIENTS; do step "mine:$c" python3 -m cascan mine "$c"; done
fi
if has bench; then
  step bench:build bash -c "cd bench/pqbench && cargo build --release --features bls 2>&1 | tail -40"
  if [ -x bench/pqbench/target/release/pqbench ]; then
    step bench:run bash -c "taskset -c 2 bench/pqbench/target/release/pqbench 10000 > out/bench/results.csv"
  fi
fi
has blocks   && step blocks python3 -m cascan blocks
has pre      && step pre-event python3 -m cascan pre-event --cgo
has evaluate && step evaluate python3 -m cascan evaluate
has pq       && step pq python3 -m cascan pq
has tests    && step tests python3 -m cascan tests
has sample   && step sample python3 -m cascan sample
has report   && step report python3 -m cascan report
echo "Done. Send back: out/REPORT.md and $LOG"
