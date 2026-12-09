#!/usr/bin/env bash
#
# run-examples.sh — builds the library and runs the flow examples in the terminal.
#
# Each example is a program with main() in com.pqc.hybrid.examples that walks
# through one way of using the library, printing the objects produced/changed at
# each step (keys, byte[] signature, X.509 certificates, Catalyst extensions).
#
# Usage:
#   ./run-examples.sh              # list the available examples
#   ./run-examples.sh all          # run all of them, in sequence
#   ./run-examples.sh flow         # run the end-to-end walkthrough (recommended)
#   ./run-examples.sh sign         # run sign/verify
#   ./run-examples.sh <Class>      # run one specific class from examples/
#   ./run-examples.sh flow -v      # pass args to the example (-v = INFO logs)
#
set -euo pipefail

PROJECT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$PROJECT_DIR"

GREEN='\033[0;32m'; BLUE='\033[0;34m'; YELLOW='\033[1;33m'; RED='\033[0;31m'; NC='\033[0m'
PKG="com.pqc.hybrid.examples"
CP_FILE="target/cp.txt"

# Short aliases -> class (FQN without package)
declare -A ALIASES=(
  [flow]=LibraryFlowWalkthroughExample
  [cert]=GenerateCertificateExample
  [sign]=SignAndVerifyExample
  [algorithms]=AlgorithmExplorerExample
  [generation]=HybridCertificateGenerationExample
  [helper]=HybridCertificateHelper
)

# Order used by "all"
ORDER=(algorithms flow cert sign generation helper)

ensure_build() {
  if [[ ! -d target/classes/com/pqc/hybrid/examples ]]; then
    echo -e "${YELLOW}⏳ Compiling (target/classes missing)...${NC}"
    mvn -q compile
  fi
  if [[ ! -s "$CP_FILE" ]]; then
    echo -e "${YELLOW}⏳ Resolving runtime classpath...${NC}"
    mvn -q dependency:build-classpath -Dmdep.outputFile="$CP_FILE" -DincludeScope=runtime
  fi
}

resolve_class() {
  local key="$1"
  if [[ -n "${ALIASES[$key]:-}" ]]; then
    echo "${ALIASES[$key]}"
  else
    echo "$key"   # assume a literal class name
  fi
}

run_one() {
  local class; class="$(resolve_class "$1")"; shift || true
  echo -e "\n${BLUE}▶ Running ${PKG}.${class}${NC}"
  echo   "──────────────────────────────────────────────────────────────────"
  if java -cp "target/classes:$(cat "$CP_FILE")" "${PKG}.${class}" "$@"; then
    echo -e "${GREEN}✔ ${class} finished.${NC}"
  else
    echo -e "${RED}✗ ${class} failed (exit $?).${NC}"; return 1
  fi
}

list_examples() {
  echo -e "${BLUE}Available examples:${NC}"
  for a in "${ORDER[@]}"; do
    printf "  ${GREEN}%-12s${NC} -> %s\n" "$a" "${ALIASES[$a]}"
  done
  echo
  echo "Usage: ./run-examples.sh [all|<alias>|<Class>] [example args...]"
}

main() {
  if [[ $# -eq 0 ]]; then
    list_examples; exit 0
  fi
  ensure_build
  if [[ "$1" == "all" ]]; then
    for a in "${ORDER[@]}"; do run_one "$a"; done
  else
    run_one "$@"
  fi
}

main "$@"
