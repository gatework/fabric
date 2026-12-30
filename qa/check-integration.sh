#!/bin/sh
# Validate sibling APIs without changing the release graph or the user's workspace.
set -eu
go=${GO:-go}
root=$(pwd -P)
tmp=$(mktemp -d "${TMPDIR:-/tmp}/fabric-integration.XXXXXXXX")
trap 'rm -rf "$tmp"' EXIT
trap 'exit 1' HUP INT TERM
tmp=$(cd "$tmp" && pwd -P)
# A local standards checkout is a tool dependency, not a second module
# under audit. Build its tools before selecting the one-module workspace.
if [ -n "${STANDARDS_DIR:-}" ]; then
    if [ -z "${STDSYNC:-}" ]; then
        GOWORK=off "$go" -C "$STANDARDS_DIR" build -o "$tmp/stdsync" ./cmd/stdsync
        export STDSYNC="$tmp/stdsync"
    fi
    if [ -z "${ARCHCHECK:-}" ]; then
        GOWORK=off "$go" -C "$STANDARDS_DIR" build -o "$tmp/archcheck" ./cmd/archcheck
        export ARCHCHECK="$tmp/archcheck"
    fi
fi
export GOWORK="$tmp/go.work"
unset FABRIC_CORPUS FABRIC_SYNTH_OUT
# archcheck expects "go list -m" to identify just the module being audited.
"$go" work init "$root"
"$go" work edit "-replace=github.com/gatework/netops/v2=$root/../netops"
for module in expect net-connector netparse; do
    "$go" work edit "-replace=github.com/gatework/$module=$root/../$module"
done
"$go" list -m -f '{{.Path}} {{.Dir}}' github.com/gatework/fabric \
    github.com/gatework/netops/v2 github.com/gatework/net-connector github.com/gatework/expect github.com/gatework/netparse
# Tidy always checks the standalone graph and belongs to make check.
"${MAKE:-make}" --no-print-directory GOWORK="$GOWORK" standard fmt vet lint arch test vuln fuzz
