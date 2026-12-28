#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 The Ordin Authors
#
# Starts confined helpers inside ordind.service's own sandbox (ORD-430): the
# test given runs as root under a copy of the shipped unit, as ordind would,
# so a setting that keeps a helper from confining itself fails the run.
#
# Usage: scripts/ci/unit-helpers.sh [--as-shipped] UNIT TEST HELPER [ARG...]
#
# UNIT is the shipped ordind.service, TEST the installed test program, and
# HELPER the installed ordin-helper, both somewhere nobody can run them; any
# ARG goes to the test. Only what makes the copy a test is changed: the
# program and its standard input, and no socket. The test also reads what
# its helpers wrote, which ordind never does, so its copy has
# CAP_DAC_READ_SEARCH besides, unless --as-shipped is given: then the
# capabilities are the unit's own, and the test is told so by
# ORDIN_TEST_UNIT_AS_SHIPPED (ORD-431). Everything is taken away again at
# the end.

set -euo pipefail

as_shipped=0
if [ "${1-}" = --as-shipped ]; then
    as_shipped=1
    shift
fi
if [ "$#" -lt 3 ]; then
    echo "usage: $0 [--as-shipped] UNIT TEST HELPER [ARG...]" >&2
    exit 2
fi
unit=$1
test=$2
helper=$3
shift 3

name=ordin-unit-test
copy=/run/systemd/system/$name.service

# Each line taken out of the copy must be there to take, once.
for line in '^Requires=ordind\.socket$' '^After=ordind\.socket$' '^Type=exec$' \
    '^ExecStart=' '^StandardInput=socket$'; do
    count=$(grep -c -E "$line" "$unit" || true)
    if [ "$count" != 1 ]; then
        echo "$unit has $count lines matching $line, not 1" >&2
        exit 1
    fi
done

trap 'sudo systemctl stop "$name.service" 2>/dev/null || true
    sudo systemctl reset-failed "$name.service" 2>/dev/null || true
    sudo rm -f "$copy"
    sudo systemctl daemon-reload' EXIT

args=""
for arg in "$@"; do
    args="$args $(printf '%q' "$arg")"
done

# The file's last section is [Service], so what is added lands there.
{
    grep -v -E '^(Requires=ordind\.socket|After=ordind\.socket|Type=exec|ExecStart=.*|StandardInput=socket)$' "$unit"
    cat <<EOF

# Added for the test.
Type=oneshot
ExecStart=$test$args
StandardInput=null
Environment=ORDIN_TEST_SANDBOX_REQUIRED=1 ORDIN_TEST_HELPER=$helper
TimeoutStartSec=20min
EOF
    if [ "$as_shipped" = 1 ]; then
        echo "Environment=ORDIN_TEST_UNIT_AS_SHIPPED=1"
    else
        echo "CapabilityBoundingSet=CAP_DAC_READ_SEARCH"
    fi
} | sudo tee "$copy" >/dev/null
sudo systemctl daemon-reload

# What the test said is found in the journal from a second before it
# started: once a oneshot service has ended, its invocation's ID is gone.
since="@$(($(date +%s) - 1))"
status=0
sudo systemctl start "$name.service" || status=$?
sudo journalctl --sync
said=$(sudo journalctl --no-pager -o cat -u "$name.service" --since "$since")
echo "$said"
if [ "$status" != 0 ]; then
    systemctl status --no-pager "$name.service" || true
    exit "$status"
fi
# A run that said nothing proves nothing: the tests must have run, and
# passed.
if ! grep -q '^test result: ok\.' <<<"$said"; then
    echo "the test's output, in the journal, doesn't say it passed" >&2
    exit 1
fi
