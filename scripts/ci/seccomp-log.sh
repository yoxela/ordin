#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 The Ordin Authors
#
# Says which system calls the helpers' seccomp filters (ORD-420) killed a
# process for, from the kernel's own records, after a test step failed.
#
# Usage: scripts/ci/seccomp-log.sh
#
# A helper killed by its filter ends with SIGSYS, and its parent learns no
# more than that. The kernel logs each such kill as an audit record of type
# 1326, with the call's number and the architecture, even without auditd;
# reading the kernel's log needs root on the runners.

set -euo pipefail

echo "machine: $(uname -m), kernel $(uname -r)"
if ! sudo dmesg 2>/dev/null | grep -E 'type=1326|seccomp'; then
    echo "the kernel logged no process killed by a seccomp filter"
fi
