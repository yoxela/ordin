#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 The Ordin Authors
#
# Lets the sandbox's tests (ORD-420) run on a GitHub-hosted runner, and
# makes them required there.
#
# Usage: scripts/ci/sandbox.sh
#
# Ordin's helpers confine themselves in user namespaces of their own, as an
# unprivileged user, which Yoxela allows. Ubuntu can hand such a namespace
# no capabilities through AppArmor, when
# kernel.apparmor_restrict_unprivileged_userns is 1, and then nothing can
# be mounted in it. Where the runner has that setting, it is turned off for
# this run; where it hasn't, nothing is changed. Then
# ORDIN_TEST_SANDBOX_REQUIRED is set for the job's later steps, so that a
# runner that can't confine fails the tests instead of skipping them.

set -euo pipefail

setting=/proc/sys/kernel/apparmor_restrict_unprivileged_userns
if [ -e "$setting" ]; then
    echo "kernel.apparmor_restrict_unprivileged_userns was $(cat "$setting")"
    sudo sysctl -q -w kernel.apparmor_restrict_unprivileged_userns=0
fi
uname -r
echo "ORDIN_TEST_SANDBOX_REQUIRED=1" >> "$GITHUB_ENV"
