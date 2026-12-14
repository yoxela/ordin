#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# SPDX-FileCopyrightText: 2026 The Ordin Authors
#
# Installs packages from Ubuntu's archive on a GitHub-hosted runner.
#
# Usage: scripts/ci/apt-install.sh <package>...
#
# The runner image also lists Microsoft's package repository, which Ordin
# never uses. When it fails, as it did on 2026-12-14 with 403 Forbidden,
# `apt-get update` fails, and the job with it. So each apt source file that
# names it is removed first. No other source is changed, and apt checks
# what it installs from those left as it always does.

set -euo pipefail

if [ $# -eq 0 ]; then
    echo "usage: $0 <package>..." >&2
    exit 2
fi

shopt -s nullglob
for source in /etc/apt/sources.list.d/*.list /etc/apt/sources.list.d/*.sources; do
    if grep -q 'packages\.microsoft\.com' "$source"; then
        echo "removing $source: Ordin uses nothing from packages.microsoft.com"
        sudo rm -f -- "$source"
    fi
done

sudo apt-get update -q
sudo apt-get install -y -q --no-install-recommends "$@"
