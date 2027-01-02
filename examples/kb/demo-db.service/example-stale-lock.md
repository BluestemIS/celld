---
id: kb-demo-db-stale-lock
schema_version: 2
title: "demo-db fails to start after unclean shutdown due to stale lockfile"
status: verified
units:
  - demo-db.service
hosts: []
verdict: CHANGE
managed_files:
  - /etc/demo/db.conf
symptoms:
  - "fatal: lock file already exists"
  - "Main process exited, code=exited, status=1/FAILURE"
tags:
  - storage
  - crash-recovery
created_at: 2027-01-02T03:00:00Z
updated_at: 2027-01-02T03:15:00Z
---

## Problem & Symptoms
`demo-db.service` enters `failed` state immediately after host crash or power loss.
`journalctl -u demo-db.service` shows `fatal: lock file already exists`.

## Root Cause
`recover_stale_lock = false` in `/etc/demo/db.conf` prevents startup when an old PID file remains.

## Fix
Set `recover_stale_lock = true` in `/etc/demo/db.conf` (or remove the stale lock manually if Tier-3).

## Verification
Restart `demo-db.service` and verify `GET http://127.0.0.1:18123/healthz` returns HTTP 200 for at least 15 minutes.
