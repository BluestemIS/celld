# Configuration

[`examples/`](../examples/) has a file for every role, and a test keeps them in step with the code. This page explains what the examples do not.

## Authority

Every service has `authority: {mode: ...}`. It is read once, at the start.

| Mode | |
|---|---|
| `disabled` | The service does nothing |
| `observe` | Watches and reports. The default |
| `shadow` | Also logs what it would have done |
| `enforce` | Acts |

A node that enforces without an executor that enforces changes nothing, and the other way round.

## Protected units and files

The executor always refuses:

- units that start with `rhizod`, `sshd`, `ssh.`, `firewalld`, `nftables`, `iptables`, `systemd-`, `incus` or `step-ca`
- files of rhizod, SSH, PAM, sudo, accounts, `/etc/pf.conf`, `/etc/rc.conf`, everything in `/root`, `.ssh` and `.ansible`, and Ansible vault files

Add your own with `deny_units` (prefixes) and `deny_paths` (absolute paths) in `execd.yaml`: other watchdogs, backup agents, whatever must never be restarted by a program. They win over `allow_units` and `allow_files`.

## Package scan

`self_care.scan_file` is a file in the Prometheus text format. rhizod does not write it: run a job of your own, for example every hour and after each update. An incomplete file counts as "unknown" and never as "nothing to do".

| Metric | Value |
|---|---|
| `patch_scan_timestamp_seconds` | when the scan ran. Required |
| `patch_scan_started_timestamp_seconds` | when the scan began. With it, a scan that began before the packages were installed is not taken for one from after. Recommended |
| `patch_scan_success` | 1 if the list is complete |
| `patch_collector_success{collector="metadata"}` | 0 if the repositories could not be asked |
| `patch_updates_pending` | number of updates, held ones included. Required |
| `patch_updates_held` | of these, excluded on purpose. Required |
| `patch_package_update_available{package,current,available,security,held}` | one line per update. The number of lines must match the two counts |
| `patch_reboot_required` | 1 if the host needs a restart |
| `patch_boot_time_seconds` | when the host started |
| `patch_last_package_change_timestamp_seconds` | when a package last changed |
| `patch_scan_info{role="container"}` | 1, in a container |

## Updates that go wrong

If an own update leaves the host unwell, its result is `unhealthy` and the other hosts of the `group` wait. That ends with a later good update, after 30 minutes in which the host is well and nothing of the update is left to install, after 7 days, or when a person says so on that host:

```bash
sudo rhizod care -c /etc/rhizod/rhizod.yaml -settled "what you did"
```

After a restart that went wrong, a hypervisor (`-c /etc/rhizod/warden.yaml`) does nothing by itself until somebody has done this. Packages that the installer leaves out, for example because of a version lock, make the result `failed`. They are reported, but nothing is rolled back and nobody waits.

## Restarts and slow services

After a restart the node waits until the unit answers, 30 seconds at most. Set `start_limit_sec` (up to 90) for a unit that needs longer. If systemd cannot tell the state of a unit, the node restarts nothing. After three such looks in a row it reports the unit as unhealthy.

## Hypervisors

`own_update` in `warden.yaml` lets a hypervisor care for itself. It also needs an executor on the hypervisor with `self_update.hypervisor`, and `self_care` with a `group` of at least two hypervisors.

```yaml
# warden.yaml
self_care:
  scan_file: /var/lib/node_exporter/patch_status.prom
  state_file: /var/lib/rhizod/care.json
  window_start: "05:00"
  window_end: "06:00"
  group: [hv1, hv2]
  restart_days: [sunday]
own_update:
  mode: plan # then packages, then restart
  executor_socket: /run/rhizod/exec.sock
  list_file: /var/lib/rhizod/restart-guests.json
```

The executor of the hypervisor asks everything again before it restarts the host:

```yaml
# execd.yaml on the hypervisor
self_update:
  window_start: "05:00"
  window_end: "06:00"
  restart: true
  scan_file: /var/lib/node_exporter/patch_status.prom
  group: [hv1, hv2]
  restart_days: [sunday]
  hypervisor:
    list_file: /var/lib/rhizod/restart-guests.json
    recovery_dir: /var/lib/rhizod/fence
    replica_prefix: backup-
```

If a job copies the guests, name its unit as `backup_unit`, both in `warden.yaml` and in `self_update.hypervisor`. Nothing is snapshotted, rolled back or restarted while it runs. A unit that is named and does not exist stops the updates.

Hypervisors must be Debian (`dpkg`) with ZFS storage.

## Models

`ai.yaml` and `reviewer.yaml` take any server with the OpenAI chat completions API. The local one is asked first. The fallback needs `OPENROUTER_API_KEY` in the environment of the service. In `reviewer.yaml` the local server is called `fallback_base_url` and the cloud model `primary_model`, although the local one goes first.

`harness: rhizod` runs a session in rhizod itself. `harness: pi` starts the Pi coding agent, with an extension that asks `rhizod guard` before each tool call.

The cloud model gets at most `max_cloud_per_day` questions in 24 hours (default 20, negative for none). After that the reviewer rejects what the local model does not answer.

## Reviewed changes

A node names the hash of each file as it is on the host. The Steward refuses a proposal if the file in the repository is different, so commit the current content first. It also refuses new and deleted files, files that are not text, and files with secrets. Those changes need a person.

The reviewer works out the result of the diff by itself and signs that, together with the way back to the old content. These signatures count for 90 days, but an executor never goes back to an older one. A file that a person has changed in the repository has no signature of the reviewer: with `require_peer_approval` the host refuses it, so put it on the host by hand.

The Steward sends at most 10 proposals of a host per hour and 30 per day to review (`max_proposals_per_hour`, `max_proposals_per_day`).

**Release them together.** Nodes, the Steward, the reviewer and the executors must have the same release for this. Older ones do not send the hashes, and their proposals are refused.

## Guard for other agents

`rhizod guard` is a pre-tool hook for AI agents outside of rhizod. It reads `{"tool_name", "tool_input", "cwd"}` and prints `{"decision": "block", "reason": ...}` if it refuses.

```bash
rhizod guard --repo /srv/infra --protect hosts/edge/ --protect site.yml
```

`--repo` is required, and writes outside of it (and `/tmp`) are refused. Built in are only `.git`, CI workflows and Ansible vault files. **Name the critical paths of your repository with `--protect`**, such as those for SSH, DNS and the firewall. The Steward has `protected_paths` for the same purpose. `--mode chat` refuses all writes. The guard is a safety net and no sandbox.

## Dashboard

The console shows the brokers, all hosts and what they watch. Each incident has a timeline, with the diff and the review if a file was changed.

![The console of the dashboard: brokers, health of the nodes, topology, and a table with each host](images/dashboard.png)

![One incident in the dashboard: the timeline from the first symptom to the reviewed change and the recovery](images/dashboard-incident.png)

*Example data. The hosts and the incident are made up.*

Settings come from a file (`-c`) or from the environment: `RHIZODASH_LISTEN`, `RHIZODASH_NATS_URL`, `_NATS_CERT`, `_NATS_KEY`, `_NATS_CA`, `RHIZODASH_PROM_URL`, `RHIZODASH_QDRANT_URL`, `RHIZODASH_QDRANT_COLLECTION`, `RHIZODASH_QDRANT_KEY` (the key itself) or `RHIZODASH_QDRANT_KEY_FILE`, `RHIZODASH_OPIK_UI_URL`, `RHIZODASH_GRAFANA_URL`, `RHIZODASH_BROKERS`, `RHIZODASH_HYPERVISORS`, `RHIZODASH_ALLOW_FROM`. A service without a URL is left out. The [Dockerfile](../Dockerfile) builds an image that runs it.

`allow_from` lists the addresses and networks that may see the page, usually only that of your proxy. Everybody else gets 403, except for `/healthz`. It looks at the address of the connection and ignores `X-Forwarded-For`. Without it, everybody who reaches the port can read the page.

## Firewall sensor

`rhizod perimeter` has been tested and runs on FreeBSD 15.1 (amd64). It only reads and reports. Build it with `make build-freebsd` and run it as a user of its own, for example `_rhizod`, with `daemon(8)` in an rc.d script.

`pfctl` needs root even for reading. To run the sensor as another user, let root write its output every minute:

```sh
#!/bin/sh
set -eu
umask 077
file=/var/run/rhizod-pf-status
new=$(mktemp "$file.XXXXXX")
trap 'rm -f "$new"' EXIT
/sbin/pfctl -s info 2>/dev/null | /usr/bin/grep -E '^Status:|current entries' > "$new"
chown root:_rhizod "$new"
chmod 0640 "$new"
mv -f "$new" "$file"
```

The sensor reports "unknown" once the file is three minutes old.

## Optional services

- `opik: {url, project, ca_file}` sends traces of incidents to [Opik](https://github.com/comet-ml/opik).
- `memory` keeps what helped in earlier incidents in [Qdrant](https://qdrant.tech). It only gives hints to a session and never permits anything. With `qdrant_key_file`, rhizod sends the API key in that file; it reads the file for each request.

## Curated knowledge base (`rhizod kb`)

Curated entries live as Markdown files with YAML frontmatter under `kb/<unit-or-topic>/<slug>.md` (see [examples/kb/demo-db.service/example-stale-lock.md](../examples/kb/demo-db.service/example-stale-lock.md)). Keep `kb/` in `protected_paths` on the Steward so automated agents cannot mark drafts `status: verified`.

```bash
rhizod kb validate -dir kb [-c /etc/rhizod/steward.yaml]          # fail-closed YAML, duplicate ID, secret/canary check
rhizod kb new -dir kb -unit demo-db.service -title "My manual fix"
rhizod kb promote -c /etc/rhizod/steward.yaml -dir kb -id <antibody-id>
rhizod kb sync -c /etc/rhizod/steward.yaml -dir kb               # incremental upsert + prune (requires enforce)
rhizod kb reindex -c /etc/rhizod/steward.yaml -dir kb            # full re-embed from Git (requires enforce)
rhizod kb revoke -c /etc/rhizod/steward.yaml -id <id> -reason "outdated"
rhizod kb search -c /etc/rhizod/steward.yaml "lock file already exists"
```

Example Git `post-merge` hook on the management/Steward host:

```sh
#!/bin/sh
set -eu
rhizod kb sync -c /etc/rhizod/steward.yaml -dir /var/lib/rhizod/steward/repo/kb
```

Ambassador can optionally attach read-only hints from `curated`/`verified` entries to human-attention alerts (`escalated`, `relapsed`, `rolled_back`, `undone`) when `kb_recall_enabled: true`, `qdrant_url`, and `embed_url` are configured. It always fails open with a 2-second timeout.
