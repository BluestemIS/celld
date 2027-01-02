# rhizod

**Self-healing for a small fleet of Linux hosts, without a central controller.**

Named after a rhizome — a root network with no central stem — each host runs a small daemon, its *node*. The node watches the services of its host, restarts them within strict limits, and can install the host's updates. The hosts talk over an mTLS message bus (embedded [NATS JetStream](https://nats.io)). The bus only coordinates: who may act now, who should wait, and whether everything is paused. No machine has root on the others.

> **Status: experimental.** rhizod was built for one small fleet. The configuration may change between versions. Every role starts in `observe` mode and changes nothing until you say so. Read [the security model](docs/architecture.md#security-model) before you change that.

![A node, an executor and an optional AI session on each Linux host, a Warden and an executor on the hypervisor, and a mesh in the middle that only coordinates. Below it the Steward, the reviewer, the Ambassador, a read-only FreeBSD sensor and the operator. Beside the mesh: memory, language model, traces and metrics](docs/images/overview.svg)

## What it does

- **Restarts what is broken**, with cooldowns and hourly limits that survive crashes and reboots.
- **Stands down when the cause is elsewhere.** If a database fails, the hosts that depend on it wait and do not restart their own services.
- **Fails closed.** Without a majority of the brokers, or without a valid pause switch, nobody changes anything.
- **Installs updates by itself** in a maintenance window, one host of a group at a time. With [Incus](https://linuxcontainers.org/incus/), guests get a snapshot first and go back to it if the update goes wrong.
- **Can ask a language model** when a restart does not help. The model sees redacted copies in a session without credentials, and can only suggest. A change of a file needs a second, independent review and two signatures.
- **Reports** through Prometheus metrics, a read-only dashboard, and one message per incident to [ntfy](https://ntfy.sh).

## Dashboard

![The console of the dashboard: brokers, health of the nodes, topology, and a table with each host](docs/images/dashboard.png)

![The Memory tab of the dashboard: curated KB entries, episodic records, filter pills, root causes, verdicts, and revoked entries](docs/images/dashboard-memory.png)

![What a host learns about itself: discovery, baselines and runway forecasts, each with what it reads, learns, tells and may change](docs/images/learning.svg)

*Example data. The hosts and the incident are made up.* [More about the dashboard](docs/configuration.md#dashboard)

## Platforms

| System | Runs there | Tested |
|---|---|---|
| Linux with systemd | every role | in daily use |
| FreeBSD | `perimeter`, the read-only sensor | in daily use on FreeBSD 15.1, amd64, as a user without privileges |

The other roles compile for FreeBSD but have not been run there. The node and the executor work through systemd, so rhizod does not restart services or install updates on FreeBSD.

## Try it

You need Go 1.24 or later, OpenSSL and a Linux machine with systemd. The demo needs no root, observes one unit and changes nothing.

```bash
make build
examples/demo/run.sh dbus.service
```

It prints the commands to look at the mesh, release it, watch it and pause it.

## Commands

One program has all roles. `rhizod <command> -c <config>`:

| Service | Runs on | What it does |
|---|---|---|
| `broker` | 1 or 3 hosts | The message bus. SIGHUP reloads identities and permissions |
| `serve` | every host | The node: watches units, decides, asks the executor |
| `execd` | every host | The executor: the only service that restarts units and writes files |
| `ai` | hosts with AI sessions | Runs the sessions, under a user of its own |
| `warden` | Incus hypervisors | Snapshots, rollback, app containers, updates of the hypervisor |
| `steward` | one host | Collects reviews and commits approved changes to a Git repository |
| `reviewer` | a second hypervisor | Judges changes that other hosts propose. It has no tools |
| `ambassador` | one host | Turns the events of an incident into one message |
| `perimeter` | a FreeBSD firewall | Read-only sensor for PF, services, interfaces and DNS |
| `dashboard` | anywhere | Read-only web page |

| Operator command | |
|---|---|
| `status`, `watch` | Hosts, pause and quorum; live events |
| `pause`, `unpause` | Stop the mesh or one host (`-host`); release it, with a passphrase |
| `control keygen`, `control init` | Create the pause switch |
| `care` | What this host would do about its updates |
| `recovery` | Open rollbacks on a hypervisor, and how to close a frozen one |
| `acl` | Broker accounts from the list of identities |
| `keygen` | A signing key |
| `propose`, `converge`, `snapshot-req`, `recall` | Do one step by hand |
| `kb` | Curated Git-backed knowledge base (`validate`, `new`, `promote`, `sync`, `reindex`, `revoke`, `search`, `gc`, `audit`, `candidates`) |
| `guard` | Checks the tool calls of an AI agent, as a pre-tool hook (JSON on stdin) |

## Documentation

- [Architecture and security model](docs/architecture.md)
- [Setup](docs/setup.md): from observing to acting
- [Configuration](docs/configuration.md), with [examples](examples/) for every role and [systemd units](examples/systemd/)

## Development

```bash
make test     # starts real brokers on loopback; takes several minutes
make build    # Linux and FreeBSD, amd64
```

Some tests need a real Incus or a real model and are skipped unless you set `RHIZOD_TEST_*` variables. Tests with timing can fail on a busy machine; run such a test alone before you look for a bug.

## License

Copyright 2026 Jon Trembley. Licensed under the [Apache License, Version 2.0](LICENSE).
