# Architecture

## Idea

A central controller that repairs hosts needs root on all of them, and nothing is repaired while it is down. rhizod turns this around, loosely after nodes along a rhizome — a root network with no central stem: **the decision and the action happen on the host itself.** The mesh only answers these questions: is anybody else working on this, is the cause somewhere else, may anybody act at all?

One exception: a broken guest cannot put itself back to a snapshot, so its hypervisor does that.

![A node, an executor and an optional AI session on each Linux host, a Warden and an executor on the hypervisor, and a mesh in the middle that only coordinates. Below it the Steward, the reviewer, the Ambassador, a read-only FreeBSD sensor and the operator. Beside the mesh: memory, language model, traces and metrics](images/overview.svg)

## One incident

![What happens when a service fails: notice, look around, six checks, restart. If that does not help: suggest, check, review, apply, and take it back if it is no better. What has helped goes to the memory](images/incident.svg)

1. **Notice.** The node looks at its units every few seconds: systemd state and, if you set one, an HTTP probe.
2. **Look around.** It sends a symptom and checks for an *inhibition*: a note from another host that it has the same trouble at the root. If a dependency is down, the node waits.
3. **Tier 1, restart.** The node asks the executor for a restart. Then it checks that the unit is well, and stays well.
4. **Tier 2, diagnose.** If that did not help, a language model may look at redacted copies of the evidence. It answers with a verdict (`RESTART`, `CHANGE`, `NO ACTION`, `NEEDS HUMAN`) and perhaps with a changed copy of a managed file.
5. **Review.** A change becomes a signed proposal. The Steward checks scope and signature, that the patch applies, and that the host has the same file as the repository. A reviewer on *another hypervisor* judges it, works out the result by itself and signs that.
6. **Apply.** The Steward commits the change to its local Git repository. The host fetches the approved file, and its executor checks the signatures before it writes. If the service does not recover, the node has the change taken back.
7. **Tier 3** is what no automation may touch: SSH, firewalls, credentials, rhizod itself. It always needs a person.

## Before every change

All of these must agree, right before the change and not only when it is planned:

| Check | Refuses if |
|---|---|
| Authority | the service is not in `enforce` mode. It is fixed for the life of the process |
| Pause switch | the host or the mesh is paused, a record is missing, invalid or older than one seen before, or the brokers have no majority |
| Allow list | the unit or file is not listed, or is on the built-in or configured deny list |
| Budget | the cooldown or the limit per hour or day is reached, or the file with the count is damaged |
| Lease | somebody else works on the same host or guest |
| Journal | the start of the change cannot be recorded on disk and in the mesh |

After a crash the next process finds the unfinished journal entry. It looks at what really happened, records it, and does not repeat the change.

## Pause switch

Two signed records: a *stop* record lists what is paused, a *release* record clears it. The stop key needs no passphrase, because stopping must be easy. The release key does. A release clears only the stops that you were shown. Each host remembers the highest numbers it has seen, so old records from a restored broker cannot release the mesh.

## Snapshots and rollback

A guest asks the Warden of its hypervisor for a snapshot before it changes itself, and reports afterwards that it is well. Only guests in `rollback_allowlist` are ever rolled back, because they lose what they wrote since the snapshot. Do not list databases. Guests that hold a broker are refused.

| Situation at the hypervisor | What the Warden does |
|---|---|
| The guest reports that it is well, in time | Waits for its next heartbeat (and any configured `recovery_probes` HTTP check from the hypervisor) to confirm, then closes the recovery |
| No good report until the deadline | Stops the guest, restores the snapshot, starts it, and waits for its heartbeat (and any `recovery_probes` check) |
| Paused, no majority, or a backup is running | Waits, up to `restore_grace_sec` |
| It crashed during a rollback | Compares the real state with the recovery on disk and goes on from there |
| Nobody can tell what is right | Freezes the recovery. `rhizod recovery` shows it, and a person closes it |

## Updates

![How a host updates itself at night: plan, ask the group, snapshot, install, check, restart if needed, report, confirm. If it goes wrong, the Warden rolls back, and if nobody can tell, a person decides](images/update.svg)

The node reads a [package scan](configuration.md#package-scan) and plans. With `self_care.act` it installs the updates in the window, but only if the host is well, no peer of its `group` is down or busy, and nobody has paused the mesh. Afterwards it checks units and apps again. The executor starts `rhizod-update.service`, a unit that you write, so no caller can choose the command.

A hypervisor goes step by step: `plan`, `packages`, `restart`. It restarts only on its days, only if its guests come back by themselves, and only if the brokers keep their majority without it.

## Security model

**Identities.** Each role on each host has its own certificate, `<role>.<host>.<domain>`, and its own NATS account. Subject permissions in one shared account would not be enough: a client can choose the reply subject and so have the *server* write where the client may not. Replies stay in the account of the caller. `rhizod acl` renders the accounts; do not write them by hand.

**Messages** that ask for something are signed (Ed25519) for one sender, role, type, subject and time, and are accepted once. The clocks of the hosts may differ by 10 seconds.

**Privileges.** The node, the AI service, the reviewer, the Steward and the Ambassador need no root. The executor takes typed requests over a Unix socket, checks the caller with the kernel, and runs no shell. The Warden runs as root, because the Incus socket gives that anyway.

**Language models** are treated as hostile input. A session has no credentials, only a token for a local proxy that holds the key of the provider and allows chat completions with one model. It works on copies. Text is redacted before it leaves the host. You can add markers that block a message completely (`redact: {markers: [...]}` in any config). The reviewer gets its facts from its own settings and none of the words of the proposer.

**What rhizod does not protect against**

- Root on a host can do everything that this host may do. Root on a broker can hide messages from others.
- Somebody with the stop key can stop the mesh. That is on purpose.
- Root on the machine where you type the release passphrase can record it.
- The redaction knows patterns. It cannot find every secret. If logs must not leave your site, use only a local model.
- Two reviewers on one physical machine are not independent. The `hypervisor` in `trusted_keys.yaml` must be the truth.
- The dashboard has no login. It is read-only, but it shows host names and incidents. Let only your proxy reach it (`allow_from`).
- The routes between brokers accept every certificate of your CA. Use a CA of its own for the mesh, and let only brokers reach port 6222.

## Two-layer knowledge base & episodic memory

`rhizod` treats memory as advisory-only context (never execution authority):

1. **Episodic memory (Qdrant `rhizod_antibodies`):** `rhizod serve` automatically stores T2 outcomes (`provisional`, `verified`, `relapsed`, `failed_attempt`) with normalized, redacted log-derived error signatures, structured root causes, verdicts, and pre-convergence diffs. Pending durability watches persist in `durability.json` across node restarts.
2. **Curated knowledge base (Git-backed `kb/*.md`):** Human-reviewed Markdown entries with strict YAML frontmatter are the durable source of truth. Fleet nodes never hold Git write access; on the Steward/management host, `rhizod kb sync` incrementally embeds and upserts `verified` entries into Qdrant (using deterministic UUIDv5 point IDs from `kb_path`) and prunes deleted, `draft`, `deprecated`, or `revoked` entries. Qdrant can be rebuilt at any time with `rhizod kb reindex`.

Recall runs strictly inside `rhizod serve` before invoking `rhizod ai` over its Unix socket, applying 3-way quarantine/disposition filtering (curated/verified remedies boosted, revoked/deprecated/draft/future-schema records dropped, failed/relapsed attempts separated into anti-memory warnings). See [docs/kb-and-memory-plan.md](kb-and-memory-plan.md) for the full design.
