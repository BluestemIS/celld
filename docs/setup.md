# Setup

Go one step at a time and let each run for a few days. Everything below assumes the [examples](../examples/), copied to `/etc/rhizod` and changed to your names.

## 1. Plan

- **Brokers:** one is enough to observe. Use three, on machines that do not fail together, before anything acts. With two brokers, one failure stops all changes.
- **Names:** a host has one short name in all files: lower case letters, digits, `-` and `_`.
- **Time:** all hosts need NTP.
- **Certificates:** any private CA works, for example [step-ca](https://smallstep.com/docs/step-ca/). rhizod does not issue or renew certificates. Services read them at the start, so restart a service after a renewal, and never all brokers at once.

## 2. Identities and brokers

1. List every role of every host in `identities.yaml`.
2. Issue one certificate per entry, with the single DNS name `<role>.<host>.<domain>` and the usages *server auth* and *client auth*. Each broker gets one with its host name.
3. Render the accounts: `rhizod acl -c identities.yaml > accounts.conf`. Copy the file to all brokers, next to `nats.conf`.
4. Create the users and start the brokers:

```bash
useradd -r -s /usr/sbin/nologin rhizod-broker
install -m 0755 rhizod /usr/local/bin/rhizod
install -m 0644 rhizod-broker.service /etc/systemd/system/
systemctl enable --now rhizod-broker
```

Run a single broker with `--replicas 1` and without the `cluster` block.

## 3. Pause switch

On the host of the operator:

```bash
rhizod control keygen          # asks for a passphrase, writes to /etc/rhizod/keys
rhizod control init            # leaves the mesh paused
rhizod unpause "first start"
```

Copy `control_keys.yaml` (public keys) to `/etc/rhizod` on every host. Keep `release.key` and `stop.key` where they are, and a copy of `release.key` offline.

After you restore the data of a broker, the hosts say that the records are older than what they have seen, and stay paused. Run `init` and `unpause` again.

## 4. Nodes that observe

On each host, with `authority: {mode: observe}`:

```bash
for u in rhizod rhizod-ai; do useradd -r -s /usr/sbin/nologin "$u"; done
systemctl enable --now rhizod
rhizod status -c /etc/rhizod/client.yaml     # on the host of the operator
```

Keys must be readable only for the user of their service. Link the `metrics_file` of each service into the textfile directory of node_exporter. Alert at least on these:

| Metric | Alert if |
|---|---|
| `rhizod_up` | it is missing or its file is old |
| `rhizod_nats_connected`, `rhizod_control_usable` | 0 |
| `rhizod_safe_island` | 1 for some minutes |
| `rhizod_authority_mode{mode="enforce"}` | 1 on a host where you did not intend it |

## 5. Let one host act

Choose a host that you can lose. Start the executor and set `mode: enforce` in **both** `execd.yaml` and `rhizod.yaml`:

```bash
id -u rhizod     # goes into allowed_uids of execd.yaml
systemctl enable --now rhizod-execd && systemctl restart rhizod
```

List only the units that may be restarted in `allow_units`, and mark all others with `observe: true` in the node. Then stop a listed unit by hand and watch: `rhizod watch`. Try `rhizod pause` too, and check that nothing is repaired while the host is paused.

## 6. Updates

1. Provide the [package scan](configuration.md#package-scan) and let the node plan for some nights. `rhizod care` shows the plan and how it differed from what was really installed.
2. Install one of the `rhizod-update.service` examples. Decide there which packages to leave out, such as kernels.
3. Set `self_care.act` in the node and `self_update` in the executor, with the same window.
4. For a rollback on Incus, start a Warden, add the guest to `rollback_allowlist`, and set `self_care.snapshot` and the `undo` keys in the node.

## 7. Reviewed changes

You need a Steward, a reviewer on another hypervisor, and a signing key for each of them and for each node (`rhizod keygen`). `trusted_keys.yaml` has the public keys and is the same everywhere.

```bash
git init /var/lib/rhizod/steward/repo      # as the user of the Steward, with a first commit
# hosts/node1/db.conf in it is the file that node1 manages
```

Turn on, in this order: the AI service, the reviewer, the Steward, and at last `gitops` in one node. Test a reviewer model with harmful changes before you trust it. The Steward commits locally and never pushes.
