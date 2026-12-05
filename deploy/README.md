# Production deployment

Artifacts to run infrabroker as system services. For day-2 operations
(adding hosts, hot reload, PKI, monitoring) see `docs/OPERATIONS.md`; for
what to harden and why, `docs/THREAT_MODEL.md`.

## Contents

| File | Purpose |
|---|---|
| `systemd/infrabroker-signer.service` | Signing service — CA custody + issuance policy |
| `systemd/infrabroker-control-plane.service` | Approvals + behaviour guardrails |
| `systemd/infrabroker-mcp-http.service` | Remote MCP frontend (Streamable HTTP + OIDC) |
| `install.sh` | Idempotent installer for the SERVICE hosts (run as root) |
| `install-shim.sh` | Idempotent installer for a MANAGED TARGET host that uses `sealed_exec` |
| `sshd_config.snippet` | Configuration for the *managed* hosts' sshd |
| `vector.example.toml` | Reference Vector config to ship the signed audit log to WORM (S3 Object Lock) / SIEM (`docs/OPERATIONS.md` § *Exporting the audit log*) |

The local stdio frontend (`infrabroker serve-mcp`, or the legacy `mcp-broker`
wrapper) needs no unit: the MCP client launches it on connect.

## Quick start

```bash
# On a build machine
make dist                                  # → dist/infrabroker-<version>.tar.gz

# On the target host
tar xzf infrabroker-<version>.tar.gz && cd infrabroker-<version>
sudo ./deploy/install.sh                   # everything; or --services "signer"
```

The installer creates **one system user per service**, installs binaries to
`/usr/local/bin`, configs to `/etc/infrabroker/` (never overwriting an
existing one) and the units to `/etc/systemd/system`. It does **not** start
anything: a fresh config still points at example values.

## Privilege separation — one user per service

Each service runs as its own system user: `infrabroker-signer`,
`infrabroker-control-plane`, `infrabroker-mcp-http`. The shared `infrabroker`
group exists **only** to traverse `/etc/infrabroker` and read the shared mTLS
CA certificate; everything sensitive carries the per-service user/group.

Why: the broker frontends are the exposed surface. Under a single shared user,
a compromised mcp-http process could **read** the signer's config (the whole
policy), its `state.db` (grants), its audit seed, the k8s minter token, the
local CA key under `pem` custody — and every other service's mTLS key, i.e.
impersonate the signer. With per-service users none of that is readable; the
systemd sandbox (`ProtectSystem=strict` + per-unit `StateDirectory`) already
contained writes. Running the signer on a **separate host** remains the
stronger posture (see `THREAT_MODEL.md`); this hardens the colocated layout.

## Reference layout

```
/usr/local/bin/{signer,control-plane,mcp-broker-http,broker-ctl}
/etc/infrabroker/control-plane.json      root:infrabroker-control-plane 0640
/etc/infrabroker/config.json             root:infrabroker-mcp-http 0640
/etc/infrabroker/broker-ctl.json         root:infrabroker 0640 (admin CLI params)
/etc/infrabroker/pki/mtls_ca.crt         root:infrabroker 0640 (shared, public)
/etc/infrabroker/pki/<svc>/              root:infrabroker-<svc> 0750, keys 0640
/etc/infrabroker/pki/admin/              root 0700 (broker-ctl admin cert+key)
/etc/infrabroker/signer.env              optional AZURE_* creds (0600 root)
/var/lib/infrabroker/signer/signer.json  infrabroker-signer 0640
/var/lib/infrabroker/<svc>/              state + audit logs (infrabroker-<svc>)
```

The **signer config lives under `/var/lib/infrabroker/signer/`**, owned by the
service, not under `/etc` — the durable policy-mutation API (`broker-ctl policy
add/remove`) rewrites it in place, which the read-only `/etc` tree would block.
The other services' configs stay root-owned in `/etc` with the per-service
group (they can carry secrets — OIDC client, webhook tokens — so no service
reads another's). Each private key goes in its service's `pki/<svc>/`
subdirectory: a key dropped there is protected by the directory ownership
alone. The admin CLI material in `pki/admin/` is root-only — no service can
impersonate the admin.

Configs must use **absolute** paths for certs/keys; a relative `audit_log`
resolves under `/var/lib/infrabroker/<svc>/` (the unit's WorkingDirectory),
which is where audit logs belong.

## Choosing CA custody

The CA custody backend is **the operator's choice**, made in `signer.json`
under `ca_keys` (globally with the reserved `_default` key, and optionally
per group):

| | `"akv"` — Azure Key Vault | `"agent"` — ssh-agent | `"pem"` — local file |
|---|---|---|---|
| Private key exposure | Never leaves the vault; broker/signer compromise cannot exfiltrate it | Never leaves the agent (YubiKey PIV / SoftHSM / TPM); the signer holds no key bytes — each signature is an agent round trip | On disk; readable by the signer process |
| Key types | RSA 2048/3072/4096, EC P-256/P-384/P-521 (no Ed25519) | Any ssh-agent key, incl. Ed25519 | Any OpenSSH type, incl. Ed25519 |
| Credentials | `DefaultAzureCredential`: managed identity (recommended, zero config) or service principal via `/etc/infrabroker/signer.env` | Access to the agent socket **is** the signing capability — guard its unix-socket permissions; `public_key_path` pins which agent key is the CA | — |
| Intended use | **Production** | **Production** (hardware-backed); needs an ssh-agent reachable by the signer service — see `docs/OPERATIONS.md` | Lab/dev (the signer logs a warning) |

```jsonc
// signer.json — production (AKV)
"ca_keys": {
  "_default": { "type": "akv", "vault_url": "https://my-vault.vault.azure.net", "key_name": "ssh-ca" }
}

// signer.json — production (ssh-agent / hardware)
"ca_keys": {
  "_default": { "type": "agent", "public_key_path": "/etc/infrabroker/pki/ssh_ca.pub", "socket": "/run/infrabroker/ssh-agent.sock" }
}

// signer.json — lab (PEM)
"ca_keys": {
  "_default": { "type": "pem", "path": "/etc/infrabroker/pki/ssh_ca" }
}
```

With AKV, the managed hosts still need the CA **public** key in OpenSSH
format for `TrustedUserCAKeys`:

```bash
az keyvault key download --vault-name my-vault -n ssh-ca -f ca.pem
ssh-keygen -i -m PKCS8 -f ca.pem > /etc/ssh/ca_prod.pub
```

Service-principal credentials go in `/etc/infrabroker/signer.env`
(`0600 root:root`, loaded by the unit's `EnvironmentFile=`):

```
AZURE_TENANT_ID=...
AZURE_CLIENT_ID=...
AZURE_CLIENT_SECRET=...
```

## Production checklist

The config-file items below are automated by **`broker-ctl doctor --security`**
— an offline preflight (no keys, no network) that prints PASS/WARN/FAIL with a
one-line fix each and exits non-zero on any FAIL:

```bash
broker-ctl doctor --security \
  --signer signer.json --broker config.json --control-plane control-plane.json
```

- [ ] `signer.json` has a non-empty `callers` table scoping brokers to host groups — a non-empty table is default-deny for unlisted CNs (v2.0.0); no `_default` needed.
- [ ] `sign_callers` (control plane) and `approval.callers` are disjoint — a
  non-empty `sign_callers` is an exact allowlist, so an approver CN in it may
  originate signing requests and role separation is lost (`doctor` FAILs it).
- [ ] The signer's `reload_callers` holds a dedicated admin CN (`pki/admin`),
  not a broker CN from `callers` — a broker-held identity there can rewrite its
  own policy, create grants and unfreeze itself (`doctor` WARNs; the `init` lab
  layout does this on purpose).
- [ ] `sign_rate_limit_per_min` set (size to the busiest legitimate broker).
- [ ] CA custody is `akv` or `agent` (ssh-agent: YubiKey PIV / SoftHSM / TPM),
  or another KMS; `pem` only in a lab. With `agent`, the agent socket is the
  signing capability — its unix-socket permissions are the control. This
  applies to whichever service holds the key: the signer, or a broker in
  local mode (no `signer` block in `config.json`) — `doctor` checks both.
- [ ] `audit_fail_mode` left at its default (`closed`) in the three configs —
  `open` lets actions proceed unrecorded when the audit log cannot be written
  (`doctor` FAILs it).
- [ ] mTLS PKI split per service: each key in `/etc/infrabroker/pki/<svc>/`
  (`0640 root:infrabroker-<svc>`), admin CLI material in `pki/admin/` (root-only),
  only the shared CA **cert** at the `pki/` root. No private key readable by
  more than its own service.
- [ ] `monitor_listen` bound to localhost or a private scrape interface — never public.
- [ ] Signer ideally on a separate host from the broker (see THREAT_MODEL.md).
- [ ] Single instance per service (live sessions and the behaviour baseline are in-memory).
- [ ] `state_db` set in `signer.json` (`/var/lib/infrabroker/signer/state.db`) and
  `control-plane.json` (`/var/lib/infrabroker/control-plane/state.db`) so runtime
  grants/waivers and pending approvals survive restarts. Back up the `.db` with
  its `-wal`/`-shm` sidecars.
- [ ] Redaction left at its default-on in the three configs — an absent
  `redact` block already applies the built-in rules to audit logs, recordings
  and approval notifications; never set `disable_defaults` without `patterns`
  (a zero-rule redactor; `broker-ctl doctor` flags it as a WARN). Add
  `patterns` for site-specific secret shapes.
- [ ] Managed hosts configured per `sshd_config.snippet` (TrustedUserCAKeys, principals, sudoers).
- [ ] Any host with `sealed_exec` prepared with `install-shim.sh` and verified
  with `install-shim.sh --check` (see "Sealed target hosts" below).

## Order and verification

```bash
sudo systemctl enable --now infrabroker-signer        # always first
sudo systemctl enable --now infrabroker-control-plane # if installed
sudo systemctl enable --now infrabroker-mcp-http      # if installed

curl -s http://127.0.0.1:9160/healthz                # signer liveness (monitor_listen)

# End-to-end: mTLS + reload_callers authz + full policy load in one shot.
# Uses /etc/infrabroker/broker-ctl.json (seeded by the installer) for URL and
# certs; the client cert CN must be in the signer's reload_callers.
broker-ctl host list --remote

# RBAC default-deny check (separate: the admin read above bypasses group
# filtering). With a non-empty callers table, an unlisted CN must get {}:
curl -s --cert other.crt --key other.key --cacert mtls_ca.crt \
     https://<signer>:9443/v1/hosts

journalctl -u infrabroker-signer -f                   # logs go to the journal
```

Policy changes (`hosts`, `callers`, `command_policies`, CA keys) do **not**
need a restart: `sudo systemctl reload infrabroker-signer` (SIGHUP), or
`broker-ctl reload`, or `auto_reload_seconds`. `listen`, TLS material,
`audit_log` / `audit_key` / `audit_pq_key` / `audit_fail_mode`, `redact`, `state_db`,
`monitor_listen`, `max_grant_ttl_seconds` and `auto_reload_seconds` are read
once at startup and require a restart — a reload silently keeps the old value.
Local `broker-ctl` edits of the service-owned `signer.json` must run as root
(the file is `infrabroker-signer:infrabroker-signer 0640` in a `0750` dir); the
atomic rewrite keeps that owner and group, so the signer can still read its
config after the edit (a non-root run that cannot preserve the owner is
refused rather than re-owning the file). A `--config` that is a symlink is
resolved once, before the edit reads the file, and the edit lands on that
target; a link not owned by the user running `broker-ctl` (for root: one the
service user created in its own directory) is refused — `pass the real config
path with --config` — and, like the installer's refusal, is a sign of
tampering.

## Sealed target hosts (`sealed_exec`)

Everything above installs the **service** hosts. A *managed target* — a machine
agents connect to — normally needs no infrabroker software at all: stock `sshd`
plus `TrustedUserCAKeys` is the whole integration.

The exception is a host you seal. With `"sealed_exec": true` in the signer's
policy, that host's session certificate is pinned to
`force-command=infrabroker-shim <host>` and every session command must carry a
signer-signed envelope the host itself verifies — so per-command authorization
survives a compromised broker ([THREAT_MODEL](../docs/THREAT_MODEL.md) gap #1).
That needs three artifacts on the target, installed by a second, separate
script:

```bash
# on the sealed TARGET host, as root, from the unpacked release tarball
sudo ./deploy/install-shim.sh --accounts deploy --pubkey - <<< '<base64 the signer logged>'
sudo ./deploy/install-shim.sh --check --accounts deploy
```

| Path | Mode | Why |
|---|---|---|
| `/usr/local/bin/infrabroker-shim` | `0755 root:root` | The verifier. Static, no dependencies. Must resolve on the SSH account's `PATH` — the certificate's force-command is the bare name |
| `/etc/infrabroker/envelope.pub` | `0644 root:root` | The pinned envelope public key(s). **Public** material the unprivileged SSH account must read |
| `/var/lib/infrabroker-shim/nonces` | `1770 root:infrabroker-shim` | Single-use nonce store. Group-writable so each SSH account can *claim* a nonce; sticky so none can *delete* another's claim and re-open the replay window |

`install-shim.sh` creates the `infrabroker-shim` group and adds the accounts you
name to it. It installs **no** daemon, **no** systemd unit and **no** service
user — do not run `install.sh` on a target host.

**Sealing a host that also runs a service.** On every run, `install.sh` resets
`/etc/infrabroker` to `0750 root:infrabroker`, and it warns when it finds an
`envelope.pub` there. The shim reads its pinned key from that fixed path, and it
does so as the SSH account. An account outside the `infrabroker` group cannot
traverse the directory, so the shim refuses every sealed command. The path is
compiled in on purpose: no environment variable or flag can move it. So you have
two choices. The first, and the stronger posture, is to keep sealed targets off
the service hosts. The second is to add the sealed SSH accounts to the
`infrabroker` group (`usermod -aG infrabroker <account>`). Know what that
grants. Those accounts can then traverse `/etc/infrabroker`, `pki/` and
`/var/lib/infrabroker`. They can read every file there whose group is
`infrabroker`: the shared mTLS CA certificate and `broker-ctl.json`. They also
get any private key still sitting flat under `pki/` (see the installer's
migration warning) and any file you left group-readable by mistake. The
per-service configs, `pki/<svc>/` keys, `pki/admin/` and the `*.env` secrets
stay out of reach. Confirm the result with
`install-shim.sh --check --accounts <account>`.

The pinned-key file may hold more than one key (one base64 line each, `#`
comments allowed), which is what makes an envelope-key rotation a no-downtime
operation: `--add-pubkey` for the overlap, `--pubkey` to collapse back to one.
**Upgrade the shim on every sealed host before appending a second key** — a shim
older than v3.1.0 reads the file as a single key and fails closed on two lines.

A line `mldsa44-ed25519 <base64>` pins a **v2 key pair** (Ed25519 + ML-DSA-44)
for the hybrid-signed v2 envelope (#867). It verifies v2 envelopes only, and a
bare line verifies v1 only. Upgrade the shim before pinning a pair, for the same
reason: an older shim fails closed on a pair line. `--check` reports whether the
host still accepts v1 envelopes, and `--require-v2` ends the migration by
removing the v1 keys and writing `min-version 2`.
The step-by-step runbooks (rotation, the emergency path, and the v1 → v2
migration with its shim-first order) are in
[OPERATIONS.md § 2.2](../docs/OPERATIONS.md).

## Upgrades

Run the installer with the units **stopped**. The signer owns and can write its
state directory (`/var/lib/infrabroker/signer/`), and the root installer must
not race a running — possibly compromised — signer that swaps `signer.json` for
a symlink between the installer's check and its `chmod`. The installer refuses
a symlinked config outright (`refusing to touch …: it is a symlink
(tampering?)`); stopping the units closes the remaining window. The same
applies to hard links: the per-service re-own of the state directories only
touches directories and single-link files not yet owned by the service user,
so a hard link to a root file planted in a state directory is never re-owned
(and never `chmod`ed) by a re-run. The same rule covers manual steps: root never
writes, `chown`s or `chmod`s by path inside a service-owned state directory —
create such files as the service user (`sudo -u infrabroker-signer sh -c 'umask
077 && … > file'`), as the OPERATIONS.md recipes do.

```bash
sudo systemctl stop infrabroker-signer infrabroker-control-plane infrabroker-mcp-http
sudo ./deploy/install.sh          # replaces binaries + units, keeps configs
sudo systemctl start infrabroker-signer infrabroker-control-plane infrabroker-mcp-http
signer --version                  # verify the embedded version
```

If the installer refuses a symlinked (or non-regular) `signer.json` or
`signer.json.example` in the signer state directory, treat it as tampering: inspect
where the link points and what it changed, and restore a regular file before
re-running.

**Upgrading from ssh-broker (pre-rename, ≤ v1.35)**: the project was renamed
from `ssh-broker` to `infrabroker`; the installer does **not** migrate the old
users, paths or units — running it on top of an old install would create a
parallel tree and the two unit sets would fight over the same ports. Rename in
place first (`usermod -l`/`groupmod -n` keep the UIDs/GIDs, so file ownership
follows):

```bash
sudo systemctl disable --now ssh-broker-signer ssh-broker-control-plane ssh-broker-mcp-http
for svc in signer control-plane mcp-http; do
  sudo usermod  -l "infrabroker-${svc}" "ssh-broker-${svc}"
  sudo usermod  -d /var/lib/infrabroker "infrabroker-${svc}"
  sudo groupmod -n "infrabroker-${svc}" "ssh-broker-${svc}"
done
sudo groupmod -n infrabroker ssh-broker           # the shared traversal group
sudo mv /etc/ssh-broker /etc/infrabroker
sudo mv /var/lib/ssh-broker /var/lib/infrabroker
sudo rm -f /etc/systemd/system/ssh-broker-*.service && sudo systemctl daemon-reload
# configs keep absolute paths — rewrite them before starting anything. The
# signer config lives in the state dir (signer.json is service-owned, not
# under /etc), so it is rewritten too. The glob must be expanded by a root
# shell (`sudo sh -c`): both directories are 0750 root/service-owned, so your
# own shell cannot list them, passes the literal `*.json` through, and sed
# silently rewrites nothing but signer.json:
sudo sh -c 'sed -i "s|/etc/ssh-broker|/etc/infrabroker|g; s|/var/lib/ssh-broker|/var/lib/infrabroker|g" \
  /etc/infrabroker/*.json /var/lib/infrabroker/signer/signer.json'
sudo ./deploy/install.sh          # lays down the new units and heals ownership
```

Verify with `sudo grep -r ssh-broker /etc/infrabroker /var/lib/infrabroker/signer
/etc/systemd/system` — expect **no output and no permission errors** (without
`sudo` the grep cannot enter the root-only directories and prints a false
clean), then start and health-check the services (§Order and verification).
The sshd side of the managed hosts is untouched: certificates, CA keys and
`TrustedUserCAKeys` do not change with the rename.

**Upgrading from a single-user install (≤ v1.34)**: do the pre-rename
migration above first if the install predates the rename. Then: the installer creates the
per-service users, re-owns the state directories and configs, and installs the
new units automatically. What it can **not** do is guess which mTLS key belongs
to which service — it warns about private keys still sitting flat under
`pki/` (readable by every service, the exposure this layout removes). Move
each one and update the config paths before restarting:

```bash
sudo mv /etc/infrabroker/pki/signer.key /etc/infrabroker/pki/signer.crt /etc/infrabroker/pki/signer/
sudo sh -c 'chown root:infrabroker-signer /etc/infrabroker/pki/signer/*'   # root expands the glob
# ... same for control-plane/ and mcp-http/; broker-ctl material → pki/admin/
```

Then restart the units (§Upgrades). Only **after** the services are running as
their new per-service users can the legacy shared account be retired — while
the old units are still up they hold it open and `userdel` refuses:

```bash
sudo userdel ssh-broker             # optional; fails if any process still uses it
```

With `state_db` configured, runtime grants/waivers (signer) and pending or
approved-but-uncollected approvals (control plane) survive a restart. What is
still lost by design: the behaviour baseline (re-learns quickly) and live MCP
sessions on mcp-http (TCP connections cannot be resurrected). Plan accordingly.

The state databases carry a schema version and migrate forward automatically
on start; an **older binary refuses to start** on a file a newer one migrated
(fail-closed). Back up `/var/lib/infrabroker/*/state.db` before an upgrade if
you may need to roll back. Approvals already pending when the control plane is
upgraded keep the attribution facts they were created with (e.g. they read as
not `end_user_stripped`), bounded by the approval TTL.
