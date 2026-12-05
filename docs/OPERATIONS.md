# Operations — infrabroker

Operational runbook: building, running, adding hosts, hot-reload, PKI, and
reference configs. For the design rationale see [ARCHITECTURE.md](ARCHITECTURE.md);
for the security posture see [THREAT_MODEL.md](THREAT_MODEL.md).

---

## Table of contents

1. [Starting the system](#1-starting-the-system)
2. [Adding a host](#2-adding-a-host)
3. [Hot reload](#3-hot-reload)
4. [broker-ctl](#4-broker-ctl)
5. [Local PKI](#5-local-pki)
6. [Reference config files](#6-reference-config-files)
7. [Monitoring](#7-monitoring)
8. [Production deployment](#8-production-deployment)

---

## 1. Starting the system

```bash
cd /path/to/infrabroker

# 0. First-time setup: generate the local PKI + the custody-separated two-service
#    config (signer.json holds the SSH CA + policy; config.json is the remote-mode
#    broker). Pure-Go, no ssh-keygen/openssl. Re-run with --force to regenerate.
#    (This is a local PEM CA — lab/dev custody; see §8 for separated/HSM custody.)
#    Add --import-ssh-config to import hosts from ~/.ssh/config (Include is
#    followed; ssh -G + known_hosts / keyscan; a host whose key had to be
#    ssh-keyscan'd is trust-on-first-use and gets a one-line `note:` on stderr;
#    a host reached via ProxyJump/ProxyCommand is skipped with a note — the signer
#    dials `addr` directly — set `jump` + `allow_as_bastion` by hand to route it
#    through an imported bastion), and --register-mcp to run `claude mcp add`
#    for you.
infrabroker init         # writes pki/, signer.json, config.json in the current dir

# 1. Start the signer (must be running before the broker starts)
./signer.sh start        # background, PID in signer.pid, log in signer.log
./signer.sh status
./signer.sh log          # tail -f signer.log
./signer.sh stop
./signer.sh restart

# 2. The MCP stdio server (`infrabroker serve-mcp`, or the legacy `mcp-broker`
#    wrapper) is started by the MCP client (e.g. OpenCode / Claude Code) on
#    connect. It requires the signer to be running: if it cannot GET /v1/hosts,
#    the broker fails to start.

# 3. Rebuild after changes (make embeds the git-tag version into the binaries)
make install                 # all binaries → ~/bin
make signer                  # or just one
```

Compiled binaries: `~/bin/infrabroker` (the unified broker frontend) · `~/bin/signer`
· `~/bin/broker-ctl` · `~/bin/control-plane` · `~/bin/approval-bridge` ·
`~/bin/infrabroker-shim` (host-side sealed-exec verifier — deploy with
`deploy/install-shim.sh` on managed targets, not on the service hosts), plus the
**deprecated** compat wrappers `~/bin/{broker, mcp-broker, mcp-broker-http}` (each
just runs the matching `infrabroker serve-*`). `make install` injects the version from `git describe
--tags`; a plain `go build ./cmd/...` still works but reports a `dev-<commit>`
version. Run `make version` to see what would be embedded.

**Order matters:** always start the signer before opening the MCP client. All
three services keep their state in process memory — sessions, approvals, grants,
freezes, behaviour baselines and rate-limit buckets — so the supported deployment
is **one instance per service**. [HA.md](HA.md) is the full inventory of what
would break under replication and what is deliberately accepted; THREAT_MODEL.md
gap #5 is the short version.

**One instance per service is enforced on the host.** The signer, the control
plane and the broker lock a hidden sidecar next to their audit log, and the
signer and control plane also next to their `state_db` (`.audit.log.lock`,
`.state.db.lock` — `flock`, exclusive, non-blocking). A second
copy started against the same files exits at startup with an error such as
`instance lock /var/lib/infrabroker/signer/.state.db.lock is held by another
instance (pid 1234): another process is already running against …`. Stop the
other process (or give the new one its own files); do not delete the sidecar to
"clear" it — the lock is the kernel's, not the file's, and it is released the
moment the holder exits, crash included. Consequences:

- **Upgrades and redeploys must stop the old process before starting the new
  one** on the same files. `systemctl restart` already does; a blue/green or
  rolling update that overlaps two containers on one volume now fails the new
  one until the old one is gone (set the orchestrator to recreate, not surge).
- **One stdio broker per `audit_log`.** Every MCP client starts its own
  `infrabroker serve-mcp`, so two clients (or two sessions of one client) on the
  same config now leave the second without the infrabroker tools: its broker
  exits with the lock error. Give each its own config whose `audit_log` differs
  (the `audit_key` may be shared; each file is its own verifiable chain)
  ([#860](https://github.com/luisgf/infrabroker/issues/860)).
- **Not caught:** two instances on separate hosts with separate files (the state
  still splits — that is the HA work tracked in
  [#293](https://github.com/luisgf/infrabroker/issues/293)), and files shared
  over NFS/SMB, where `flock` is not reliable.
- The sidecar is a dot-file so it never matches the `audit.log*` glob a log
  shipper follows, and it needs no backup.

**What survives a restart:** with `state_db` set (signer and control plane),
runtime grants/waivers and pending or approved-but-uncollected approvals are
persisted (SQLite, write-through) and restored at startup. Live SSH sessions
and the behaviour baseline are intentionally not persisted: a TCP connection
cannot be resurrected, and the baseline re-learns. Without `state_db`,
restarts drop grants/waivers/approvals as before (fail-safe). Back up the
`.db` together with its `-wal`/`-shm` sidecar files.

---

## 2. Adding a host

`signer.json` is the **single source of truth**. Edit it (or use `broker-ctl
host add`) and reload the signer; the broker picks up the change in ≤
`hosts_refresh_seconds` without a restart.

```json
"hosts": {
  "web01": {
    "addr":             "10.0.0.21:22",
    "user":             "deploy",
    "host_key":         "ssh-ed25519 AAAA...",
    "principal":        "host:web01",
    "source_address":   "",
    "max_ttl_seconds":  120,
    "allow_as_bastion": false,

    "groups": ["prod-web"],            // RBAC: groups this host belongs to

    "allow_sudo": true,
    "allowed_sudo_users": ["root", "deploy"],
    "allow_pty": true
  }
},
"callers": {
  "broker-1": { "allowed_groups": ["prod-web"] }   // CN → allowed groups
}
```

> **Bastions:** if the host uses `"jump": "bastion"`, the bastion must share the
> host's groups, or the broker cannot resolve the jump chain.

> **Default-deny (v2.0.0):** once `callers` is non-empty it is authoritative — a
> CN absent from it sees and signs **no** host, so forgetting to list a new broker
> CN fails closed. To grant unlisted CNs a baseline instead, add a reserved
> `"_default": { "allowed_groups": [...] }` entry with groups. Omitting `callers`
> entirely leaves every caller unrestricted (single-broker deployments only).

Obtain the `host_key`:

```bash
ssh-keyscan -t ed25519 <ip-or-hostname>
# copy only the "ssh-ed25519 AAAA..." part (without the hostname prefix)
```

### Remote host configuration

In the target's `/etc/ssh/sshd_config`:

```
TrustedUserCAKeys /etc/ssh/infrabroker_ca.pub   # copy pki/ssh_ca.pub
AuthorizedPrincipalsFile /etc/ssh/auth_principals/%u
LogLevel VERBOSE
AllowTcpForwarding no   # yes on bastions
X11Forwarding no
PermitTunnel no
# PermitTTY yes          # default; uncomment only if it was disabled
```

Create `/etc/ssh/auth_principals/<user>` with the host's `principal` (e.g.
`host:web01`). For elevation, add the sudoers entry described in
[ARCHITECTURE.md § Privilege elevation](ARCHITECTURE.md#privilege-elevation-sudo-nopasswd).
See also `deploy/sshd_config.snippet`.

### Post-quantum key exchange (`require_pq_kex`)

The broker → host SSH link carries command output and file contents, so it is
the link most exposed to traffic recorded today and decrypted later by a
quantum adversary. The broker offers the post-quantum hybrid key exchange
`mlkem768x25519-sha256` first. An sshd that supports it (OpenSSH ≥ 9.9, the
default from 10.0) negotiates it with no configuration. An older sshd falls
back to a classical key exchange (`curve25519-sha256`): the broker does not
implement `sntrup761x25519-sha512`, the PQ default of OpenSSH 9.0–9.8.

Every `executed` and `session_open` record in the broker audit log carries the
negotiated key exchange per hop in `ssh_kex`. To find the hosts still on a
classical one:

```bash
broker-ctl audit show --log audit.log --outcome executed --json \
  | jq -r 'select(.ssh_kex != null and (.ssh_kex | split(",") | any(. != "mlkem768x25519-sha256"))) | .host' \
  | sort -u
```

To refuse the downgrade, set `"require_pq_kex": true` on the host: in
`signer.json` in remote mode, in the broker's `config.json` in local mode.
The broker then offers only the hybrid, and a connection to an sshd without it
fails with an error naming `require_pq_kex` instead of running over a
classical key exchange. The setting is per hop: behind a bastion, the target's
setting protects the target hop (the traffic past the bastion), and the
bastion needs its own setting to cover the bastion hop. Turning it on or off
for a host invalidates that host's open sessions at their next command, like
any route change.

> **Version skew:** the control plane and the broker must be at least as new
> as the signer. An older control plane drops `require_pq_kex` from
> `/v1/hosts`, and an older broker ignores it, so the requirement is silently
> not enforced. Check `ssh_kex` in the audit log after enabling it.

> **Host key pinning:** keep pinning the host's **Ed25519** key in `host_key`,
> even after enabling the post-quantum host key
> (`ssh-mldsa44-ed25519@openssh.com`) in sshd. The broker cannot parse that
> key type, so pinning it breaks every connection to the host.

#### TLS servers: who still connects classically (`require_pq_tls`)

The signer, the control plane, `serve-http` and `serve-mcp-http` accept
classical TLS key exchanges on purpose, so third-party clients on an older TLS
stack (`curl` on OpenSSL < 3.5, agents on older runtimes) keep working. Our own
clients always negotiate a hybrid. To see who does not, each server logs one
line the first time a caller identity (the client certificate CN, or the OIDC
subject on `serve-mcp-http`) connects with a classical key exchange, once per
identity per process (at most 1024 identities, then a single overflow notice):

```
warning: signer: caller "agent-7" negotiated the classical TLS key exchange X25519, not a post-quantum hybrid; ...
```

A caller that negotiates a hybrid is never logged, and neither is a request
after the first. The memory is per process, so a restart reports each caller
again. Search the service log for `negotiated the classical TLS key exchange`
(it is a log line, not an audit record, so it is not in the hash-chained audit
log; `ssh_kex` above is the audit field for the SSH hops).

When no caller shows up over a period that covers all your clients, set
`"require_pq_tls": true` at the top level of `signer.json`, the control plane
config or the broker's `config.json` (the broker setting covers `serve-http`
and `serve-mcp-http`; it is a different setting from the per-host
`require_pq_kex` above, which governs SSH). The server then offers only the
ML-KEM hybrids and a client without one fails the handshake. It is off by
default, per server, and the server refuses to start with
`GODEBUG=tlsmlkem=0`, which would leave it nothing to offer.

Whether a change needs a restart depends on the server. **The signer applies
`require_pq_tls` on a reload** (`broker-ctl reload`, `SIGHUP`, `auto_reload_seconds`
or a policy mutation), in both directions, to the handshakes that start after it:
connections already open keep the key exchange they negotiated. A reload that sets
it under `GODEBUG=tlsmlkem=0` is refused and the previous config stays in force,
like any other bad reload. **The control plane, `serve-http` and `serve-mcp-http`
have no reload**: read it again by restarting them, and check the startup line
and the `warning: ... classical TLS key exchange` lines before relying on it.

> **TLS:** the internal TLS links need no configuration: they are
> post-quantum (`X25519MLKEM768`) or fail. Do not set `GODEBUG=tlsmlkem=0` in
> a unit file, container image or environment: on a server it drops the
> hybrid for every client (the server logs a warning at startup), and the
> broker, control plane, `broker-ctl` and `approval-bridge` refuse to start
> with an error naming the setting. What is and is not
> post-quantum is summarised in
> [THREAT_MODEL.md § Post-quantum](THREAT_MODEL.md#15-post-quantum-key-exchange-is-covered-signatures-are-classical).

### 2.1 Adding a Kubernetes cluster (optional)

The signer can also broker Kubernetes access (credential-broker; see
[ARCHITECTURE.md § Kubernetes target](ARCHITECTURE.md#kubernetes-target-v1340)).
Clusters live under `kubernetes.clusters` in `signer.json`, are **default-deny**,
and are hot-reloadable like hosts. Setup has two sides — in the cluster and in
`signer.json`.

**In the cluster:** create a least-privilege *minter* ServiceAccount whose only
RBAC is minting bound tokens for the agent SAs, and one or more agent SAs with
the Roles the agent actually needs (layer B):

```yaml
# The minter: its ENTIRE RBAC is `create` on serviceaccounts/token for the
# agent SAs. A signer compromise yields token-minting for those SAs, nothing more.
apiVersion: v1
kind: ServiceAccount
metadata: { name: infrabroker-minter, namespace: agents }
---
apiVersion: rbac.authorization.k8s.io/v1
kind: Role
metadata: { name: infrabroker-minter, namespace: agents }
rules:
  - apiGroups: [""]
    resources: ["serviceaccounts/token"]
    resourceNames: ["broker-platform", "broker-readonly"]  # the agent SAs
    verbs: ["create"]
---
apiVersion: rbac.authorization.k8s.io/v1
kind: RoleBinding
metadata: { name: infrabroker-minter, namespace: agents }
roleRef: { apiGroup: rbac.authorization.k8s.io, kind: Role, name: infrabroker-minter }
subjects: [{ kind: ServiceAccount, name: infrabroker-minter, namespace: agents }]
---
# An agent SA (layer B). Give it exactly the cluster RBAC the agent may use;
# the broker's action policy (layer A) can only narrow this, never widen it.
apiVersion: v1
kind: ServiceAccount
metadata: { name: broker-platform, namespace: agents }
# ...bind it to Roles/ClusterRoles for the resources your rules allow.
```

Mint the minter's own token and store it where `token_file` points; the signer
re-reads it per mint, so you can rotate it out-of-band. It is a **standing
cluster credential** — write it `0600` owned by the signer's service user
(`infrabroker-signer` in the production layout, §8) and never under the
group-readable `/etc/infrabroker/pki` root:

```bash
# Create the files AS the signer user, never as root: /var/lib/infrabroker/signer
# is owned by the signer, so a compromised signer could plant a symlink there and
# a root `>` redirect or `chown` by path would clobber or re-own the target.
# Under sudo -u the kernel applies the signer's own permissions instead.
sudo -u infrabroker-signer mkdir -p -m 0700 /var/lib/infrabroker/signer/pki
kubectl -n agents create token infrabroker-minter --duration=8760h \
  | sudo -u infrabroker-signer sh -c 'umask 077 && cat > /var/lib/infrabroker/signer/pki/prod-k8s-minter.token'
kubectl config view --raw -o jsonpath='{.clusters[0].cluster.certificate-authority-data}' \
  | base64 -d \
  | sudo -u infrabroker-signer sh -c 'umask 077 && cat > /var/lib/infrabroker/signer/pki/prod-k8s-ca.crt'
```

No `chown`/`chmod` afterwards: the files are born `0600` owned by the signer.
The rule is the one from `deploy/README.md` (Upgrades): root
never writes or re-owns by path inside a service-owned state directory. (The
root-owned `/etc/infrabroker/pki/<svc>/` directories are the opposite case — the
service cannot create entries there, so root may write by path.)

**In `signer.json`:** add the cluster under `kubernetes.clusters` (see
`signer.example.json` for a fully-commented block). Cluster names must be
**disjoint** from host names. If this is the **first** cluster, also restart
the broker(s): the `k8s_*` MCP tools are registered once at broker start when
any cluster is configured — the hot reload refreshes the broker's cluster
cache but does not add the tools (nor remove them after the last cluster goes
away). Verify end-to-end after a reload:

```bash
broker-ctl cluster list --remote      # the caller-scoped cluster view (mTLS)
```

**Rules and collection reads (`list`).** Each rule is matched against the
canonical action `<verb> <resource[.group]> <namespace>/<name>`, where `-`
stands for an empty namespace (cluster-scoped, or a `list` across all
namespaces) and for the empty name of every `list`. `get` and `list` are
separate verbs, as in Kubernetes RBAC: a rule on `get` alone does not restrict
`list`. A **restrictive** rule (`deny` or `require_approval`) whose verbs cover
`list` (literally, or via `*`/omitted verbs) and that pins `namespaces` and/or
`names` also restricts the collection reads that would return the objects it
names — otherwise a broad allow beside it would leak them through `k8s_list`:

| Restrictive rule pins | Also matches (verb `list` only) |
|---|---|
| `namespaces: [kube-system]` | `list <res> -/-` (all namespaces; namespaced resources only) |
| `names: [db-creds]` | `list <res> <any ns>/-` and `list <res> -/-` |
| both | `list <res> kube-system/-` and `list <res> -/-` |

So `{verbs: [*], resources: [secrets], names: [db-creds], effect: deny}` denies
listing secrets in any namespace (the list would return `db-creds`), and a
`require_approval` rule on `list pods` in `prod` also gates the all-namespaces
pod list. Other verbs are not widened (a namespace-pinned deny does not start
matching `get nodes -/x`), nor are cluster-scoped lists by a namespace pin
(`list nodes -/-` returns nothing from `kube-system`; a `names` pin on a
cluster-scoped resource does cover its list), and `allow` rules are never widened: an allow pinned
to `prod` does not grant the all-namespaces list — pin `namespaces: ["-"]` for
that explicitly. The extension of a `require_approval` rule only gates; it
never permits a list that no allow rule covers.

**Post-quantum key exchange (`require_pq_kex`).** The calls to the API server
carry a bound token (the broker's action calls) or the standing minter token
(the signer's TokenRequest calls), plus the request and response bodies, so
they are exposed to traffic recorded today and decrypted later, like the SSH
link ([§ Post-quantum key exchange](#post-quantum-key-exchange-require_pq_kex)).
By default both clients keep Go's TLS defaults: they negotiate the hybrid
`X25519MLKEM768` with an API server built with Go ≥ 1.24 (Kubernetes ≥ 1.33),
and fall back to a classical key exchange against an older one, or against a
load balancer or proxy that terminates TLS without the hybrid or only speaks
TLS 1.2.

The negotiated key exchange is recorded in `tls_kex`: on the broker's k8s
`executed` record (and an `error` record once the call reached the API server)
and on the signer's k8s `issued` record (the mint). A TLS 1.2 connection shows
its version, e.g. `X25519 (TLS 1.2)`. To find the clusters still on a classical
exchange:

```bash
broker-ctl audit show --log audit.log --outcome executed --json \
  | jq -r 'select(.target_type == "k8s" and .tls_kex != null and .tls_kex != "X25519MLKEM768") | .host' \
  | sort -u
```

To refuse the fallback, set `"require_pq_kex": true` on the cluster in
`signer.json` (clusters exist only in remote mode). The broker and the signer
then offer only the ML-KEM hybrids (`X25519MLKEM768`, `SecP256r1MLKEM768`,
`SecP384r1MLKEM1024`) over TLS 1.3, and a call to an API server or proxy
without them fails at the handshake, before the token is sent, with an error
naming `require_pq_kex`. On the broker the action fails and its `error` record
keeps the TLS error; on the signer the mint fails with an `error` record and
the broker sees `token minting failed`. With `GODEBUG=tlsmlkem=0` in the
environment of either process, every call to such a cluster fails with an
error naming both settings.

> **Version skew:** as for hosts, the control plane and the broker must be at
> least as new as the signer. An older control plane drops `require_pq_kex`
> from `/v1/clusters`, and an older broker ignores it, so only the signer's
> mint would enforce it. Check `tls_kex` on the broker's records after
> enabling it.

### 2.2 Sealing a host (host-enforced session exec)

One-shot commands are already **host-enforced**: the command is baked into the
certificate as a `force-command` the CA signed, so a compromised broker cannot
change it. Session commands are not — they are filtered by the broker, which a
compromised broker can simply skip ([THREAT_MODEL](THREAT_MODEL.md) gap #1).
Setting `"sealed_exec": true` on a host closes that gap for it: the session
certificate is pinned to `force-command=infrabroker-shim <host>`, and every
`ssh_session_exec` must present a signer-signed envelope
(`{nonce, host, command, expiry}`) that the shim on the host verifies against a
**pinned public key** before running anything. A broker that skips the signer's
per-command preflight then holds nothing that host will run.

Opt-in per host, off by default, and **remote topology only** (it exists to
survive broker compromise, which presupposes broker ≠ signer). Both remote
layouts are supported: the broker talking to the signer directly, or through
the **control plane** — the control plane relays the envelope on every dry-run
response (`POST /v1/sign` and an approved preflight collected from
`GET /v1/sign/result/{id}`), so a session-exec preflight escalated to a human
by the behaviour guardrails still hands the broker what the shim demands.

**Order matters.** Setting `sealed_exec` on a host whose shim is not yet in place
pins its session certificate to a command that does not exist, so *every* session
command on it fails closed until the host catches up. Do the host first.

**Step 1 — on the signer: create the envelope key** (not `sealed_exec` yet).

```bash
# A dedicated Ed25519 seed — NOT the SSH CA (a different signing surface, and
# the AKV CA backend cannot do Ed25519). 32 random bytes, created AS the signer
# user (0600, service-owned): root must not write or chown by path inside the
# signer-owned state dir, where a compromised signer could plant a symlink.
sudo -u infrabroker-signer sh -c \
  'umask 077 && head -c 32 /dev/urandom > /var/lib/infrabroker/signer/envelope.seed'
```

```jsonc
// signer.json — envelope_key only, for now
"envelope_key": "/var/lib/infrabroker/signer/envelope.seed",
```

Read back the public key to pin — offline from the seed, or from the signer's
startup log once it has reloaded:

```bash
broker-ctl envelope pubkey --seed /var/lib/infrabroker/signer/envelope.seed
journalctl -u infrabroker-signer | grep 'envelope public key'
```

**Step 2 — on each target host to seal**, as root, from the release tarball:

```bash
./deploy/install-shim.sh --accounts deploy --pubkey - <<< '<base64 from step 1>'
./deploy/install-shim.sh --check --accounts deploy      # verify; changes nothing
```

That installs `/usr/local/bin/infrabroker-shim` (symlinked into `/usr/bin`, see
below), pins the key at `/etc/infrabroker/envelope.pub` (0644 — public material
the unprivileged SSH account must read), and creates the single-use nonce store
at `/var/lib/infrabroker-shim/nonces` as `1770 root:infrabroker-shim`:
group-writable so each SSH account can *claim* a nonce, sticky so no account can
delete *another's* claim. Do not proceed until `--check` reports
`all checks passed` — it applies the shim's own parser to the pinned file, tests
the account's read and write access, and probes `sshd -T` for the ForceCommand
trap below. It also reports any *hardening warnings* for the account's startup
files and `authorized_keys` (see *Harden the sealed account* below); those do not
fail the check, but address them before sealing.

**Step 3 — on the signer: seal the host.**

```jsonc
// signer.json
"hosts": { "web01": { /* … */ "sealed_exec": true } }
```

`envelope_key` is **required** as soon as any host is sealed — the signer refuses
to start otherwise, rather than pin those hosts to a shim whose envelopes nothing
can sign. `systemctl reload infrabroker-signer` applies it.
Envelopes are v1 (Ed25519) unless the host also sets `"envelope_version": 2`;
for the post-quantum format, see *Envelope v2* below.

**About the shim's location.** The certificate's force-command is the bare name
`infrabroker-shim`, and sshd runs it through the account's login shell as
`<shell> -c '…'`, a *non-login* shell — `/etc/profile` and `~/.profile` are not
sourced, so PATH starts as whatever sshd hands down (its compiled-in default,
possibly overridden by PAM). That does **not** mean no per-account file is read:
see *Harden the sealed account* below.
The distro packages do include `/usr/local/bin` there; OpenSSH's own fallback
(`/usr/bin:/bin:/usr/sbin:/sbin`) does not. The installer therefore also symlinks
the shim into `/usr/bin`, which is in every one of those lists, so resolution
does not depend on how sshd was built.

**The sshd-side trap.** If this host's `sshd_config` sets `ForceCommand` — globally
or in a `Match` block that reaches the SSH account — **it wins over the
certificate's**. OpenSSH checks `options.adm_forced_command` first and only falls
through to the certificate's in the `else` branch (`session.c`, `do_exec`), so the
shim never runs and the signed envelope is handed to that program in
`$SSH_ORIGINAL_COMMAND`. Sealing is silently defeated. Check it without
restarting anything:

```bash
sshd -T -C user=deploy,host=localhost,addr=127.0.0.1 | grep -i forcecommand
# expected: forcecommand none
```

With `LogLevel VERBOSE` (which `deploy/sshd_config.snippet` already sets) sshd
says which one it used — a correctly sealed host logs
`Starting session: forced-command (key-option) 'infrabroker-shim web01'`;
`(config)` means the shim is bypassed. `install-shim.sh --check` runs the `sshd -T`
probe for you.

**Harden the sealed account.** Whatever the account's shell sources runs *before*
the bare name `infrabroker-shim` is looked up, and a shell function of that name
wins over PATH. bash sources `~/.bashrc` when it sees it was started by sshd
(`SSH_CLIENT` set, on the Debian/Ubuntu and Fedora/RHEL builds; stdin a socket,
upstream — treat any bash as affected), zsh always sources `~/.zshenv`, fish its
`config.fish`, csh/tcsh `~/.cshrc`. So a `~/.bashrc` the account can write that
defines `infrabroker-shim() { … }` — or just `exec`s `$SSH_ORIGINAL_COMMAND` —
replaces the verifier, and with it envelope verification, policy and approval.
One write by the account to its own startup file is enough. Close it with
**either**:

- **`/bin/sh` as the account's login shell** where `/bin/sh` is dash or ash
  (Debian/Ubuntu, Alpine), which sources nothing in this mode
  (`usermod -s /bin/sh deploy`). On the RHEL family `/bin/sh` *is* bash, but bash
  invoked as `sh` does not read `~/.bashrc` either, so `/bin/sh` is fine there
  too — `/bin/bash` is not.
- **or a home the account does not control**: the home directory, `~/.bashrc`,
  `~/.bash_profile`, `~/.profile`, `~/.zshenv` (and `~/.config/fish` for fish) and
  `~/.ssh` owned by root and not writable by the account.

Also disable `~/.ssh/authorized_keys` for broker-managed accounts: a key the
account adds there logs in with no certificate, so no force-command pins that
session to the shim. Certificate login (`TrustedUserCAKeys` +
`AuthorizedPrincipalsFile`) does not use it. Scope it with a `Match` block — set
globally it disables key login for every user on the host — placed at the end of
`sshd_config` (or closed with `Match all`):

```text
Match User deploy
    AuthorizedKeysFile none
```

```bash
sshd -t                                              # validate before reloading
sshd -T -C user=deploy,host=localhost,addr=127.0.0.1 | grep -i authorizedkeysfile
# expected: authorizedkeysfile none
```

`install-shim.sh --check --accounts …` probes all of this per account. A startup
file that mentions `infrabroker-shim` **fails** the check (that is tampering — but
a clean result is a tripwire, not proof: an rc file can source another file).
A shell that reads startup files the account controls, an existing
`~/.ssh/authorized_keys`, or an `AuthorizedKeysFile` other than `none` is a
**hardening warning that does not fail the check**, so hosts installed before
these probes existed keep passing; the final line then reads
`all checks passed — N hardening warning(s) above do not fail this check`.

**Constraints to plan around:**

- The SSH account needs a **real login shell**: sshd runs a force-command through
  it, so `/usr/sbin/nologin` or `/bin/false` means no sealed command ever runs.
  Prefer `/bin/sh` (see *Harden the sealed account*).
- Sealed hosts accept **`mode=exec` sessions only** — shell/pty multiplex
  commands over one channel with no per-command round trip, so nothing could be
  signed or checked. They are rejected unconditionally.
- Turning `sealed_exec` on does **not** seal sessions that are already open:
  OpenSSH validates a certificate only at authentication. Close them.
- Commands run via `/bin/sh -c`, not the account's login shell — a command
  relying on a login-shell dialect may need an explicit interpreter.
- **`require_approval` commands never get a session envelope.** The signer does
  not mint an envelope while `RequireApproval` is set (session preflight never
  carries `Approved`), and the broker refuses with "use `ssh_execute` for
  approval-gated commands". Approving out-of-band does **not** unlock
  `ssh_session_exec` for that command — use one-shot `ssh_execute` (or an
  approve-and-learn waiver that clears `RequireApproval` before mint).
- The shim refuses with exit **126** (the shell's "found but not executable"),
  which is how you tell a shim refusal from the inner command's own failure.
- The nonce store is **shared by every account you name**. The sticky bit stops
  one account deleting *another's* claims; it does not stop an account deleting
  its own (which would only let it replay an envelope minted for itself, for a
  command already authorised for it), and it does not stop a group member filling
  the directory to deny sealed exec host-wide. Both are inside the trust boundary
  of an account you have already granted sealed access to — but if you seal
  accounts at different trust levels on one host, that is the thing to weigh.

#### Rotating the envelope key

The pinned-key file may hold **more than one key**, one base64 line each, so a
planned rotation costs no downtime: a host that pins both keys accepts envelopes
from either while the signer is switched over. The shim re-reads the file on
every command, so each step takes effect immediately — no restart, no signal.

1. **Upgrade the shim on every sealed host first.** A shim older than v3.1.0
   parses the file as a single key and **fails closed on a two-line file**, so
   appending the new key before upgrading takes those hosts down.
   `./deploy/install-shim.sh --accounts <acct>` (no `--pubkey`) replaces just the
   binary.
2. **Add** the incoming key everywhere, keeping the outgoing one. Derive it from
   the new seed *before* the signer uses it — nothing has printed it yet:
   ```bash
   sudo -u infrabroker-signer sh -c \
     'umask 077 && head -c 32 /dev/urandom > /var/lib/infrabroker/signer/envelope-new.seed'
   broker-ctl envelope pubkey --seed /var/lib/infrabroker/signer/envelope-new.seed
   # then, on every sealed host:
   ./deploy/install-shim.sh --accounts <acct> --add-pubkey - <<< '<that base64>'
   ```
   Idempotent — re-running skips a key already pinned, and the installer refuses
   anything that is not a valid key rather than writing a file the shim rejects.
3. **Switch** the signer: point `envelope_key` at the new seed and reload. This
   step is reversible while step 4 is pending — point it back and reload.
4. **Wait at least 5 minutes** (the envelope `MaxTTL`) so envelopes already
   minted under the outgoing key have expired, then **collapse** back to one key:
   `./deploy/install-shim.sh --accounts <acct> --pubkey - <<< '<new base64>'`.
   Removing the old key earlier refuses commands that were already authorised.

Leaving step 4 undone leaves a retired key trusted indefinitely — the host does
not report how many keys it pins, so make `--check` (which prints the count) part
of the rotation.

**Version skew, both directions.** Shim vs key file: as above, upgrade first. And
broker vs host: the envelope is minted by the *signer* at a preflight the broker
merely relays, so an older broker talking to a sealed host is not a compatibility
problem — it either relays the envelope or it does not, and a broker that does
not (one predating #144) simply sends the bare command, which the shim refuses.
Sealed exec therefore fails closed against an old broker rather than silently
downgrading; upgrade the broker before sealing hosts its users depend on.

**Emergency rotation** (the envelope private key is believed leaked) is a
different procedure: there is no overlap to preserve. Treat the envelope seed as
**CA-adjacent** — the shim only checks signature, host binding, expiry, and
nonce; it does **not** re-check `command_policy`. A holder of the leaked seed can
therefore mint envelopes for **any** command on any sealed host that still pins
the compromised public key. The residual gate is only possession of a live
shim-pinned session (or the ability to obtain one via the CA / RBAC path).

There is no dual-key overlap to preserve: push a file containing **only** the
new key to every sealed host, switch the signer to the new seed, and **kill open
sealed sessions** (freeze the affected callers/end-users, or close them
operator-side). Commands still in flight under the old key are refused once the
host collapses to the new pin, which is the point. Do not use `--add-pubkey`
during an emergency — that would leave the compromised key trusted.

#### Envelope v2: hybrid Ed25519 + ML-DSA signatures

A v1 envelope is signed by Ed25519 alone. A **v2** envelope (#867) is signed
by Ed25519 **and** ML-DSA-44 over the same bytes, under its own domain prefix
(`infrabroker-sealed-exec-v2`), and the shim runs it only if **both**
signatures verify against the two halves of **one** pinned key pair. Forging
one then means breaking both algorithms
([THREAT_MODEL](THREAT_MODEL.md) gap #15). The envelope lives 30 seconds, so
the urgency is low, but this is the cheapest place in the system to be
post-quantum: we own both ends.

The format a host accepts is decided by its pinned-key file, never by the
envelope:

| Line in `/etc/infrabroker/envelope.pub` | Verifies |
|---|---|
| `<base64 of 32 bytes>` | v1 envelopes only (an Ed25519 key, the format of every file pinned before v2) |
| `mldsa44-ed25519 <base64 of 1344 bytes>` | v2 envelopes only: the Ed25519 (32 bytes) and ML-DSA-44 (1312 bytes) public keys as **one** token, so the halves of two different pinned keys can never be combined |
| `min-version 2` | nothing; it refuses v1 outright, and the file is rejected if it also pins a v1 key |

The version is bound into the signed bytes: stripping the ML-DSA signature off a
v2 envelope does not make it a valid v1 envelope, and relabelling a v1 envelope
as v2 does not make it valid either.

**What protects a host is refusing v1, not accepting v2.** A forger who can
break Ed25519 simply sends a v1 envelope to any host that still accepts one. A
host is post-quantum only once it pins no v1 key (and `min-version 2` keeps it
that way). `install-shim.sh --check` prints `WARN envelope fmt v1 envelopes are
ACCEPTED` while that is not the case. The warning does not fail the check,
because every host installed before v2 is in that state.

The signer chooses the format **per host** with `"envelope_version": 2` in that
host's policy. The default stays v1, because a shim that predates v2 refuses
every v2 envelope, and it fails closed on a pinned file holding a pair line.
**Rollout order, shim first, then signer:**

1. **Upgrade the shim on every sealed host** (`./deploy/install-shim.sh --accounts
   <acct>`, no key flags). The pinned file is untouched and the host keeps
   accepting v1, so nothing changes yet.
2. **On the signer, create the ML-DSA key** (exactly 32 random bytes, as the
   signer user) and set it next to `envelope_key`. Reload. Hosts still get v1:
   ```bash
   sudo -u infrabroker-signer sh -c \
     'umask 077 && head -c 32 /dev/urandom > /var/lib/infrabroker/signer/envelope-mldsa.seed'
   ```
   ```jsonc
   "envelope_key": "/var/lib/infrabroker/signer/envelope.seed",
   "envelope_mldsa_key": "/var/lib/infrabroker/signer/envelope-mldsa.seed",
   ```
3. **Pin the pair on the host, keeping the v1 key.** Derive the line offline, or
   read it from the signer's log (`sealed exec v2: … envelope key pair`), which
   prints it once a host uses v2:
   ```bash
   broker-ctl envelope pubkey --seed /var/lib/infrabroker/signer/envelope.seed \
     --mldsa-seed /var/lib/infrabroker/signer/envelope-mldsa.seed
   # on the host:
   ./deploy/install-shim.sh --accounts <acct> --add-pubkey - <<< 'mldsa44-ed25519 <base64>'
   ```
   The host now accepts both formats.
4. **Switch the host to v2 on the signer**: `"envelope_version": 2` in its policy,
   then reload. Run a command on it. The step is reversible: remove the field and
   reload.
5. **Wait at least 5 minutes** (`MaxTTL`, so that v1 envelopes already minted
   for the host have expired), then **refuse v1 on the host**:
   ```bash
   ./deploy/install-shim.sh --accounts <acct> --require-v2
   ```
   This removes every v1 key and writes `min-version 2`. From then on the
   installer refuses to pin a v1 key on that host (`--pubkey` and
   `--add-pubkey` keep the directive). `--allow-v1` removes it again, as a
   rollback.

Doing step 4 before step 3 fails closed, it does not downgrade: the host refuses
every command (exit 126, `no v2 key pair … is pinned`, or a signature error
from a pre-v2 shim) until the pair is pinned. The signer also refuses to start
if a host sets `envelope_version 2` and no `envelope_mldsa_key` is configured.
It never falls back to v1 for that host.

**Rotating a v2 key** works like the v1 rotation above, one line per pair. Create
the new seeds, `--add-pubkey` the new pair line, switch both `envelope_key` and
`envelope_mldsa_key`, wait 5 minutes, then collapse with `--pubkey` (the
`min-version 2` latch is kept). Changing either seed changes the pair line. A
new `envelope_key` also changes the v1 key of every host still on v1, so rotate
those hosts' v1 key in the same overlap.

#### Command length on a sealed host

The envelope travels as the SSH exec request and reaches the shim as the
environment string `SSH_ORIGINAL_COMMAND=<envelope>`. Linux refuses `execve` when
any single argument or environment string exceeds `MAX_ARG_STRLEN` (131,072
bytes). sshd's exec of the account's shell would then fail before the shim
runs. The signer therefore caps an envelope at **131,050 bytes** and refuses a
longer one at the preflight with `command too long for a sealed-exec envelope`,
rather than letting it fail at the host. Neither the SSH packet limit
(256 KiB) nor the shim's own `/bin/sh -c` exec of the inner command is
reached first.

Three limits apply to a command, in the order it meets them:

1. The broker accepts at most **65,536 bytes** (64 KiB, `MaxInputLen`) per
   command, whatever it is made of. The exception is `serve-http`: its
   `POST /v1/ssh_run` caps the whole JSON body at 64 KiB and answers a larger
   one with a bare `400 invalid request`, so the longest command it takes
   depends on how the client escapes it (about 10.9 KiB when the command is
   all `<`, `>`, `&` written as `\u003c`-style escapes). The MCP frontends
   are not affected.
2. The request that carries it to the signer (`POST /v1/sign`, direct or through
   the control plane) is capped at **458,752 bytes** (448 KiB), derived from
   the first limit: Go's JSON encoder writes `<`, `>`, `&`, control characters
   and invalid UTF-8 as six bytes each, so 65,536 bytes of command can take
   393,216 bytes of body, and 64 KiB more is kept for the other fields. A
   command within limit 1 never meets limit 2. A request over it is answered
   `413` with `request body too large: the limit is 458752 bytes`. Brokers of
   this version send the command unescaped; the larger limit also covers an
   older broker that escapes. (Before this limit existed the cap was 64 KiB for
   the whole body, so a command made of `<`, `>` or `&` was refused above
   about 10,900 bytes, with an opaque `invalid request`.)
3. The envelope the signer issues is capped at **131,050 bytes** (see above)
   and a longer one is refused at the preflight with `command too long for a
   sealed-exec envelope`.

Only limit 3 depends on the envelope version. The longest command an envelope
can carry (64-character host name, measured by `TestEnvelopeSizeLimit`):

| Command made of | v1 | v2 |
|---|---|---|
| plain characters | 98,059 bytes | 94,818 bytes |
| `<`, `>` or `&` | 16,343 bytes (escaped to 6 bytes each) | 94,818 bytes (v2 does not escape them) |
| control characters | 16,343 bytes | 15,803 bytes |

What works end to end is the smaller of limit 1 and that table:

| Command made of | v1 | v2 |
|---|---|---|
| plain characters | 65,536 bytes (limit 1) | 65,536 bytes (limit 1) |
| `<`, `>` or `&` | 16,343 bytes (limit 3) | 65,536 bytes (limit 1) |
| control characters | 16,343 bytes (limit 3) | 15,803 bytes (limit 3) |

Elevating with `sudo` wraps the command and lowers the envelope figures a little;
a 64 KiB command elevated with `sudo` makes a v2 envelope of about 92 KB. If a
payload does not fit, put it in a file on the host and run that.

---

## 3. Hot reload

The signer re-reads `signer.json` without restarting, atomically replacing the
**hosts policy**, the **Kubernetes clusters**, `command_policies` /
`group_command_policies`, `callers`, `reload_callers`, `trusted_forwarders`,
`sign_rate_limit_per_min`, `end_user_oidc`, `max_ttl_seconds`, `envelope_key`,
`envelope_mldsa_key`, `require_pq_tls` (for new TLS handshakes), and the CA key(s). If the new config is invalid (including a
bad cluster rule, an unreadable `token_file`, or a `ca_cert` that is missing,
empty, unparsable, or holds any non-`CERTIFICATE` PEM block), the previous
state is preserved. `listen`, TLS, `audit_log` / `audit_key` / `audit_pq_key` /
`audit_fail_mode`, `redact`, `state_db`, `monitor_listen`, `max_grant_ttl_seconds` and
`auto_reload_seconds` are read once at startup and require a full restart. A
reload that finds one of them changed in the file keeps the running value **and
says so**: one `reload: warning: <setting> changed in the config but is read
only at startup ...` log line per setting (on `SIGHUP` and the auto-reload too),
and the same text in the `warnings` array of the `POST /v1/reload` answer, which
`broker-ctl reload` prints to stderr. The control plane and the broker
frontends (`serve-http`, `serve-mcp-http`) do not reload at all: every setting
there, including `require_pq_tls`, is read at startup.

```bash
broker-ctl reload          # POST /v1/reload (mTLS) when a signer URL resolves, else SIGHUP
# alternatives:
kill -HUP "$(cat signer.pid)"
./signer.sh restart
```

- **`POST /v1/reload`** (mTLS): only CNs in `reload_callers` may invoke it
  (others → 403). Empty `reload_callers` disables the HTTP endpoint. The
  signer **answers** it: a rejected config comes back as the error.
- **`SIGHUP`**: local reload, bypasses the allowlist. **One-way**: a rejected
  config is logged (`reload (SIGHUP): error: … (keeping previous config)`) and
  audited as `reload-failed`, but nothing reaches whoever sent the signal.

`broker-ctl reload` therefore prefers HTTP whenever a signer URL resolves
(`--url`, `BROKER_CTL_SIGNER_URL`, `broker-ctl.json`, or the `listen` field of
the `--config` signer.json) and only falls back to SIGHUP — with a hint to
confirm via `journalctl -u infrabroker-signer` or `broker-ctl audit show
--outcome reload-failed` — when the HTTP path is unavailable (no URL, missing
mTLS material, 401/403, connection failure). An HTTP 500 is the signer's
verdict on the new config and is reported as such, never masked by a SIGHUP
that would fail the same way silently.

The broker does **not** need a reload: it refreshes `/v1/hosts` every
`hosts_refresh_seconds` for its cached server list. New `ssh_execute` and
`ssh_session_open` calls refresh `/v1/hosts` immediately before building SSH
hops and fail closed if the signer/control-plane cannot provide the current host
view.

Command-policy and target/bastion authorization changes are evaluated by the
signer on every new certificate and on every `ssh_session_exec` preflight.
Existing `mode=exec` sessions therefore start enforcing a new policy on their
next command. Existing `mode=shell` / `mode=pty` sessions are rejected on their
next command once a policy becomes active, because their stateful command stream
cannot be verified per command.
If a host's physical SSH route changes (`addr`, `user`, `host_key`, or `jump`),
already-open sessions are rejected on their next command and must be reopened so
they authenticate to the new route.

---

## 4. broker-ctl

```bash
# Build
go build -o ~/bin/broker-ctl ./cmd/broker-ctl
```

**Global options (before the subcommand):**

```bash
broker-ctl [--config <signer.json>] [--client-config <broker-ctl.json>] <command> [args]
broker-ctl --version [--verbose]     # print the build version
```

`--config` is a **global** option and must precede the subcommand
(`broker-ctl --config /etc/signer.json host list`), consistent with the other
binaries. It defaults to `./signer.json`.

> **Breaking change (v1.15.0):** `--config` no longer works *after* the
> subcommand. Replace `broker-ctl host list --config f` with
> `broker-ctl --config f host list`.

### Client configuration (remote commands)

The remote commands (`reload`, `policy add/remove/grant/grants/revoke`,
`approval list/allow/deny`, `host list --remote`, `cluster list`, `freeze`,
`unfreeze`, `revocations`, `session kill`) need a URL and an mTLS identity. Instead of repeating `--url/--cert/--key/--ca` on every call, put
them in a **client parameters file** (this is client-side config — the service
policy stays in `signer.json`):

```json
{
  "signer":        { "url": "127.0.0.1:9443", "cert": "pki/broker.crt", "key": "pki/broker.key", "ca": "pki/mtls_ca.crt" },
  "control_plane": { "url": "127.0.0.1:7443", "cert": "pki/broker-admin.crt", "key": "pki/broker-admin.key", "ca": "pki/mtls_ca.crt" }
}
```

The relative `pki/*` paths above are the **lab** layout. In the production
per-service install (§8) the admin CLI material is root-only under
`/etc/infrabroker/pki/admin/`, and the seeded `/etc/infrabroker/broker-ctl.json`
points both sections at `pki/admin/admin.{crt,key}` with the shared
`pki/mtls_ca.crt` — no service user can read it and impersonate the admin.

Search order: `--client-config` → `$BROKER_CTL_CONFIG` →
`~/.config/broker-ctl/config.json` (`$XDG_CONFIG_HOME/broker-ctl/config.json`
when that variable is set; the same path on every platform, including macOS) →
`/etc/infrabroker/broker-ctl.json` (the production installer seeds the last one). The current working directory is
**not** searched — an implicit `./broker-ctl.json` could let a planted file
redirect the CLI's mTLS endpoint and CA trust anchor, so a project-local file
must be named explicitly with `--client-config`. Per-parameter precedence:
**explicit flag > env var > file > built-in default**. Environment variables:
`BROKER_CTL_SIGNER_{URL,CERT,KEY,CA}` for the signer section,
`BROKER_CTL_CP_{URL,CERT,KEY,CA}` for the control plane. See
`broker-ctl.example.json`. When a config file omits `cert`/`key`/`ca`, the
built-in `./pki/*` default is resolved relative to that file's directory (not
the current working directory), so a partial file cannot pull the mTLS trust
material from wherever `broker-ctl` happens to run.

### Hosts

```bash
# Add host (with automatic ssh-keyscan)
broker-ctl host add --name web01 --addr 10.0.0.1:22 --user deploy --scan \
  --sudo --pty --groups prod-web --callers broker-1

# Add host with a manual key
broker-ctl host add --name web01 --addr 10.0.0.1:22 --user deploy \
  --host-key "ssh-ed25519 AAAA..." --ttl 120

# Add host with a command policy (allowlist)
broker-ctl host add --name web01 --addr 10.0.0.1:22 --user deploy --scan \
  --policy-mode allowlist --allow "^uptime$,^df -h" --shell-parse

# Add host with command-policy audit mode to collect a baseline before enforcing
broker-ctl host add --name web02 --addr 10.0.0.2:22 --user deploy --scan \
  --policy-mode allowlist --policy-enforcement audit \
  --allow "^uptime$,^df -h,^journalctl "

# Update an existing host preserving its command_policy
broker-ctl host add --name web01 --addr 10.0.0.1:22 --user deploy --force
# (no --policy-* / --allow / --deny flags → CommandPolicy copied from existing entry;
#  no --host-key / --scan → the pinned host_key is kept)

# Update an existing host replacing its command_policy
broker-ctl host add --name web01 --addr 10.0.0.1:22 --user deploy --force \
  --policy-mode denylist --deny "rm -rf"

# List hosts (columns: JUMP, SRC_ADDR, SUDO_USERS, CALLERS, POLICY)
broker-ctl host list

# List the LIVE policy from a running signer over mTLS (GET /v1/policy/hosts;
# the client cert CN must be in reload_callers). Same columns as the local
# view, but reflecting the in-memory state after hot-reloads and grants —
# also the recommended post-deploy end-to-end check.
broker-ctl host list --remote

# Remove host
broker-ctl host remove web01
```

**`host add` flags:**

| Flag | Required | Default | Description |
|---|---|---|---|
| `--name` | ✓ | — | Logical host name |
| `--addr` | ✓ | — | `host:port` of the SSH server |
| `--user` | ✓ | — | Remote SSH account |
| `--host-key` | ✓* | — | Host key (authorized_keys). `-` = read stdin |
| `--scan` | ✓* | — | Fetch the key with `ssh-keyscan` (alternative to `--host-key`) |
| `--principal` | | `host:<name>` | SSH principal in the cert |
| `--ttl` | | `120` | `max_ttl_seconds` |
| `--jump` | | — | Name of the preceding bastion |
| `--source-address` | | — | Bastion egress IP/CIDR |
| `--sudo` | | false | `allow_sudo=true` |
| `--sudo-users` | | — | `allowed_sudo_users` (comma-separated) |
| `--pty` | | false | `allow_pty=true` |
| `--groups` | | — | RBAC groups (comma-separated) |
| `--file-transfer` | | false | `allow_file_transfer=true` (`ssh_put_file` / `ssh_get_file`) |
| `--callers` | | — | CNs allowed on this host (comma-separated) |
| `--bastion` | | false | `allow_as_bastion=true` |
| `--force` | | false | Update if it exists, preserving every field whose flag you don't pass (see note) |
| `--policy-mode` | | — | `allowlist` \| `denylist` \| `off` |
| `--policy-enforcement` | | — (empty = `enforce`) | `enforce` \| `audit`; audit allows commands but emits would-deny / would-require-approval warnings |
| `--allow` | | — | Allowlist patterns (RE2 regex, comma-separated) |
| `--deny` | | — | Denylist patterns (RE2 regex, comma-separated) |
| `--require-approval` | | — | Require-approval patterns (RE2 regex, comma-separated) |
| `--shell-parse` | | false | Parse commands as POSIX sh before evaluating the policy |

\* Either `--host-key` or `--scan` is required to add a new host, but not both;
a `--force` update of an existing host may omit both and keeps the pinned
`host_key`. `--scan` honours the port in `--addr` (and IPv6 literals).

> **Partial update with `--force` (v1.12.6):** a `--force` update starts from
> the existing entry and overrides **only** the fields whose flags you pass; any
> field you omit (sudo, groups, callers, TTL, `command_policy`, …) keeps its
> current value. So `host add --name web01 --addr newip:22 --user deploy
> --force` changes just the address and leaves sudoers/groups/policy and the
> pinned `host_key` intact. A flag set explicitly to empty (`--groups ""`,
> `--sudo=false`) still clears its field. (`--addr` and `--user` are always
> required and thus always written.) Passing `--host-key` or `--scan` on a
> `--force` update replaces the pin, and when the new key differs `broker-ctl`
> prints `warning: host key for "<name>" CHANGED (was <old fp>, now <new fp>)`
> to stderr (with a note when the key came from the unauthenticated
> `ssh-keyscan`): verify the new key out of band before trusting it. Keys `broker-ctl` has no flag for (`sealed_exec`, or a
> key newer than the binary) are carried over verbatim from the existing entry
> rather than dropped (#438).
>
> **Command-policy sub-flags are also merged field-granularly (v1.13.0):**
> passing e.g. only `--require-approval` updates that list and keeps the existing
> `--policy-mode`/`--policy-enforcement`/`--allow`/`--deny`/`--shell-parse`.
> Previously any single policy sub-flag rebuilt the whole `command_policy` from
> flag defaults, silently downgrading the host to `mode:off` (firewall disabled,
> sessions re-enabled).

> **Baseline workflow:** start a candidate firewall with
> `--policy-enforcement audit`, let real `ssh_execute` and `ssh_session_exec`
> traffic run, then inspect warnings in `broker-ctl audit show` and mine
> suggestions with `broker-ctl policy recommend`. Switch to
> `--policy-enforcement enforce` only after reviewing the proposed allow/deny
> rules.

### CA keys

```bash
broker-ctl ca-keys add --name _default --type pem --path pki/ssh_ca
broker-ctl ca-keys add --name prod-web --type akv \
  --vault-url https://myvault.vault.azure.net/ --key-name ssh-ca-web
# ssh-agent — CA key in a YubiKey PIV slot / SoftHSM / TPM (loaded with
# `ssh-add -s <pkcs11.so>`); the only hardware-custody option that supports Ed25519:
broker-ctl ca-keys add --name _default --type agent \
  --public-key-path pki/ssh_ca.pub          # --socket defaults to $SSH_AUTH_SOCK
broker-ctl ca-keys list
broker-ctl ca-keys remove prod-web
```

The **agent** backend keeps the CA private key in a running ssh-agent (no cgo in
the signer, no cloud). `public_key_path` pins which agent key is the CA; the
signer confirms it is present at startup (fail-closed) and re-dials the agent for
each signature. Caveats: the signer's systemd unit needs the agent socket
(`SSH_AUTH_SOCK` in the environment, socket readable by the service user); and a
touch-required policy (`sk-*`, PIV touch) breaks unattended per-operation signing
— use a presence-optional slot for a service CA.

### Callers (group RBAC table)

```bash
broker-ctl callers add --name broker-1 --groups prod-web,staging
broker-ctl callers add --name broker-1 --groups prod-web --force   # update
broker-ctl callers add --name _default --groups platform   # grant unlisted CNs a baseline
broker-ctl callers list
broker-ctl callers remove broker-1
```

`--force` on an existing CN replaces only `allowed_groups`: a hand-set
`self_approve` / `require_verified_end_user` (below) is kept, and `callers list`
shows both flags.

A non-empty `callers` table is already default-deny, so unlisted CNs need no
`_default` entry to be denied. Add `_default` with groups only to *grant* every
unlisted CN a baseline; an explicitly-empty `--groups ""` writes
`allowed_groups: []` (the same deny you get by omitting `_default`).

**In-conversation approval opt-in (`self_approve`, #118).** A caller entry may
carry `"self_approve": true`, which lets that broker CN approve its **own**
`require_approval` commands — the signer otherwise honours `approved` only from
the control plane. It deliberately **waives four-eyes** for that CN and is meant
for a single-operator stdio broker where the same human requests and approves
in the MCP client. Pair it with `approval_via_elicitation: true` on that broker's
config (the broker asks the human via elicitation; on approval it re-signs with
`approved`). In **single-binary** mode the broker is the signer, so
`approval_via_elicitation` alone enables it. Leave both off (the default) to keep
four-eyes and approve through `broker-ctl` / the web UI / the Slack bridge. Each
in-chat decision is audited in the **broker** log as `approval_granted` /
`approval_declined` with `approved_via=elicitation`; in remote mode the
**signer** log additionally records a `self_approved` marker after `issued`
(there is no such record in single-binary mode, where the sign path never
crosses the HTTP handler that writes it).

### Reload

```bash
broker-ctl reload
broker-ctl --config /path/to/signer.json reload   # alternative config (global flag)
```

HTTP (`POST /v1/reload`, mTLS, CN in `reload_callers`) is preferred because
the signer answers it with the outcome; SIGHUP (`--pid-file`) is the fallback
and is one-way — see §3 Hot reload for the asymmetry and how to confirm a
SIGHUP reload actually applied.

### Command policy: explain, recommend, mutate (v1.17.0)

```bash
# Explain a host's composed (group + inline) command policy, evaluate a command offline
broker-ctl policy explain   --host web01 --command 'systemctl restart nginx'

# Mine an audit log for advisory suggestions (read-only — changes nothing).
# The log is verified first with the signer's audit_key seed (as `audit verify
# --key`): lines that are malformed, out of chain or carry an invalid signature
# are skipped and counted, so a "47 human-approved" promote cannot be fabricated
# by whoever can write the file. `--unverified` (chain checks only) must be
# asked for explicitly.
broker-ctl policy recommend --audit signer_audit.log --key pki/signer_audit.seed --min-count 5
#   Policy recommendations (from signer_audit.log, 1203 verified entries, 0 skipped)
#   [PROMOTE]  web01  ^systemctl restart nginx$   47x, 47 human-approved
#   [DEAD]     web01  ^journalctl                  0 matches in window -> review/remove

# Durable change via the validated mutation API (mTLS; CN must be in reload_callers).
# Validated before persist, written atomically, applied in-memory, audited:
broker-ctl policy add    --host web01 --allow '^systemctl status [a-z0-9_.-]+$'
broker-ctl policy remove --host web01 --allow '^journalctl '
```

### Runtime grants: temporary, expiring widening (v1.18.0)

A **grant** widens an allowlist host **for a while** without editing `signer.json` —
it lives in memory and **expires on its own**. Operator-only (mTLS, CN in
`reload_callers`), audited, and **widen-only**: a grant only adds `allow` patterns,
applies only on a host that is **already allowlist-active**, and can never override a
baseline `deny`. Cap the maximum TTL with `max_grant_ttl_seconds` in `signer.json`.

```bash
# Incident: web01 (allowlist) denies 'systemctl restart nginx'. Grant it for 2 hours.
broker-ctl policy grant  --host web01 --allow '^systemctl restart nginx$' --ttl 2h
# → granted on web01: allow "^systemctl restart nginx$" for 2h0m0s (id 42d1..., expires ...Z)

# Verify without running anything (dry-run flips denied -> allowed):
broker-ctl policy explain --host web01 --command 'systemctl restart nginx'   # static view
#   …and from the agent side, ssh_execute --dry_run now reports ALLOWED.

# Scope a grant to one broker CN or one end user (default = host-wide):
broker-ctl policy grant  --host web01 --allow '^systemctl restart nginx$' --ttl 2h --caller broker-1
broker-ctl policy grant  --host web01 --allow '^systemctl restart nginx$' --ttl 2h --end-user alice

# List active grants; revoke early (otherwise it just expires):
broker-ctl policy grants
# ID                         HOST       EXPIRES (UTC)          SCOPE              RULES
# 42d1eabd7c73b474c85e75a7   web01      2026-06-19T14:00:00Z   any                allow[^systemctl restart nginx$]
broker-ctl policy revoke 42d1eabd7c73b474c85e75a7
```

Notes: a grant on a **non-allowlist** host is refused (`409` — it would be a no-op
and would invert the host to default-deny); grants **survive a config reload**, and
with `state_db` set they also **survive a signer restart** (without it they are
dropped — fail-safe, the baseline is more restrictive); every create/revoke is in
the signed audit log (`grant-created` / `grant-revoked`).

### Freezing a subject: the kill switch (#117)

A **freeze** immediately cuts a subject off, and what "cut off" means depends
on the subject kind:

| Subject | Signer-side deny (immediate) | Broker-side kill (next poll) |
|---|---|---|
| `--caller <CN>` | **no new certificate** (`/v1/sign`) and **no connectivity** (`/v1/hosts`); grants and approve-and-learn waivers revoked | every session that broker holds |
| `--end-user <u>` | **no new certificate** (`/v1/sign`, audited `frozen_denied`); grants and waivers revoked. `/v1/hosts` carries no end user, so the broker still lists hosts for them until the next sign fails | all of that user's sessions |
| `--session-id <id>`, `--serial <n>` | none — the signer cannot map an already-issued session or cert to a new request | that one session |

The broker-side kill happens on each broker's next revocation poll
(`revocation_poll_seconds`, default 10s — this is the kill latency for an
established session, including one running a command). Operator-only (mTLS, CN
in `reload_callers`), audited (`frozen` / `unfrozen`; the broker records
`session_killed`).

```bash
# Incident: broker-1 looks compromised. Freeze it — no new access, sessions killed.
broker-ctl freeze --caller broker-1 --reason incident-4821
# → frozen caller=broker-1 (grants revoked: 2)

# Freeze one end user, or one specific live session / certificate:
broker-ctl freeze --end-user alice --reason offboarding
broker-ctl freeze --serial 12345
# (session-id/serial freezes kill matching live sessions on the broker's
# next revocation poll; they do not block NEW issuances — a caller or
# end-user freeze is what turns off the supply of new certificates.)

# Kill a single runaway session by id (sugar for freeze --session-id):
broker-ctl session kill 7f3c...

# List what is frozen; release when the incident is over:
broker-ctl revocations
# KIND         VALUE          FROZEN AT (UTC)       BY      REASON
# caller       broker-1       2026-07-09T06:00:00Z  admin   incident-4821
broker-ctl unfreeze --caller broker-1
```

> **Requires `state_db`.** Freezes are persisted **fail-closed**: with `state_db`
> set they survive a signer restart, and the signer **refuses to start** if it
> cannot load the freeze set (a lost freeze would fail *open*). **Without**
> `state_db` a freeze is volatile (lost on restart), so since v2.0.0
> `broker-ctl freeze` is **refused** unless you pass `--volatile` to accept a
> memory-only freeze — set `state_db` in production.

> **Avoid self-lockout.** Do not freeze the `caller` CN your own tooling or the
> control plane uses, or you cut off the path you administer through. Freezes are
> keyed on the mTLS CN, so a broker sharing a CN with an approver/forwarder is
> affected too. Prefer freezing a narrower subject (`end_user`, `session_id`,
> `serial`) when possible.

### Approvals (mTLS to the control plane, approver cert)

```bash
broker-ctl approval list
broker-ctl approval allow <id>
broker-ctl approval deny  <id>

# Approve-and-learn (v1.18.0): also waive RE-approval for this exact command for a
# while, so it runs without prompting again until the waiver expires for the same
# broker/end-user subject. The signer mints an approval waiver scoped to the
# original broker CN and end user (honoured only because the control plane is a
# trusted_forwarder); it shows up in 'policy grants' and is revocable like any grant.
broker-ctl approval allow <id> --learn --ttl 2h
broker-ctl policy grants            # the waiver appears as waive-approval[^cmd$]
broker-ctl policy revoke <grant-id> # end it early (otherwise it just expires)
```

A waiver only un-gates an **already-allowed** command (it never widens allow/deny),
so it is safe even on a default-allow host that carries a `require_approval` rule. The
waiver is scoped to the approved caller/end-user and elevation, and the TTL is clamped
to `max_grant_ttl_seconds` if that cap is set. Every mint is audited
(`approval-waiver-created`, linked to the originating approval id).

> **Browser UI:** the control plane also serves an approval UI at
> `https://<control-plane>/ui/approvals` (list) and `/ui/approvals/{id}`
> (detail with Approve / Deny and the approve-and-learn TTL). Auth is the
> browser's mTLS client certificate — import an approver cert (CN in
> `approval.callers`) into the browser. Point `approval_url_template` at
> `https://<control-plane>/ui/approvals/{id}` so Teams/webhook notification
> links land on the request page.

`approval.timeout_seconds` in `control-plane.example.json` controls both halves of
the approval lifecycle: a pending request must be decided before that TTL elapses
from creation, and an approved request must be collected by the broker before the
same TTL elapses from the decision. Approved requests are consumed once.

### Approve from chat: the approval bridge (Slack)

`cmd/approval-bridge` posts pending approvals to a chat platform with **Allow /
Deny buttons** and relays the decision back — approvers act without leaving chat
or opening the web UI. It is **outbound-only** (polls the control plane's mTLS
`GET /v1/approvals`, connects out to the platform), so nothing with approval
authority becomes internet-facing, and it decides with its **own approver CN**,
leaving the control plane's consumed-once guard unchanged. Because it decides
with the bridge CN, the control plane's four-eyes guard can't see the human who
clicked; configure `--identity-map` (below) to have the bridge enforce four-eyes
for the platform path itself.

**Slack (Socket Mode):**

1. Create a Slack app; enable **Socket Mode** and generate an **app-level token**
   (`xapp-…`, scope `connections:write`).
2. Add bot scope `chat:write`, install to the workspace, take the **bot token**
   (`xoxb-…`), and invite the bot to the approvals channel.
3. Give the bridge an **approver mTLS cert** whose CN is in the control plane's
   `approval.callers` — a dedicated CN, distinct from any broker.
4. Run it (tokens via env, never flags):

```bash
SLACK_BOT_TOKEN=xoxb-… SLACK_APP_TOKEN=xapp-… \
  approval-bridge --cp-url 127.0.0.1:7443 \
    --cert pki/approver.crt --key pki/approver.key --ca pki/mtls_ca.crt \
    --slack-channel C0123456789 \
    --identity-map pki/slack-identities.json   # optional; enables four-eyes (below)
```

5. **(Recommended) Enforce four-eyes with `--identity-map`.** Point it at a JSON
   object mapping each **Slack user id** to the **end-user identity** (the OIDC
   identity that appears as `end_user` on the request) it belongs to:

   ```json
   { "U0123ABC": "alice@corp.com", "U0456DEF": "bob@corp.com" }
   ```

   With the map set, the bridge **refuses an Approve whose clicker maps to the
   request's originating end user** (`BRIDGE_IDENTITY_MAP` is the env equivalent).
   The guard fails **open**: a click by an unmapped user, or on a request with no
   `end_user`, is relayed as before — so the map is a strict, opt-in improvement,
   not a lockout. A request from a broker outside the control plane's
   `trusted_forwarders` arrives with its asserted end user **stripped** (#451),
   so it counts as "no `end_user`" here and the guard cannot attribute its
   originator; the card shows `user (asserted by an untrusted broker, dropped)`
   so the approver knows. Put every broker whose end users the map names in
   `trusted_forwarders`, or the guard never applies to their requests. Without it the bridge behaves as it always has (the documented
   residual). The map is validated at startup, and a malformed file stops the
   bridge: a duplicate key, an empty key or an empty identity value is rejected
   (it would otherwise silently exempt that user), and Slack ids are
   upper-cased so a lowercase id still matches. Keep the map in sync with your directory; a stale entry only means a
   self-approval it no longer recognises slips through, never a false denial of a
   legitimate approver.

**Masked or truncated commands are deny-only in chat.** The card shows the
command after the built-in redaction patterns and bounded to 2000 bytes. When
either changed it — something on the command line matched a secret pattern, or
it was too long — the card has **no Approve button**: only Deny, plus a note to
review the full command in the control plane's approval UI (`/ui/approvals`) or
with `broker-ctl approval list`, and approve it there. This applies to **any**
masking, including an ordinary inline secret such as `--password=…` or
`DB_PASSWORD=…`: the approver must see exactly what they approve, so a command
carrying a secret is approved in the UI, never from chat. The bridge also refuses an
Approve for any request it did not post with an Approve button, so a stale or
forged click cannot approve it; Deny always works (#829).

**Failure behaviour.** The bridge only posts a card while its Socket Mode link
is up — a card whose buttons could not reach the bridge is withheld and retried
on the next poll. The link counts as down from the moment slack-go starts
reconnecting (a dropped WebSocket, a ping timeout or a Slack-requested
disconnect; the library surfaces all three only as the reconnect itself) until
it reports `connected` again, and the bridge logs every connection-state change
(`connected`, `link lost, reconnecting (connection N, attempt M)`,
`connection error … retrying in <backoff>`, `rejected the app-level token`) so a
bad `SLACK_APP_TOKEN` is visible at startup. Recoverable
connect errors are retried with backoff; a **permanent** failure (`invalid_auth`
/ `token_revoked` on a rotated app-level token, an HTTP 404) stops the bridge
and the process **exits non-zero** rather than polling on with buttons that do
nothing — run it under a supervisor with `Restart=on-failure` and rotate the
token to recover. A `SIGINT`/`SIGTERM` stop exits 0.

**Teams:** an in-card Allow/Deny button is a **deferred** adapter — Teams needs a
Bot Framework bot with a *public inbound* endpoint (it can't present a client
cert and Incoming Webhooks don't support `Action.Submit`), which reintroduces the
friction Slack's outbound-only Socket Mode avoids. Meanwhile **Teams approval
works today**: set `notifier: "teams"` and point `approval_url_template` at
`https://<control-plane>/ui/approvals/{id}` — the card's "View request" link
lands the approver on the mTLS web UI to decide.

> **Trust note.** The bridge decides with one approver CN, so "who may approve"
> moves partly to **chat channel membership**, and approver attribution in the
> audit is **bridge-asserted** (bridge CN + platform user id) — see
> [THREAT_MODEL](THREAT_MODEL.md). `--identity-map` restores **four-eyes** (an
> originator can't approve their own request in chat) but not cryptographic
> attribution. For a single operator, the in-conversation elicitation approval
> (above) avoids the bridge; for per-human attribution, approve via `broker-ctl`
> or the web UI (per-human mTLS certs).

### Action budgets: rate limits + behavior guardrails

Beyond *what* an agent may run (the command policy) and *whether* a human must
approve it, infrabroker bounds *how much* an agent may do — a budget over its
actions per window, so a hijacked or runaway agent is throttled and its
deviations surface. Two independent, opt-in layers:

**Signer — per-CN sign budget.** `sign_rate_limit_per_min` in `signer.json` caps
`POST /v1/sign` requests per authenticated broker CN (token bucket: burst up to
the cap, then continuous refill). Excess gets `429` + `Retry-After`; these
rejections are deliberately **not** audited, so the tamper-evident log cannot
become a flooding amplifier. The same bucket also caps the audited `*-denied`
records a non-admin CN can force on the admin endpoints (`/v1/reload`, policy
read/mutation, grants): past the budget it gets `429` and no record. Off by
default — set it in production.

Behind the control plane the signer sees one mTLS peer — the control plane —
so this bucket is **per control-plane CN**, shared by every broker behind it,
not per broker. Size it for the aggregate traffic, and use the control plane's
`behavior.rate_limit_per_min` (below) for per-broker / per-end-user budgets.
The control plane relays a signer `429` to the broker as `429` with the
signer's `Retry-After`, likewise **unaudited**; it is counted in
`controlplane_signer_rate_limited_total` (#662).

**Control plane — per-subject behavior budget.** The `behavior` block budgets and
watches each agent's activity. The subject is the broker CN, or `<CN>:<end_user>`
when that CN is a `trusted_forwarder`.

```json
// control-plane.json
"behavior": {
  "mode": "enforce",               // off | observe | enforce
  "rate_limit_per_min": 60,        // per-subject operation budget (1-min sliding window)
  "max_distinct_per_subject": 128, // bound on tracked hosts / command fingerprints
  "subject_ttl_minutes": 60,       // evict a subject idle this long
  "max_subjects": 4096             // cap tracked subjects (LRU eviction)
}
```

- `observe` audits deviations (`anomaly`) but never blocks — run it first to
  learn a baseline, then switch to `enforce`.
- `enforce` **denies** a subject over `rate_limit_per_min` with `429` (blocked
  attempts are still counted, so a flood cannot evade the cap **within one
  control-plane process** — see the replication note below), and **escalates
  to human approval** on a deviation from the agent's pattern: the subject's
  first request sets the baseline, and a *subsequent* host it has not used or a
  *novel* command (first-token fingerprint) is flagged — so the human is asked on
  the **first deviation**, not after N. A novel value is learned only once its
  approval is granted, so a repeated unapproved anomaly stays anomalous. Novelty
  tracking is bounded: past `max_distinct_per_subject` it degrades to "seen"
  rather than emitting unbounded escalations.

**Both layers are per process, and that is a deliberate decision, not an
oversight** ([#295](https://github.com/luisgf/infrabroker/issues/295),
[#297](https://github.com/luisgf/infrabroker/issues/297)). Behind N replicas:

| | Degradation with N replicas |
|---|---|
| `sign_rate_limit_per_min` (signer) | Buckets are in-memory per signer process, so the fleet admits up to **N×** the configured cap. Size it as `desired_total / N`, or put a global limiter in front. |
| `rate_limit_per_min` (control plane) | Same **N×** multiplication — including the blocked attempts that make a flood non-evasive within one process. |
| Novelty baselines | Each replica sees only its slice of traffic, so a host that is "known" on A is "new-host" on B: **spurious escalations**, and a value learned on the replica that handled the approval stays novel on the other N−1 — the same anomaly can be re-escalated once per replica. |

The decision is to accept this and state it, rather than take a shared datastore
into the approval path: **behaviour guardrails are a detection layer, not the
containment boundary.** Containment is the signer's command policy and the
approval gate, both of which are authoritative regardless of replica count. If
you need a hard global cap or a single baseline, that is the shared-backend work
in [docs/HA.md](HA.md) — and today the supported deployment is one instance per
service anyway.

The contrast with network-layer tools is the point: a mesh/VPN budgets what an
agent can *reach*, and an LLM gateway (e.g. NetBird's Agent Network) budgets what
it *spends* on model calls; infrabroker budgets the **actions themselves** — how
many operations, and any drift from the agent's established pattern — because
every action is individually inspected and signed. Budgets over actions are only
possible at the layer that sees each action.

> **Future — per-operation-class caps (build with demand).** A natural extension
> is budgeting per *class* of operation (sudo executions, mutating Kubernetes
> verbs, file transfers) rather than uniformly. Design, if it is built: it lives
> in the control plane's `BehaviorConfig` (keeping budget state off the signer,
> which holds only grants, freezes and rate buckets), in-memory like the current
> tracker (restart resets the
> baseline), exhaustion **denies with `429`** and never auto-escalates (an
> exhausted budget is not an anomaly, and flooding the approval queue would be an
> amplification vector), and is audited edge-triggered. File-transfer
> classification needs a new wire field, so it bundles with the next protocol
> revision. Not built yet — open an issue if you need it.

### Audit

```bash
# Follow the broker log live (shows the last 20 lines first)
broker-ctl audit tail --log audit.log
broker-ctl audit tail --log audit.log -n 50

# Follow the signer log (certificate issuances)
broker-ctl audit tail --log signer_audit.log

# Filter (host, caller, outcome, date; combinable)
broker-ctl audit show --log audit.log --host web01
broker-ctl audit show --log audit.log --outcome denied
broker-ctl audit show --log signer_audit.log --outcome issued --since 2026-06-05
broker-ctl audit show --log audit.log --host db01 --outcome denied --limit 20

# JSON for jq pipelines
broker-ctl audit show --log audit.log --outcome denied --json | jq .
broker-ctl audit show --log audit.log --json | jq 'select(.serial==1042)'

# Verify the hash chain
broker-ctl audit verify --log audit.log
broker-ctl audit verify --log signer_audit.log

# Verify chain + Ed25519 signatures
broker-ctl audit verify --log audit.log        --key pki/audit.seed
broker-ctl audit verify --log signer_audit.log --key pki/signer_audit.seed

# Verify the WHOLE chain across rotated segments (<log> plus <log>.<timestamp>),
# checking cross-file linkage so a dropped earliest/interior segment is detected
# (dropping the newest records or newest segment(s) is NOT: compare with the
# off-host copy).
# Single-file verify accepts the first prev_hash as an unchecked seed; --all does not.
broker-ctl audit verify --log audit.log --all --key pki/audit.seed

# With audit_pq_key set: also verify the hybrid post-quantum checkpoints and
# report the last PQ-protected seq (see below)
broker-ctl audit verify --log audit.log --all --key pki/audit.seed --pq-key pki/audit_pq.seed
```

#### Post-quantum audit checkpoints (`audit_pq_key`)

Every audit record is signed with Ed25519. That signature is the one in the
system that must hold for years, and a future quantum computer that can forge
Ed25519 could rewrite a suffix of the chain and re-sign it; the SHA-256 links do
not stop that (THREAT_MODEL gap #15). `audit_pq_key` adds periodic **hybrid
checkpoints**: a small record over the chain head (`seq`, the SHA-256 of that
record's line, the time, and the cadence promises `every` and `period_ms`)
signed with **both**
the Ed25519 `audit_key` and an ML-DSA-65 key, valid only if both signatures
verify. Because the chain is hash-linked, one checkpoint protects every record
up to its head, so only checkpoints carry the 3.3 KB ML-DSA signature.

- **Opt-in.** Without `audit_pq_key` nothing changes; each service logs
  `audit_pq_key not set: the audit log is signed with Ed25519 only` at startup.
  `infrabroker init` generates `pki/signer_audit_pq.seed` and
  `pki/audit_pq.seed` and sets them in the configs it writes. On an existing
  install, create the key once per service next to its `audit_key`, with the
  same owner and mode, and restart (the `deploy/` layout shown):

  ```bash
  sudo sh -c 'umask 027 && head -c 32 /dev/urandom > /etc/infrabroker/pki/signer/signer_audit_pq.seed &&
    chown root:infrabroker-signer /etc/infrabroker/pki/signer/signer_audit_pq.seed'
  # signer.json: "audit_pq_key": "/etc/infrabroker/pki/signer/signer_audit_pq.seed"
  ```

  It applies to the signer's, the broker's and the control plane's audit logs
  (each has its own `audit_pq_key`). The first checkpoint, at startup, covers the
  whole existing history.
- **Where they go.** `<audit_log>.checkpoints`, one JSON object per line, `0600`
  like the log. On rotation the closing segment gets a checkpoint over its last
  record and its sidecar is renamed with it (`<log>.<timestamp>.checkpoints`). The
  log lines themselves are unchanged, so older `broker-ctl` versions still verify
  the log (they ignore the sidecar). **Ship and retain the sidecars with the
  segments** (`audit.log*` already matches them) and prune them together.
- **When.** At startup on a non-empty log (or after the first record on an
  empty one), every `audit_checkpoint_entries` records (default 1000), before a
  rotation, on a clean shutdown, and on time: no record stays uncovered longer
  than `audit_checkpoint_seconds` (default 900) after the previous checkpoint.
  Records that arrive within that period are checkpointed when it ends, even if
  the log then goes quiet, and the first record after a quiet period is
  checkpointed as it is written. A log with nothing uncovered gets no
  checkpoint. A failed checkpoint write never fails the audited action (the
  record is already durable): it logs a warning, counts
  `audit_checkpoint_failures_total`, and is retried on the next record and
  every 10 seconds.
- **Verifying.** `--pq-key` takes the ML-DSA seed and needs `--key` (both
  signatures are checked). The output states the newest record a valid
  checkpoint covers and how many records after it rest on Ed25519 alone. It
  **fails** when a checkpoint matches no record (a covered record was rewritten,
  or the log truncated below it), when more than `every` records pass between
  two checkpoints or after the last one, when a rotated segment does not end on
  a checkpoint (`--all`), when a checkpoint has only one valid signature or
  does not sign its period, when no checkpoint covers the log at all (a log
  older than `audit_pq_key` must be verified without `--pq-key`), and when
  records follow the newest checkpoint although its signed time plus its
  signed period plus a **2-minute grace** (clock skew, a checkpoint in
  progress) has passed. The verifier trusts only the ML-DSA-signed checkpoint
  time and its own clock for that, never the records' timestamps.
- **An overdue tail.** That last error reads *"a healthy writer would have
  checkpointed them by now"*. It has three causes, and the message lists them.
  **Checkpoints were removed** to hide rewritten records: treat the records
  after the reported `seq` as suspect and compare them with the off-host copy.
  **The service stopped uncleanly** (crash, `kill -9`, power loss) and has not
  been started since: the records after the last checkpoint wait for the
  startup checkpoint of its next run. Check the service (`systemctl status`),
  then start it; it checkpoints the tail as it finds it, and verification
  passes again. That tail rests on Ed25519 alone until then, so keep the
  off-host copy of that period. **Checkpoint writes are failing** (a full disk,
  permissions on the sidecar): see the warning in the service log and
  `audit_checkpoint_failures_total`, fix the cause, and the next attempt
  (within 10 seconds) covers the tail.
- **A copy of a live log** taken earlier (an archive, a backup, a file pulled
  for an investigation) legitimately ends in records that had no checkpoint
  yet when it was copied. Verify it with `--accept-stale-tail`: the run then
  passes and prints that the tail was **accepted on request**. Do not use the
  flag on the live log: there the default, strict, is the check.
- **What it does not cover.** The records appended in the last
  `audit_checkpoint_seconds` + 2 minutes before verification rest on Ed25519
  alone: an attacker who can forge Ed25519 can rewrite them, or remove the
  checkpoints of that window and rewrite what follows the newest one left,
  undetected. Anything older is covered by a checkpoint, or reported. A
  consistent truncation of the log *and* its sidecar back to a checkpoint,
  with no record after it, is not detectable locally however old that
  checkpoint is (gap #14: compare with the off-host copy). `--accept-stale-tail`
  gives up the time check for that run, leaving only the `every` bound.
- **Key custody.** Treat `audit_pq_key` like `audit_key`: owner-only, backed
  up, archived with the log, and never rotated (it signs the history).

#### Exporting the audit log to WORM / SIEM

The audit trail is a local append-only JSONL file — one Ed25519-signed,
hash-chained entry per line — plus `/metrics`. To retain it off-host in immutable
(WORM) storage and/or feed a SIEM, run a standard log shipper as a **sidecar**
that tails the file. infrabroker deliberately does **not** push logs itself, so a
slow or unreachable SIEM can never block an action: the local file stays the
fail-closed source of truth, and the shipper only reads it.

Two distinct goals, best served by two sinks:

- **WORM archive (authoritative).** Ship to **S3 Object Lock** (or GCS retention)
  so a host compromise cannot delete or rewrite already-exported records. Combined
  with the per-entry signatures and hash chain, the archive is both
  **tamper-proof** (Object Lock) and **tamper-evident** (the chain): pull a copy
  back and run `broker-ctl audit verify --all --key <seed>` to prove it is intact.
  Because a hash chain cannot reveal that its **newest** records are missing
  (tail truncation verifies clean, THREAT_MODEL gap #14), the shipped copy is also
  your completeness check: compare its last `seq`/hash against the local log.
- **SIEM (search / alerting).** Ship to **syslog / Loki / a generic HTTP sink**
  for dashboards and alerts on `outcome=denied`, `anomaly=…`, `approved_by=…`.
  Best-effort operational visibility, not the authoritative copy.

What to ship, and how:

- **Include the rotated segments.** Rotation renames the file to
  `<log>.<YYYYMMDDTHHMMSSZ>` (with a `.<n>` suffix on same-second collisions), so
  glob `audit.log*` to follow the live file and every segment. The same glob
  picks up the post-quantum checkpoint sidecars (`*.checkpoints`, with
  `audit_pq_key`); ship them too, since `verify --pq-key` needs them. Exclude the
  audit-repair quarantine file `<log>.corrupt-*` — it is quarantined, not part of
  the chain.
- **Ship each line verbatim and in order.** Do not parse-and-re-encode the JSON or
  reorder lines: each line carries its own signature and links to the previous via
  `prev_hash`, so byte-exact lines in sequence are what `audit verify` checks.
- **Secrets are already redacted** before an entry is signed, so no secret
  material leaves the host (see the `redact` config).
- **Give the shipper read access to the log files and nothing else.** The
  shipped units create the audit log `0600`, owned by the per-service user,
  inside a `0750` `StateDirectory` with `UMask=0077`, so a shipper under its
  own uid (the Debian/RPM Vector packages run as `vector`) gets `EACCES` on
  every include glob — and `vector validate` does not catch that. The shipper
  is a third-party process with outbound network access and the S3/SIEM
  credentials, so treat it as a reader of the log, never as a peer of the
  service (it is **not** in the trust table of `THREAT_MODEL.md` as anything
  more). In order of preference:
    1. **Run it as root inside its own unit with the state directories
       bind-mounted read-only** (`BindReadOnlyPaths=/var/lib/infrabroker/signer`
       and so on in a `[Service]` drop-in). A shipper bug or compromise can then
       read the chain but cannot touch it, and it holds none of the service's
       secrets.
    2. **Do NOT run it as the service user.** `User=infrabroker-signer` looks
       like the least privilege, but that user is the *owner* of
       `/var/lib/infrabroker/signer` and a member of the `infrabroker` group:
       the shipper would read the signer's mTLS private key and audit seed
       (`pki/signer/`, `0640 root:infrabroker-signer`), a `pem` CA key, and
       could **write** `signer.json` (the policy, picked up by `reload` /
       `auto_reload_seconds`) and `state.db` (grants) — i.e. forge the audit
       chain, impersonate the signer and rewrite who may reach what. That is
       the exact exposure the per-service layout exists to prevent. The same
       holds for `-control-plane` and `-mcp-http`.
    3. **Never widen the log or directory mode** to make it readable by
       another uid — same reason.

A ready-to-adapt **Vector** reference for the S3-Object-Lock + syslog/Loki pattern
is in `deploy/vector.example.toml` — validate it with `vector validate` first. The
same sidecar pattern works with any shipper (Fluent Bit, Filebeat, Promtail,
rsyslog).

#### Recovering a torn audit log (signer won't boot)

The signer is **fail-closed** on audit-log corruption. If a crash or power loss
tears the *final* record mid-write (a truncated, unparseable trailing line), the
signer refuses to start — you will see a fatal
`audit: restoring audit chain: parsing last log entry: …` — rather than silently
continuing over a gap. On a tamper-evident, hash-chained log a truncated tail is
indistinguishable from a truncation attack, so recovery is a deliberate operator
action, never automatic:

```bash
# 1. Inspect what would be dropped (dry-run — makes NO changes):
broker-ctl audit repair --log /var/lib/infrabroker/signer/signer_audit.log

# 2. (optional) confirm the kept prefix's signatures are intact first:
broker-ctl audit repair --log signer_audit.log --key pki/signer_audit.seed

# 3. Apply: quarantine the torn bytes to <log>.corrupt-<timestamp> and truncate
#    the log to the last well-formed record so the signer can boot. The hash
#    chain continues from there; keep the quarantine file for forensics.
broker-ctl audit repair --log signer_audit.log --apply
```

`repair` only ever removes a contiguous corrupt *suffix*. If it finds a malformed
record *before* a well-formed one (mid-file corruption, which does not block
startup because the signer reads the last line), it refuses and points you to
`audit verify` to investigate.

Because the log's directory is owned by the service user while `repair` runs as
root, it refuses a `--log` that is a symlink, a hard link or not a regular file, and with
`--apply` it refuses (changing nothing, the log is not truncated) if anything —
a file or a symlink — already exists at the `<log>.corrupt-<timestamp>` name;
inspect and remove that entry, or simply re-run a second later.

#### Actions failing with "audit unavailable" (fail-closed audit)

Since v2.0.0 the signer and broker are **fail-closed on audit writes** by default
(`audit_fail_mode: "closed"`): if the audit log cannot be written, the signer
issues no certificate and the broker withholds the result, both returning
`500 "audit unavailable"`; the control plane applies the same default to its
approval path, answering `503 "audit log unavailable"` to an allow decision or
a grant it cannot record. This is the honest availability trade — a full or
unwritable audit disk stops actions until it is resolved. When operations start
failing with that error:

```bash
# 1. Confirm it is the audit sink: the metric jumps and the process log carries
#    "audit unavailable, denying action" / "…withholding result".
curl -s http://127.0.0.1:9160/metrics | grep -E 'audit_(append_failures|blocked)_total'

# 2. The usual cause is a full or read-only filesystem under the audit path.
df -h /var/lib/infrabroker/signer   # and .../broker
journalctl -u infrabroker-signer -n 50

# 3. Free space / fix permissions / rotate off old segments, then actions resume
#    automatically (no restart needed — the next Append self-heals).
```

Break-glass: if you must keep operating while fixing the disk, set
`audit_fail_mode: "open"` and **restart** the service (this setting is read at
startup, not hot-reloaded) — actions then proceed with only a logged warning and
the trail has a gap for that window. Revert to `closed` and restart once healthy.
Usually unnecessary: once the disk is fixed the next `Append` self-heals and
actions resume with no config change.

See [USAGE.md § 7](USAGE.md#7-reviewing-audit-logs) for the full audit-review
guide (jq recipes, field reference, chain-integrity details).

### Version

Every binary reports its build version. Short by default (script-friendly),
detailed with `--verbose`:

```bash
broker-ctl --version            # e.g. v1.15.0
broker-ctl --version --verbose  # version + Go toolchain + os/arch + VCS revision
broker-ctl version              # equivalent subcommand form
broker-ctl version --verbose

signer --version                # same flags on every binary
infrabroker --version --verbose
```

The version is injected from the git tag at build time (`make build`); a plain
`go build` falls back to the module version or the VCS revision recorded by the
Go toolchain, so it is never a stale hard-coded string.

---

## 5. Local PKI

Generated locally — **never commit `pki/` to git** (it holds private keys).

| File | Description | Rotate when |
|---|---|---|
| `pki/ssh_ca` | SSH CA private key (Ed25519) | CA rotation |
| `pki/ssh_ca.pub` | SSH CA public key | — (copy to hosts as `TrustedUserCAKeys`) |
| `pki/mtls_ca.{key,crt}` | TLS CA (self-signed, 10y) for broker↔signer mTLS | 2036 |
| `pki/signer.{key,crt}` | Signer server cert (SAN: 127.0.0.1, localhost) | 2036 |
| `pki/broker.{key,crt}` | Broker client cert (CN=broker-1) | 2036 |
| `pki/audit.seed` | Ed25519 seed for the broker log | do not rotate (breaks the chain) |
| `pki/signer_audit.seed` | Ed25519 seed for the signer log | do not rotate (breaks the chain) |
| `pki/audit_pq.seed`, `pki/signer_audit_pq.seed` | ML-DSA-65 seeds for the post-quantum audit checkpoints (`audit_pq_key`) | do not rotate (they sign the history) |

> Production CA custody belongs in an HSM/KMS/Secure Enclave. The seam is ready:
> `ca.LoadCAFromPEM` returns an `ssh.Signer`; replace it with
> `ssh.NewSignerFromSigner(kmsClient)` (AKV already supported — see
> ARCHITECTURE.md § Multi-CA).

### Rotating keys and certificates

The system issues *ephemeral* SSH credentials, but its own control-plane PKI is
long-lived and must be rotated deliberately. There is no automation for this yet
— follow these procedures.

**SSH CA key (`pki/ssh_ca`).** Hosts pin it via `TrustedUserCAKeys`, so rotation
needs a transition window where both the old and new CA are trusted:

1. Generate the new CA key and add it to `signer.json` as a **per-group** CA
   (`ca_keys`, see ARCHITECTURE.md § Multi-CA) or stage it alongside the current
   `ca_key`.
2. Distribute the new public key to every managed host, appending it to the
   `TrustedUserCAKeys` file (a host may trust multiple CA keys — keep both lines
   during the transition). Reload `sshd` (`systemctl reload sshd`).
3. Switch issuance to the new CA (point the host group at the new `ca_keys`
   entry, or replace `ca_key`) and `broker-ctl reload` the signer.
4. Once all live certificates signed by the old CA have expired (≤ `max_ttl`,
   i.e. minutes), remove the old public key from every host's
   `TrustedUserCAKeys` and reload `sshd`.

Multi-CA (v1.11.0) makes step 1–3 per host group, so you can rotate one group at
a time instead of the whole fleet.

**mTLS PKI (`pki/mtls_ca`, `signer.crt`, `broker.crt`, control-plane cert).**
These are self-signed with a 10-year validity, which is itself a long-lived
credential. To rotate the issuing `mtls_ca` (the higher-impact case):

1. Generate a new `mtls_ca` and issue new server/client certs from it.
2. During transition, configure each service's `client_ca` to trust **both** the
   old and new CA (concatenate the two CA PEMs into the file referenced by
   `client_ca`). Restart the services (TLS config is not hot-reloaded).
3. Roll out the new client certs (`broker.crt`, control-plane cert) and server
   certs (`signer.crt`).
4. Remove the old CA from the `client_ca` bundles and restart.

To rotate only a leaf cert (e.g. a compromised `broker.crt`) without changing the
CA: issue a new cert from the existing `mtls_ca`, deploy it, and — because there
is no CRL on the mTLS path — rely on the broker CN allowlists (`callers`,
`allowed_callers`, `reload_callers`, `trusted_forwarders`) to deny the old CN if
it must be revoked before expiry.

> **Audit seeds are not certificates and must not be rotated** — replacing
> `pki/*.seed` breaks the hash/signature chain of existing logs (see the table
> above). Archive the seed with the log if you ever retire a log file.

---

## 6. Reference config files

| File | Purpose |
|---|---|
| `config.json` | Active broker config (remote mode) |
| `config.example.json` | Reference with local + remote modes; `allow_sudo`/`allow_pty`/`command_policy`/`approval_wait_seconds` |
| `signer.json` | Active signer config (single source of truth for hosts) |
| `signer.example.json` | Reference with per-host `allow_sudo`/`allowed_sudo_users`/`allow_pty`/`groups`/`command_policy` + `callers` + `trusted_forwarders` |
| `control-plane.example.json` | Control plane reference: `signer` block, `sign_callers` (broker/approver role separation), `approval` (notifier/callers/timeout), `behavior`, `trusted_forwarders`, mTLS |
| `broker-ctl.example.json` | Client parameters for the remote `broker-ctl` commands (`signer` / `control_plane` URL + mTLS cert/key/ca); see §4 |
| `deploy/sshd_config.snippet` | `sshd_config` fragment + NOPASSWD sudoers for managed hosts |

### Common operational notes

1. **The signer must be running** before the broker / MCP client starts.
2. **`hosts_refresh_seconds`** is optional and defaults to 300 (5 min) when
   absent or `0` — already production-appropriate. It is not set in the shipped
   example configs. Lower it (e.g. `30`) only in development to pick up
   host-list changes from the signer faster.
3. To use **elevation** on a real host: set `allow_sudo: true` in `signer.json`,
   reload the signer, and configure NOPASSWD sudoers on the host. Verify with
   `ssh_execute(server, "id", sudo=true)`.
4. To use **PTY**: set `allow_pty: true` and reload. Use `ssh_execute(..., pty=true)`
   (one-shot) or `ssh_session_open(server, mode="pty")` (interactive).
5. To use **group RBAC (broker mTLS)**: add `"groups"` per host and a `callers`
   section. Issue a new CN signed by `pki/mtls_ca.crt` for each restricted broker
   and add it to `callers`. Include any bastion in the same groups.
6. To use the **HTTP+OAuth frontend** (`infrabroker serve-mcp-http`): configure the
   `oauth` block and `resource_url` in `config.json`. Provide `server_cert`/
   `server_key` (no `client_ca` — auth is the bearer token). For per-user RBAC
   add `"groups_claim": "groups"` and the `groups` field on the relevant hosts.
7. **Physical broker/signer separation** (different machines) requires a new SAN
   on the signer cert with the real IP/hostname, and updating `config.json` with
   that URL.
8. **Broker/approver role separation (control plane):** the signing path
   (`/v1/sign`, `/v1/hosts`, `/v1/sign/result`) is restricted to brokers. List the
   broker CNs in `sign_callers`; with no list, a CN in `approval.callers` is denied
   the sign path (an approver is not a broker). This stops an approver certificate,
   signed by the same `client_ca`, from originating signing requests.
9. **Config is strictly validated at load:** an unknown or misspelled key
   (e.g. `sign_caller` instead of `sign_callers`) is rejected at startup/reload
   rather than silently ignored, so a typo cannot quietly leave a setting open.
   `_*` comment keys and the reserved `_default` group are still accepted.
10. **Remote mode warns about ignored local-mode fields:** unlike a typo, a
    *known* field the active mode ignores still passes strict validation. When the
    `signer` block is set (remote mode), a `ca_key`/`ca_keys`, `command_policies`,
    or any per-host policy field (`command_policy`, `allow_sudo`, `principal`, …)
    is dead weight — the host inventory and policy come from the signer. The
    broker logs one aggregated startup warning naming them, so a present-but-
    inactive policy is never mistaken for an enforced one (the same error class
    as the `_default` firewall gap, #82).
11. **Configs accept JSONC** (#183): every config file (`config.json`,
    `signer.json`, `control-plane.json`, `broker-ctl.json`) may carry `//` and
    `/* */` comments and trailing commas — now the canonical way to annotate a
    config. Plain JSON keeps loading unchanged, and the legacy `_*` comment keys
    keep working (deprecated in favour of real comments). Malformed JSONC fails
    closed like any other parse error, on startup and on every reload path.

### Per-agent identity: OAuth2 client_credentials

The HTTP frontend authenticates every request with an OIDC bearer token and keys
audit + per-user RBAC on the token's identity. Give **each AI agent its own IdP
identity** the way a human gets one — an OAuth2 **client_credentials service
account**, one client per agent. Its actions are then attributed to it, its RBAC
groups gate which hosts it reaches, and revoking access is disabling the client
in the IdP. No infrabroker change is needed — the verifier is claim-agnostic (the
`ClientCredentials` cases in `internal/oauth/verifier_test.go`); it is IdP
configuration. Three non-obvious bits (Keycloak; reproducible lab
`lab/run_oauth_lab.sh`):

- **`"user_claim": "azp"`** in the frontend `oauth` block. In a Keycloak
  client_credentials token `sub` is the service-account **UUID**; `azp` carries
  the client id — the stable, human-meaningful identity you want in the audit log
  and RBAC. **Only on a frontend dedicated to client_credentials agents.** The
  verifier applies the one `user_claim` to every token, and in an
  authorization-code (human) token `azp` is the *application's* client id: every
  human signing in through the same client would collapse into one audit
  identity, one cert `user=`, one kill-switch freeze subject (groups RBAC still
  follows each human's groups; attribution does not). A mixed population needs
  either a separate frontend (its own `oauth` block) per population, or a claim
  that is per-identity on both flows — e.g. Keycloak's `preferred_username`,
  which is the username for humans and `service-account-<client>` for service
  accounts.
- **An audience mapper** on the client emitting your `audience` (e.g.
  `infrabroker`). Keycloak's default `aud` is `account`, which the verifier
  rejects.
- **A group-membership mapper** on the service account so the token carries the
  `groups` claim. With `groups_claim` configured the verifier is fail-closed: a
  token without it is rejected (it would otherwise bypass per-user RBAC).

```json
"oauth": {
  "issuer":       "https://keycloak.example/realms/infrabroker",
  "audience":     "infrabroker",
  "user_claim":   "azp",
  "groups_claim": "groups"
}
```

The agent obtains a token with the standard grant and sends it as the MCP bearer;
keep the client secret in the agent's secret store, never in prompts or tool logs:

```bash
curl -s https://keycloak.example/realms/infrabroker/protocol/openid-connect/token \
  -d grant_type=client_credentials -d client_id=agent-ci-runner -d client_secret=<secret>
```

This is the layer network tools cede: a mesh or LLM gateway can give an agent an
identity to *reach* endpoints or meter its spend; here that identity is bound to
**what the agent may execute**, and to every signed audit line.

### Per-agent identity: an ASP sandbox workload token

When the agent's code runs inside an
[ASP](https://github.com/luisgf/agent-sandbox-platform) sandbox
([SANDBOX.md](SANDBOX.md), Phase 1), its identity is the **workload token** ASP's
control plane mints for that microVM: `sub=sandbox/<id>`, `user_sub` (the human
who owns the sandbox, from the IdP), `groups` (the owner's IdP groups, below),
`sandbox_id`, `tenant_id`, signed with a JWKS the control plane publishes under
its `ASP_OIDC_ISSUER` (discovery at `/.well-known/openid-configuration`). The
guest chooses only `aud`. No infrabroker change beyond configuration; the
verifier is claim-agnostic. Three bits to get right, next to the Keycloak
recipe above:

- **`"user_claim": "user_sub"`.** `sub` is the sandbox; the identity you want in
  the audit log and the KeyID is the human owner. `user_sub` is absent on a
  lab sandbox created without an IdP: the frontend then rejects the token (no
  usable identity), which is the right default.
- **`"context_claim": "sandbox_id"`.** The sandbox is carried as *attribution
  context*: `ctx=` in the certificate KeyID (so `sshd`'s auth log has it) and
  `end_user_context` in the signer's and the broker's audit records. It never
  takes part in a decision; a token without the claim is accepted and carries
  no context. Correlate with ASP's own journal by `user_sub` + `sandbox_id`.
- **`"groups_claim": "groups"`.** ASP's workload token carries `groups`
  (ASP's ADR-0020, `docs/adr/0020-grupos-en-el-token-de-workload.md` in that
  repository): the values of the owner's IdP role claim, captured from the IdP
  token the owner created the sandbox with and copied verbatim into every
  token the sandbox mints — trimmed and deduplicated, never mapped to an ASP
  role, so a host's `groups` names your IdP's groups exactly as in the Keycloak
  recipe (ASP's own values such as `asp-operator` travel too and simply match
  no host). With `groups_claim` set, the signer's per-user RBAC applies to each
  sandbox. Two consequences of the fail-closed verifier:
    - A sandbox **without an owner** (created with an API key, or in ASP's open
      lab) has **no** `groups` claim — ASP never mints an empty list — and is
      rejected with 401. That is the outcome you want: a sandbox with no person
      behind it reaches no host. The same 401 hits a sandbox whose owner's IdP
      token named no groups (a mapper that emits none) and one created before
      ASP's ADR-0020 migration: both carry no claim either.
    - The groups are **a snapshot taken at create**. A person removed from an
      IdP group keeps reaching that group's hosts from the sandboxes they
      already had, until those are destroyed; the token's five-minute life
      does not help, it is re-minted with the same list. Revoking is
      destroying the sandbox (an ASP operator can, `destroy-any`).

  A control plane older than ADR-0020 mints no `groups` at all, so with
  `groups_claim` set every token from it is rejected; leave `groups_claim`
  unset for one, and per-user RBAC is off — every sandbox owner reaches
  whatever the broker's CN may reach (the `callers` entry), as before. Either
  way, read [SANDBOX.md § Honest limits](SANDBOX.md#honest-limits-of-phase-1).

```json
"oauth": {
  "issuer":                "https://asp.example.internal",
  "audience":              "infrabroker",
  "user_claim":            "user_sub",
  "groups_claim":          "groups",
  "context_claim":         "sandbox_id",
  "max_token_age_seconds": 300
}
```

Mirror the same block as `end_user_oidc` in `signer.json` and set
`"require_verified_end_user": true` on the broker's caller CN, so the identity,
**the groups and the context** are re-derived from the verified JWT inside the
signer's trust boundary rather than trusted from the broker
([THREAT_MODEL §2](THREAT_MODEL.md)).
Two consequences of ASP's short tokens (≤ 5 min by default): the guest mints a
fresh token per call (or at least per TTL), and a `require_approval` decision
that arrives after the token has aged out fails closed and must be requested
again. The broker (`serve-mcp-http`) must run on a host **other than the ASP
node** — the node's proxy never dials the node's own addresses — and that
host's name goes into the ASP tenant's egress allowlist. Reproducible without
ASP: `lab/run_asp_oidc_lab.sh` (a toy issuer minting an ASP-shaped token,
`groups` included, against the real HTTP frontend with `groups_claim` set).

### Identity provider: Microsoft Entra ID

The HTTP frontend and the signer's `end_user_oidc` work with Microsoft Entra ID
(formerly Azure AD) as the OIDC issuer, for **humans** (an MCP client, authorization
code + PKCE) and **AI agents** (one OAuth2 client_credentials app per agent) on the
same frontend. No infrabroker change is needed. This is directory configuration,
and Entra's defaults differ from Keycloak's in ways that matter. The recipe below
was verified end to end: Entra tokens against the real `serve-mcp-http` frontend and
signer, a certificate issued and a command run on a host the identity's group may
reach, and a host outside that group denied by the signer.

#### What to create in Entra ID

| Object | Purpose | Key settings |
|---|---|---|
| **API app registration** (e.g. `infrabroker-mcp`) + its service principal | The resource server: the tokens infrabroker accepts are issued for it | `requestedAccessTokenVersion: 2`; delegated scope `mcp.tools`; app role `Agent.Access` (member type *Application*); `groupMembershipClaims: "SecurityGroup"`; service principal `appRoleAssignmentRequired: true` |
| **MCP client app registration** (e.g. `infrabroker-mcp-client`) | The public client the humans' MCP client signs in with | Public client (no secret), redirect URIs `http://localhost` and `http://localhost/callback`; listed in the API's `preAuthorizedApplications` for `mcp.tools` (no consent prompt) |
| **One app registration per agent** (e.g. `infrabroker-agent-ci`) | The agent's own identity (client_credentials) | Assigned the API's `Agent.Access` app role; its service principal is a member of the RBAC groups it may use; a client secret or certificate kept in the agent's secret store |
| **Security groups** (one per host group) | Per-user RBAC: the `groups` of each host in `signer.json` | Users and agent service principals are members |
| **Assignments** on the API's enterprise app | Who may obtain a token at all | Each human (or, with Entra ID P1, a group) assigned; each agent via its `Agent.Access` assignment |

With `appRoleAssignmentRequired` set, Entra refuses to issue a token to anyone not
assigned (`AADSTS50105` for a user, `AADSTS501051` for an agent). The pre-authorized
client therefore does not open the API to the whole tenant.

```bash
TENANT=$(az account show --query tenantId -o tsv)

# 1. API app: v2 tokens, scope mcp.tools, app role Agent.Access, groups claim
API=$(az ad app create --display-name infrabroker-mcp --sign-in-audience AzureADMyOrg --query appId -o tsv)
API_OBJ=$(az ad app show --id "$API" --query id -o tsv)
SCOPE_ID=$(uuidgen); ROLE_ID=$(uuidgen)
az rest --method PATCH --uri "https://graph.microsoft.com/v1.0/applications/$API_OBJ" \
  --headers Content-Type=application/json --body "{
  \"identifierUris\": [\"api://$API\"],
  \"groupMembershipClaims\": \"SecurityGroup\",
  \"api\": {\"requestedAccessTokenVersion\": 2, \"oauth2PermissionScopes\": [{
    \"id\": \"$SCOPE_ID\", \"value\": \"mcp.tools\", \"type\": \"User\", \"isEnabled\": true,
    \"adminConsentDisplayName\": \"Use infrabroker MCP tools\",
    \"adminConsentDescription\": \"Call the infrabroker MCP frontend on behalf of the signed-in user.\"}]},
  \"appRoles\": [{\"id\": \"$ROLE_ID\", \"value\": \"Agent.Access\", \"isEnabled\": true,
    \"allowedMemberTypes\": [\"Application\"], \"displayName\": \"infrabroker agent access\",
    \"description\": \"Lets an AI agent obtain tokens for the infrabroker MCP frontend.\"}]}"
API_SP=$(az ad sp create --id "$API" --query id -o tsv)
az rest --method PATCH --uri "https://graph.microsoft.com/v1.0/servicePrincipals/$API_SP" \
  --headers Content-Type=application/json --body '{"appRoleAssignmentRequired": true}'

# 2. MCP client app (public, PKCE), pre-authorized on the scope
CLIENT=$(az ad app create --display-name infrabroker-mcp-client --sign-in-audience AzureADMyOrg \
  --is-fallback-public-client true \
  --public-client-redirect-uris http://localhost http://localhost/callback --query appId -o tsv)
az ad sp create --id "$CLIENT" >/dev/null
az rest --method PATCH --uri "https://graph.microsoft.com/v1.0/applications/$API_OBJ" \
  --headers Content-Type=application/json \
  --body "{\"api\":{\"preAuthorizedApplications\":[{\"appId\":\"$CLIENT\",\"delegatedPermissionIds\":[\"$SCOPE_ID\"]}]}}"

# 3. A human: assign to the API (default access) and add to an RBAC group
GROUP=$(az ad group create --display-name infrabroker-prod-web --mail-nickname infrabroker-prod-web --query id -o tsv)
USER=$(az ad user show --id alice@example.com --query id -o tsv)
az ad group member add --group "$GROUP" --member-id "$USER"
az rest --method POST --uri "https://graph.microsoft.com/v1.0/servicePrincipals/$API_SP/appRoleAssignedTo" \
  --headers Content-Type=application/json \
  --body "{\"principalId\":\"$USER\",\"resourceId\":\"$API_SP\",\"appRoleId\":\"00000000-0000-0000-0000-000000000000\"}"

# 4. An agent: its own app, the Agent.Access role, group membership, a secret
AGENT=$(az ad app create --display-name infrabroker-agent-ci --sign-in-audience AzureADMyOrg --query appId -o tsv)
AGENT_SP=$(az ad sp create --id "$AGENT" --query id -o tsv)
az rest --method POST --uri "https://graph.microsoft.com/v1.0/servicePrincipals/$API_SP/appRoleAssignedTo" \
  --headers Content-Type=application/json \
  --body "{\"principalId\":\"$AGENT_SP\",\"resourceId\":\"$API_SP\",\"appRoleId\":\"$ROLE_ID\"}"
az ad group member add --group "$GROUP" --member-id "$AGENT_SP"
az ad app credential reset --id "$AGENT" --years 1   # store the secret in the agent's secret store
```

#### infrabroker configuration

`config.json` (the `serve-mcp-http` frontend):

```jsonc
"resource_url": "https://infrabroker.example.com/",
"oauth": {
  "issuer":   "https://login.microsoftonline.com/<tenant-id>/v2.0",
  "audience": "<API app (client) id>",       // NOT resource_url: see below
  "user_claim":   "oid",
  "groups_claim": "groups",
  "max_token_age_seconds": 5400,
  "clock_skew_seconds": 60
}
```

`signer.json`: the same block as `end_user_oidc`, and
`"require_verified_end_user": true` on the HTTP frontend's caller CN, so the signer
re-derives the identity and the groups from the verified Entra token
([THREAT_MODEL §2](THREAT_MODEL.md)). Each host's `groups` names the **object ids**
of Entra groups, not their display names:

```jsonc
"callers": {
  "broker-entra": { "allowed_groups": ["<group-object-id>"], "require_verified_end_user": true }
},
"hosts": {
  "web01": { "principal": "host:web01", "groups": ["<group-object-id>"], ... }
}
```

Why these values:

- **`issuer` ends in `/v2.0`, and the API app requests v2 tokens.** With the default
  (v1) tokens the `iss` is `https://sts.windows.net/<tenant-id>/`, which does not
  match the v2 discovery document, and every token is rejected (`id token issued by
  a different provider`).
- **`audience` is the API app's client id.** A v2 access token's `aud` is the
  resource's application id, not its `api://` URI and not `resource_url`. This holds
  for `end_user_oidc.audience` too: it must equal the frontend's `oauth.audience`,
  which on other IdPs is often `resource_url`, but not on Entra.
- **`user_claim: "oid"`.** It is the only stable, immutable claim present in both
  human and agent tokens. `sub` is pairwise per application. `preferred_username` is
  absent from app-only tokens and is mutable. `azp` is the *client* id: every human
  signing in through the same MCP client would collapse into one identity, the same
  trap as Keycloak's `azp` above. The audit log, the certificate KeyID (`user=`) and
  freezes therefore carry a GUID. Resolve it with `az ad user show --id <oid>` or
  `az ad sp show --id <oid>`.
- **`max_token_age_seconds: 5400`.** Entra access tokens live 60–90 minutes
  (randomized). A 3600-second bound rejects tokens that are still valid.
- **No `required_scopes`.** App-only (client_credentials) tokens carry `roles`, never
  `scp`, so requiring `mcp.tools` would reject every agent. Who may obtain a token at
  all is already gated by `appRoleAssignmentRequired`. On a humans-only frontend,
  note that Entra emits `scp` as one space-separated string and the verifier reads a
  string `scp` as a single value, so `required_scopes` matches only when the token
  carries exactly one scope of this API.

#### The MCP client (humans)

Entra does not support OAuth dynamic client registration. Configure the MCP client
with the **pre-registered client id** of the MCP client app, and with the scope
**`api://<API app id>/mcp.tools`** (add `offline_access` for a refresh token). The
scope must be given explicitly. The Protected Resource Metadata advertises
`scopes_supported` only from `required_scopes`, which is empty here. A client that
requests no scope gets a Microsoft Graph token, which the frontend rejects with 401.
The redirect URI `http://localhost` matches any loopback port, as Entra allows for
public clients.

The **device code** flow is blocked by Entra *security defaults*
(`AADSTS530035`) and by many Conditional Access baselines. Use an MCP client that
does authorization code + PKCE in a browser.

#### Agents (client_credentials)

```bash
curl -s https://login.microsoftonline.com/<tenant-id>/oauth2/v2.0/token \
  -d grant_type=client_credentials -d client_id=<agent app id> \
  --data-urlencode client_secret@<file> \
  -d scope=api://<API app id>/.default
```

The token's `oid` is the agent's service-principal object id (the audit identity).
`azp` is its client id, `roles` is `["Agent.Access"]`, and `groups` lists the
groups its service principal belongs to. Prefer a certificate credential (or, for an
agent running in Azure, a managed identity / workload identity federation) over a
client secret.

#### Failure modes and revocation

- **No groups, no access.** With `groups_claim` set the verifier is fail-closed. A
  user or agent in no security group gets a token without the `groups` claim, and
  the frontend answers 401 (`groups claim "groups" absent`).
- **Group overage.** A token for a user in more than 200 groups carries no `groups`
  claim (Entra emits a Graph link instead), so the user is rejected (401, fail-closed).
  If that happens, set `groupMembershipClaims` to `"ApplicationGroup"` to emit only
  the groups assigned to the enterprise app (group assignment needs Entra ID P1).
- **Revocation.** Remove the app-role assignment or disable the user or the agent's
  service principal. No new token is issued from that moment, but a token already
  issued stays valid until its `exp` (at most about 90 minutes). For an immediate
  stop, also freeze the identity (`oid`) with the kill switch. Group changes take
  effect on the next token.

---

## 7. Monitoring

Every service accepts an optional `monitor_listen` config key (empty or absent
= disabled) that starts a **separate plain-HTTP listener** with three endpoints:

| Endpoint | Purpose |
|---|---|
| `/healthz` | Liveness: `200 ok` while the process is serving. Use it for load-balancer/systemd/container health checks. |
| `/readyz` | Readiness: `200 ready` once the service's main listener is accepting (the stdio broker: once its engine is up); `503 not ready` before that and while draining on shutdown (#213). Use it for orchestrator/load-balancer readiness probes so no traffic is routed to an instance whose monitoring listener came up before its main listener. |
| `/metrics` | Metrics in the Prometheus text exposition format. |

The broker config key covers all three broker transports (`infrabroker
serve-http` / `serve-mcp` / `serve-mcp-http`, and their legacy `broker` /
`mcp-broker` / `mcp-broker-http` wrappers); the signer and control plane have
their own key in `signer.json` / `control-plane.json`.

> **Security:** the listener has **no authentication and no TLS**. Bind it to
> `127.0.0.1` or a private scrape interface, never a public address. It is
> deliberately a separate listener so the mTLS/OAuth service ports stay clean.
> A public bind (`0.0.0.0`, `::`, `:port` or a globally-routable IP) still
> starts, but the service logs a `[WARN]` naming the address at startup and
> `broker-ctl doctor --security` reports it as FAIL.

### Metrics

| Metric | Service | Meaning |
|---|---|---|
| `signer_sign_requests_total{outcome}` | signer | `POST /v1/sign` requests by audit outcome (`issued`, `denied`, `approval-required`, `dry_run_*`, `error` for a CA-backend / token-mint failure after the policy allowed the intent, …) plus `rate-limited`, which is counted here but deliberately **not** audited. A rising `error` is an ssh-agent / Key Vault / minter problem, not agents being denied. |
| `controlplane_events_total{outcome}` | control plane | Audit events by outcome (`forwarded`, `denied`, `anomaly`, `rate-limited`, `approval-*`, `error`). |
| `controlplane_signer_rate_limited_total` | control plane | Signer `429` answers (`sign_rate_limit_per_min`, keyed on the control plane's CN) relayed to brokers as `429` + `Retry-After`. Deliberately **not** audited, so this counter is their only trace; a steady rise means the signer budget is too small for the aggregate traffic behind the control plane (#662). |
| `controlplane_approvals_pending` | control plane | Approval requests currently awaiting a human decision (gauge, read at scrape time). |
| `broker_events_total{outcome}` | broker frontends | Audit events by outcome (`executed`, `denied`, `approval_required`, `session_open`, `session_exec`, `session_close`, `error`, …). |
| `broker_sessions_active` | broker frontends | Persistent SSH sessions currently open (gauge). |
| `broker_revocation_poll_errors_total` | broker frontends (remote mode) | Failed signer freeze-set fetches by the kill-switch revocation poll (#117/#126). **Alert on any increase**: while it climbs the broker is not force-closing sessions of newly-frozen subjects — the kill switch is degraded even though new-cert issuance stays blocked signer-side. |
| `broker_revocation_poll_last_success_timestamp_seconds` | broker frontends (remote mode) | Unix time of the last successful revocation-poll fetch (gauge). **Alert when `time() - ` this exceeds a few `revocation_poll_seconds` intervals**: it catches a stopped or persistently-erroring poll that would otherwise silently disable the live-session kill switch. |
| `audit_append_failures_total` | all | Audit-log `Append` errors. **Alert on any increase**: the machine-readable signal that the audit sink is failing. With `audit_fail_mode: "closed"` (the default) the audited action is then denied (see `audit_blocked_total`); with `"open"` it proceeds and the trail has a gap. |
| `audit_blocked_total` | all three services | Actions denied because the audit log could not be written and the service is fail-closed (`audit_fail_mode: "closed"`). **Alert on any increase**: operations are being refused — signer and broker with `500 "audit unavailable"`, the control plane with `503 "audit log unavailable"` on approval decisions and grants — check the audit filesystem (threat-model gap #9). |
| `recording_write_errors_total` | broker frontends | Session-recording write failures (the `.cast` file errored after the session opened). The non-strict signal: with `session_recording_strict` off a recording can fail open, and this counter is the only operational sign. **Alert on any increase.** |
| `statedb_errors_total` | signer, control plane | Best-effort state-db write failures (grants, approvals): the in-memory state has diverged from disk until the next restart. **Alert on any increase.** |

Example scrape check:

```bash
curl -s http://127.0.0.1:9160/healthz
curl -s -o /dev/null -w '%{http_code}\n' http://127.0.0.1:9160/readyz   # 200 once serving, 503 otherwise
curl -s http://127.0.0.1:9160/metrics | grep signer_sign_requests_total
```

---

## 8. Production deployment

The manual flow above (signer.sh + `make install` to `~/bin`) is the lab
setup. For production, `deploy/` in the repository ships hardened systemd
units for the three daemons (`signer`, `control-plane`, `mcp-broker-http`),
an idempotent installer and a release target:

```bash
make dist                        # dist/infrabroker-<version>.tar.gz
# on the target host, as root:
./deploy/install.sh              # per-service users, dirs, binaries, units, seed configs
systemctl enable --now infrabroker-signer   # always the signer first
```

Reference layout: binaries in `/usr/local/bin`, the control-plane / mcp-http
configs and the mTLS PKI in `/etc/infrabroker/` (root-owned, never overwritten
on upgrade), audit logs in `/var/lib/infrabroker/<svc>/`. The **signer config
lives in `/var/lib/infrabroker/signer/signer.json`** (service-owned): the durable
policy-mutation API rewrites it in place, so it cannot sit in the read-only
`/etc` tree. Policy hot-reload maps to `systemctl reload infrabroker-signer`
(SIGHUP).

**Privilege separation (v1.35.0+):** each daemon runs as its own system user
(`infrabroker-signer`, `infrabroker-control-plane`, `infrabroker-mcp-http`); the
shared `infrabroker` group only grants traversal of `/etc/infrabroker` and read
of the shared mTLS CA cert. Each service's mTLS key lives in its own
`/etc/infrabroker/pki/<svc>/` (`0750 root:infrabroker-<svc>`), the admin CLI
material in `pki/admin/` (root-only), and only the CA **cert** sits at the
`pki/` root. A compromised broker frontend therefore cannot read the signer's
CA key, policy, state, or another service's key. See `deploy/README.md` for the
full layout and the upgrade steps from a single-user install.
The installer also seeds `/etc/infrabroker/broker-ctl.json` (client parameters,
see §4) so `broker-ctl host list --remote` works flag-less as the post-deploy
end-to-end check.

**CA custody is the operator's choice**, made in `signer.json` → `ca_keys`
(three backends, compared in `deploy/README.md`; see also §4):
`"akv"` (Azure Key Vault — the private key never leaves the vault;
recommended for production; RSA/EC only), `"agent"` (ssh-agent — the key lives
in a YubiKey PIV slot, SoftHSM or TPM and never reaches the signer process;
the only hardware option that supports Ed25519) or `"pem"` (local file —
lab/dev, the signer logs a warning). Credentials for AKV come from
`DefaultAzureCredential` (managed identity, or a service principal via the
unit's optional `EnvironmentFile=/etc/infrabroker/signer.env`); with `"agent"`
the agent socket **is** the signing capability, so guard its permissions and
keep it out of `/tmp` (the unit sets `PrivateTmp=yes`).

The full checklist — custody trade-offs, default-deny `callers`, rate
limits, upgrade caveats (in-memory approvals/sessions) — lives in
`deploy/README.md` in the repository.
