#!/usr/bin/env bash
# infrabroker sealed-exec host installer (idempotent). Run as root ON A MANAGED
# TARGET HOST — the machine agents connect TO. The service hosts (signer,
# control-plane, mcp-http) use deploy/install.sh instead; this script installs
# no daemon, no systemd unit and no service user.
#
# A host whose signer policy sets "sealed_exec": true gets
# force-command=infrabroker-shim <host> baked into its session certificate, so
# sshd hands every session command to the shim. The shim runs the inner command
# only if it carries a signer-signed envelope that verifies against a PINNED
# public key, has not expired, and whose nonce has not been used before — which
# is what makes per-command authorization survive a compromised broker
# (THREAT_MODEL gap #1). This script places the three host-side artifacts that
# requires:
#
#   /usr/local/bin/infrabroker-shim      the verifier (static, no dependencies)
#   /usr/bin/infrabroker-shim            symlink — see PATH below
#   /etc/infrabroker/envelope.pub        the pinned envelope public key(s)
#   /var/lib/infrabroker-shim/nonces     the single-use nonce store
#
# PATH. The certificate's force-command is the BARE name "infrabroker-shim", and
# sshd runs it through the account's login shell as `<shell> -c '…'` — a
# NON-login, NON-interactive shell, so /etc/profile and ~/.profile are not
# sourced and PATH starts as whatever sshd hands down: its compiled-in default,
# possibly overridden by PAM (pam_env / /etc/environment).
#
# That shell is NOT free of per-account startup files, though (see "Account
# hardening" below): bash reads ~/.bashrc when it sees it was started by sshd
# (SSH_CLIENT set, on the Debian/Ubuntu and Fedora/RHEL builds; stdin a socket,
# upstream), zsh always reads ~/.zshenv, fish its config.fish, csh/tcsh
# ~/.cshrc. /bin/sh as dash or ash reads none of them, and neither does bash
# invoked AS sh.
#
# The distro packages do include /usr/local/bin in that default — Debian/Ubuntu
# build with --with-default-path=/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:
# /sbin:/bin:/usr/games, Fedora/RHEL with /usr/local/bin:/usr/bin — so installing
# to /usr/local/bin works on a stock host. What does NOT include it is OpenSSH's
# own fallback (_PATH_STDPATH = /usr/bin:/bin:/usr/sbin:/sbin), which applies to a
# locally-built or minimally-configured sshd. This script therefore also symlinks
# the shim into /usr/bin, the one directory present in every one of those lists,
# so resolution does not depend on how sshd was built. Pass --no-path-symlink to
# skip it and take that on yourself.
#
# Permissions model. The shim runs as the UNPRIVILEGED SSH login account, not as
# root, so:
#   - the pinned key is public material: 0644 root:root, world-readable;
#   - the nonce store must be WRITABLE by every SSH account sealed sessions land
#     on. It is 1770 root:infrabroker-shim — group-writable for the accounts
#     added to the infrabroker-shim group, plus the sticky bit so one account
#     cannot delete another's nonce claims (deleting a claim would re-open the
#     replay window the store exists to close).
#
# Account hardening. Because the force-command is a bare name run by the
# account's shell, anything that shell sources first runs BEFORE the verifier:
# a ~/.bashrc (or ~/.zshenv, …) that defines a shell function named
# infrabroker-shim — functions win over the PATH lookup — or that simply execs
# "$SSH_ORIGINAL_COMMAND" replaces the shim, and with it envelope verification,
# policy and approval. One write by the account to its own startup file is
# enough. Close it with EITHER of:
#   - give the sealed account /bin/sh as its login shell where /bin/sh is dash
#     or ash (Debian/Ubuntu, Alpine). On the RHEL family /bin/sh IS bash, but
#     bash invoked as "sh" reads no ~/.bashrc either, so /bin/sh is fine there
#     too — /bin/bash is not;
#   - or make the account's home, ~/.bashrc, ~/.bash_profile, ~/.profile,
#     ~/.zshenv (and ~/.config/fish for fish) root-owned and not writable by it.
# Likewise disable ~/.ssh/authorized_keys for the account in sshd_config
# ("AuthorizedKeysFile none" in a Match block; see sshd_config.snippet): a key
# the account adds there is a login no certificate pins to the shim.
# --check probes all of this per --accounts entry: an infrabroker-shim mention
# in a startup file FAILS (that is tampering); a writable startup path or live
# authorized_keys is a hardening WARNING that does not fail the check, so hosts
# installed before these probes existed keep passing.
#
# Rotation. The pinned-key file may hold MORE THAN ONE key, one base64 line each
# (# comments and blank lines allowed). A host that pins both the outgoing and
# the incoming key keeps working while the signer is switched over, so an
# envelope-key rotation costs no downtime — use --add-pubkey for the overlap and
# --pubkey to collapse back to one key. The file is re-read on every command, so
# a change takes effect immediately, with no restart and no signal.
# The full runbook is in docs/OPERATIONS.md § "Sealing a host".
#
# Envelope v2 (#867). A line "mldsa44-ed25519 <base64>" pins a v2 key PAIR
# (Ed25519 + ML-DSA-44, as one token), which verifies the hybrid-signed v2
# envelopes only; a bare base64 line verifies v1 envelopes only. A host keeps
# accepting v1 while it pins a bare key — the state of every host installed
# before v2, so upgrading the shim changes nothing by itself. --require-v2
# drops the bare keys and writes "min-version 2", after which v1 is refused
# even if a bare key is added back. --check reports which formats are accepted.
#
# Usage:
#   ./install-shim.sh --accounts "deploy appuser" --pubkey KEYFILE
#   ./install-shim.sh --accounts deploy --pubkey -        # key on stdin
#   ./install-shim.sh --accounts deploy --add-pubkey NEW  # rotation overlap / add the v2 pair
#   ./install-shim.sh --accounts deploy --require-v2      # end of the v2 migration
#   ./install-shim.sh --check                             # verify, change nothing
#
#   --accounts "a b"   SSH login accounts sealed sessions use (required unless --check)
#   --pubkey FILE|-    envelope public key(s) or pair(s): REPLACES the pinned set
#                      (keeps an existing "min-version 2" unless --allow-v1)
#   --add-pubkey FILE|-  append a key or pair to the pinned set (idempotent)
#   --require-v2       refuse v1 envelopes: remove every bare (v1) key and write
#                      "min-version 2" (needs a v2 pair pinned)
#   --allow-v1         remove "min-version 2" (rollback; re-add a v1 key after)
#   --src DIR          tree containing bin/infrabroker-shim (default: auto)
#   --bindir DIR       default /usr/local/bin
#   --no-path-symlink  skip the /usr/bin symlink (you guarantee sshd's PATH)
#   --check            report the current state and exit; changes nothing
#                      (with --accounts it also probes each account's login
#                      shell, startup files and authorized_keys — see above)
#
# The signer logs the value to pin at startup:
#   sealed exec: N host(s) [...]; envelope public key (pin this on those hosts): <base64>
#   sealed exec v2: ... envelope key pair (pin this line on hosts that take v2): mldsa44-ed25519 <base64>

set -euo pipefail

ACCOUNTS=""
PUBKEY=""
ADDPUBKEY=""
REQUIREV2=0
ALLOWV1=0
# V1ACCEPTED is set by --check when the pinned file still accepts v1 envelopes
# (#867): an advisory that does not fail the check, summarised on its own line.
V1ACCEPTED=0
BINDIR="/usr/local/bin"
ETCDIR="/etc/infrabroker"
NONCEDIR="/var/lib/infrabroker-shim/nonces"
SHIMGROUP="infrabroker-shim"
SRC=""
CHECK=0
SYMLINK=1
# PATHLINK is the one directory present in sshd's compiled-in default PATH on
# both the Debian (/usr/bin:/bin:/usr/sbin:/sbin) and RHEL
# (/usr/local/bin:/usr/bin) families — see the PATH note in the header.
PATHLINK="/usr/bin/infrabroker-shim"

while [[ $# -gt 0 ]]; do
    case "$1" in
        --accounts)         ACCOUNTS="$2";  shift 2 ;;
        --pubkey)           PUBKEY="$2";    shift 2 ;;
        --add-pubkey)       ADDPUBKEY="$2"; shift 2 ;;
        --require-v2)       REQUIREV2=1;    shift ;;
        --allow-v1)         ALLOWV1=1;      shift ;;
        --src)              SRC="$2";       shift 2 ;;
        --bindir)           BINDIR="$2";    shift 2 ;;
        --no-path-symlink)  SYMLINK=0;      shift ;;
        --check)            CHECK=1;        shift ;;
        -h|--help)  sed -n '2,/^set -euo/{/^#/s/^# \{0,1\}//p}' "$0"; exit 0 ;;
        *) echo "unknown option: $1 (see --help)" >&2; exit 2 ;;
    esac
done

[[ $(id -u) -eq 0 ]] || { echo "must run as root" >&2; exit 1; }

if [[ -n "${PUBKEY}" && -n "${ADDPUBKEY}" ]]; then
    echo "--pubkey and --add-pubkey are mutually exclusive (one replaces the pinned set, the other appends)" >&2
    exit 2
fi

if [[ ${REQUIREV2} -eq 1 && ${ALLOWV1} -eq 1 ]]; then
    echo "--require-v2 and --allow-v1 are mutually exclusive" >&2
    exit 2
fi

PUBFILE="${ETCDIR}/envelope.pub"
PAIRTAG="mldsa44-ed25519"
# Decoded size of a pair: Ed25519 public key (32) + ML-DSA-44 public key (1312).
PAIRBYTES=1344

# trim strips a carriage return and surrounding whitespace, as the shim's parser
# (strings.TrimSpace) does.
trim() {
    local l
    l="$(printf '%s' "$1" | tr -d '\r')"
    l="${l#"${l%%[![:space:]]*}"}"
    l="${l%"${l##*[![:space:]]}"}"
    printf '%s' "${l}"
}

# b64_len prints the decoded length of a standard-base64 token, or fails.
b64_len() {
    [[ "$1" =~ ^[A-Za-z0-9+/]+=*$ ]] || return 1
    printf '%s' "$1" | base64 -d 2>/dev/null | wc -c | tr -d ' '
}

# key_kind classifies one trimmed, non-blank, non-comment line of the pinned
# file the way sealed.ParsePinned does, printing "v1" (base64 of a 32-byte
# Ed25519 key), "pair" ("mldsa44-ed25519 <base64 of 1344 bytes>") or "min1" /
# "min2" (the min-version directive), and fails on anything else. Applying the
# shim's own predicate at WRITE time — and again in --check — is what stops this
# script from pinning something the shim will refuse on every command.
key_kind() {
    local l="$1" n tag blob extra
    if [[ "${l}" =~ ^[A-Za-z0-9+/]+=*$ ]]; then
        n="$(b64_len "${l}")" || return 1
        [[ "${n}" == "32" ]] || return 1
        echo v1
        return 0
    fi
    read -r tag blob extra <<< "${l}"
    [[ -n "${blob}" && -z "${extra}" ]] || return 1
    case "${tag}" in
        "${PAIRTAG}")
            n="$(b64_len "${blob}")" || return 1
            [[ "${n}" == "${PAIRBYTES}" ]] || return 1
            echo pair ;;
        min-version)
            [[ "${blob}" == 1 || "${blob}" == 2 ]] || return 1
            echo "min${blob}" ;;
        *) return 1 ;;
    esac
}

# pinned_summary prints "<v1 keys> <v2 pairs> <min-version>" for a pinned file,
# or fails if the shim would refuse it — mirroring sealed.ParsePinned, which
# rejects the WHOLE file on one bad line, a repeated directive, a file with no
# key, and "min-version 2" next to a v1 key.
pinned_summary() {
    local f="$1" line kind v1=0 pairs=0 min=0
    while IFS= read -r line || [[ -n "${line}" ]]; do
        line="$(trim "${line}")"
        [[ -z "${line}" || "${line}" == '#'* ]] && continue
        kind="$(key_kind "${line}")" || return 1
        case "${kind}" in
            v1)   v1=$((v1 + 1)) ;;
            pair) pairs=$((pairs + 1)) ;;
            min*) [[ ${min} -eq 0 ]] || return 1
                  min="${kind#min}" ;;
        esac
    done < "${f}"
    [[ $((v1 + pairs)) -gt 0 ]] || return 1
    if [[ ${min} -eq 2 && ${v1} -gt 0 ]]; then
        return 1
    fi
    printf '%s %s %s\n' "${v1}" "${pairs}" "${min}"
}

# describe_pinned renders a pinned_summary line for humans.
describe_pinned() {
    local v1 pairs min
    read -r v1 pairs min <<< "$1"
    printf '%s v1 key(s), %s v2 pair(s)' "${v1}" "${pairs}"
    [[ "${min}" -eq 0 ]] || printf ', min-version %s' "${min}"
}

# file_min_version prints 2 when the pinned file carries "min-version 2" (the
# v1 latch), else 0 — read even from a file that does not otherwise parse, so a
# broken file cannot be used to drop the latch by accident.
file_min_version() {
    if [[ -f "${PUBFILE}" ]] && grep -qE '^[[:space:]]*min-version[[:space:]]+2[[:space:]]*$' "${PUBFILE}"; then
        echo 2
    else
        echo 0
    fi
}

# read_key_arg emits the key material named by its argument: a path, or "-" for
# stdin. Every line is VALIDATED here: a key rejected now is a clear error on the
# operator's terminal, where a key rejected later is a host that refuses every
# command with exit 126. Directives are not key material: they are set with
# --require-v2 / --allow-v1.
read_key_arg() {
    local src="$1" data line kind out=""
    if [[ "${src}" == "-" ]]; then
        data="$(cat)"
    else
        [[ -f "${src}" ]] || { echo "key file not found: ${src}" >&2; exit 1; }
        data="$(cat -- "${src}")"
    fi
    while IFS= read -r line; do
        line="$(trim "${line}")"
        [[ -z "${line}" || "${line}" == '#'* ]] && continue
        kind="$(key_kind "${line}")" || {
            echo "not an envelope public key (expect base64 of 32 bytes, or \"${PAIRTAG} <base64 of ${PAIRBYTES} bytes>\"): ${line:0:80}" >&2
            echo "the signer logs the value to pin; or derive it with: broker-ctl envelope pubkey --seed <file> [--mldsa-seed <file>]" >&2
            exit 1
        }
        if [[ "${kind}" == min* ]]; then
            echo "\"${line}\" is a directive, not a key: use --require-v2 / --allow-v1" >&2
            exit 1
        fi
        out+="${line}"$'\n'
    done <<< "${data}"
    [[ -n "${out}" ]] || { echo "no key material read from ${src}" >&2; exit 1; }
    printf '%s' "${out}"
}

# has_v1_key reports whether key material (one entry per line) holds a v1 key.
has_v1_key() {
    grep -qE '^[A-Za-z0-9+/]+=*$' <<< "$1"
}

# >>> account-hardening probes (read-only; used by --check) >>>
# Kept self-contained between these markers, with the two host-specific lookups
# (owner, write-as-account) behind their own functions, so they can be exercised
# against a scratch HOME without root.

# ADVISORIES counts hardening warnings that deliberately do NOT fail --check.
ADVISORIES=0

# Per-account startup files a shell may read before running the force-command
# (~/.bashrc, ~/.zshenv, config.fish, ~/.cshrc), plus the login-only ones, which
# belong to the same lock-down (a later change of shell or a login invocation
# reads them).
PROBE_STARTUP_FILES=(.bashrc .bash_profile .bash_login .profile .zshenv .zshrc
    .zprofile .zlogin .cshrc .tcshrc .login .config/fish/config.fish)

# probe_owner PATH prints the user owning PATH (following a symlink), or nothing
# if that cannot be determined — which callers treat as inconclusive, never ok.
probe_owner() {
    stat -L -c '%U' -- "$1" 2>/dev/null || true
}

# probe_acct_writes ACCT PATH succeeds if ACCT can write PATH, asked AS that
# account so group membership and ACLs count. A path that cannot be quoted safely
# into the su command line is reported as writable (conservative).
probe_acct_writes() {
    local acct="$1" p="$2"
    case "${p}" in *\'*) return 0 ;; esac
    su -s /bin/sh -c "test -w '${p}'" "${acct}" 2>/dev/null
}

# probe_acct_mentions ACCT PATH succeeds if PATH, read AS ACCT, mentions
# infrabroker-shim. Used for a symlinked startup file, so that root never reads
# whatever host file the account pointed the link at. Exit 2 = not inspected.
probe_acct_mentions() {
    local acct="$1" p="$2"
    case "${p}" in *\'*) return 2 ;; esac
    su -s /bin/sh -c "grep -qsF -- infrabroker-shim '${p}'" "${acct}" 2>/dev/null
}

# probe_account_hardening ACCT HOME SHELL reports whether ACCT's login shell
# reads startup files the account controls (a way to run code before the shim),
# and whether ~/.ssh/authorized_keys offers a login no certificate pins. Returns
# 1 only on tampering (an rc file that mentions infrabroker-shim); everything
# else is an advisory warning, counted in ADVISORIES.
probe_account_hardening() {
    local acct="$1" home="$2" shell="$3" f p owner hit fail=0 risky=0
    local -a bad=()
    if [[ -z "${home}" || ! -d "${home}" ]]; then
        echo "  WARN  startup files home of ${acct} ('${home}') is not a directory; probe not run (advisory)"
        ADVISORIES=$((ADVISORIES + 1))
        return 0
    fi

    # Tripwire: the shim is never invoked from a startup file, so a mention there
    # is a function or alias shadowing it. A clean grep is NOT proof — an rc file
    # can source another file or exec "$SSH_ORIGINAL_COMMAND" — which is what the
    # ownership probe below is for.
    # A symlinked one is read as the account, never followed as root.
    for f in "${PROBE_STARTUP_FILES[@]}"; do
        p="${home}/${f}"
        hit=0
        if [[ -L "${p}" ]]; then
            if probe_acct_mentions "${acct}" "${p}"; then
                hit=1
            elif [[ $? -eq 2 ]]; then
                echo "  WARN  startup files ${p} is a symlink that could not be inspected (advisory)"
                ADVISORIES=$((ADVISORIES + 1))
            fi
        elif [[ -f "${p}" ]] && grep -qsF -- 'infrabroker-shim' "${p}"; then
            hit=1
        fi
        if [[ ${hit} -eq 1 ]]; then
            echo "  FAIL  startup files ${p} mentions infrabroker-shim. The force-command is the bare"
            echo "                      name, so a function or alias defined there runs INSTEAD of the"
            echo "                      verifier: sealing is bypassed for ${acct}. Treat it as tampering."
            fail=1
        fi
    done
    p="${home}/.config/fish/functions/infrabroker-shim.fish"
    if [[ -e "${p}" || -L "${p}" ]]; then
        echo "  FAIL  startup files ${p} exists: fish autoloads it as a function that runs"
        echo "                      INSTEAD of the verifier. Treat it as tampering."
        fail=1
    fi

    # 1 = reads per-account startup files for `<shell> -c`; 0 = known not to
    # (dash/ash, and bash or busybox invoked as sh); 2 = not known to this check.
    case "${shell##*/}" in
        *bash*|*zsh*|fish*|*csh*) risky=1 ;;
        sh|dash|ash|busybox)      risky=0 ;;
        *)                        risky=2 ;;
    esac
    if [[ ${risky} -eq 1 ]]; then
        # Paths whose control means control of what the shell sources: the home
        # (create/replace any rc file), each existing rc file, and the
        # directories fish loads from.
        local -a paths=("${home}")
        for f in "${PROBE_STARTUP_FILES[@]}" .ssh .config .config/fish .config/fish/functions; do
            p="${home}/${f}"
            if [[ -L "${p}" ]]; then
                bad+=("${p} is a symlink (-> $(readlink -- "${p}" 2>/dev/null || echo '?')); replace the link with a root-owned file or directory")
            fi
            if [[ -e "${p}" ]]; then
                paths+=("${p}")
            fi
        done
        for p in "${paths[@]}"; do
            owner="$(probe_owner "${p}")"
            if [[ -z "${owner}" ]]; then
                bad+=("${p}: owner could not be determined")
            elif [[ "${owner}" != "root" ]]; then
                bad+=("${p} is owned by ${owner}, not root")
            elif probe_acct_writes "${acct}" "${p}"; then
                bad+=("${p} is writable by ${acct}")
            fi
        done
        if [[ ${#bad[@]} -gt 0 ]]; then
            echo "  WARN  startup files ${acct}'s shell ${shell} reads per-account startup files"
            echo "                      (~/.bashrc / ~/.zshenv / config.fish / ~/.cshrc) BEFORE the shim,"
            echo "                      and ${acct} controls them:"
            for p in "${bad[@]}"; do
                echo "                        - ${p}"
            done
            echo "                      A function named infrabroker-shim defined there bypasses sealing."
            echo "                      Fix: 'usermod -s /bin/sh ${acct}' (dash/ash; bash invoked as sh"
            echo "                      reads no ~/.bashrc either), OR make the home, those files and"
            echo "                      ~/.ssh root-owned and not writable by ${acct}."
            echo "                      (advisory: does not fail --check)"
            ADVISORIES=$((ADVISORIES + 1))
        else
            echo "  ok    startup files ${acct}'s shell ${shell} reads startup files, but they are"
            echo "                      root-owned and not writable by ${acct}"
        fi
    elif [[ ${risky} -eq 2 ]]; then
        echo "  WARN  startup files ${acct}'s shell ${shell} is not one this check knows; confirm it"
        echo "                      sources no file ${acct} controls for '<shell> -c', or use /bin/sh"
        echo "                      (advisory: does not fail --check)"
        ADVISORIES=$((ADVISORIES + 1))
    else
        echo "  ok    startup files ${acct}'s shell ${shell} reads no per-account startup file"
        echo "                      for a force-command"
    fi

    for f in .ssh/authorized_keys .ssh/authorized_keys2; do
        p="${home}/${f}"
        if [[ -e "${p}" || -L "${p}" ]]; then
            echo "  WARN  authorized    ${p} exists: unless sshd sets 'AuthorizedKeysFile none' for"
            echo "                      ${acct}, a key there logs in with no certificate and so with no"
            echo "                      force-command — sealing does not apply to that session."
            echo "                      (advisory: does not fail --check)"
            ADVISORIES=$((ADVISORIES + 1))
        fi
    done
    return ${fail}
}

# probe_authorized_keys_file ACCT SSHD_T_OUTPUT checks that sshd's effective
# config for ACCT disables per-account authorized_keys files. Advisory only.
probe_authorized_keys_file() {
    local acct="$1" out="$2" akf
    akf="$(printf '%s\n' "${out}" | awk 'tolower($1)=="authorizedkeysfile"{$1=""; sub(/^ /,""); print}')"
    if [[ "$(printf '%s' "${akf}" | tr '[:upper:]' '[:lower:]')" == "none" ]]; then
        echo "  ok    sshd_config   AuthorizedKeysFile none applies to ${acct}"
    else
        echo "  WARN  sshd_config   AuthorizedKeysFile for ${acct} is '${akf:-<unset>}', not 'none': a key"
        echo "                      ${acct} adds to its own authorized_keys logs in with no certificate,"
        echo "                      so no force-command pins it to the shim. Add a 'Match User ${acct}'"
        echo "                      block with 'AuthorizedKeysFile none' (deploy/sshd_config.snippet)."
        echo "                      (advisory: does not fail --check)"
        ADVISORIES=$((ADVISORIES + 1))
    fi
}
# <<< account-hardening probes <<<

# ── --check: report, change nothing ───────────────────────────────────────────
if [[ ${CHECK} -eq 1 ]]; then
    rc=0
    echo "infrabroker sealed-exec host check"
    if [[ -x "${BINDIR}/infrabroker-shim" ]]; then
        echo "  ok    shim binary   ${BINDIR}/infrabroker-shim ($(stat -c '%a %U:%G' "${BINDIR}/infrabroker-shim" 2>/dev/null || echo '?'))"
        # The shim IS the enforcement point: anything that can rewrite it, or the
        # directory holding it, can replace the verifier with a no-op. Existence
        # alone is not the property to check.
        for p in "${BINDIR}/infrabroker-shim" "${BINDIR}" "${PUBFILE}" "$(dirname "${PUBFILE}")"; do
            [[ -e "${p}" ]] || continue
            mode="$(stat -c '%a' "${p}" 2>/dev/null || echo '')"
            owner="$(stat -c '%U' "${p}" 2>/dev/null || echo '')"
            if [[ -n "${owner}" && "${owner}" != "root" ]]; then
                echo "  WARN  ownership     ${p} is owned by ${owner}, not root — that account can replace the verifier or the pinned key"; rc=1
            fi
            # group- or world-writable (and not sticky, which is legitimate only
            # for the nonce store, checked separately)
            if [[ "${mode}" =~ ^[0-7]?[0-7][2367][0-7]$|^[0-7]?[0-7][0-7][2367]$ ]]; then
                echo "  WARN  ownership     ${p} is mode ${mode} (group/world-writable) — it must not be"; rc=1
            fi
        done
    else
        echo "  FAIL  shim binary   ${BINDIR}/infrabroker-shim is missing or not executable"; rc=1
    fi
    if [[ -f "${PUBFILE}" ]]; then
        # Apply the shim's own predicate, not a line count: a file the shim
        # rejects must never read as "ok" here.
        if summary="$(pinned_summary "${PUBFILE}")"; then
            echo "  ok    pinned key    ${PUBFILE} ($(stat -c '%a %U:%G' "${PUBFILE}" 2>/dev/null || echo '?'), $(describe_pinned "${summary}"))"
            read -r nv1 npairs nmin <<< "${summary}"
            # Which envelope formats this host accepts (#867). Accepting v1 is the
            # state of every host installed before v2, so it is an advisory, not a
            # failure — but it is the state a downgrade needs, so say it plainly.
            if [[ "${nmin}" -eq 2 ]]; then
                echo "  ok    envelope fmt  v2 only (min-version 2): v1 envelopes are refused"
            elif [[ "${nv1}" -eq 0 ]]; then
                echo "  ok    envelope fmt  v2 only (no v1 key pinned); --require-v2 also refuses a v1 key added later"
            else
                echo "  WARN  envelope fmt  v1 envelopes are ACCEPTED (${nv1} v1 key(s) pinned). v1 is signed by"
                echo "                      Ed25519 alone (not post-quantum), and while a host accepts v1 a forger"
                echo "                      can always send v1, so v2 protects nothing here until v1 is refused."
                echo "                      Pin the v2 pair, set envelope_version 2 for this host on the signer,"
                echo "                      then run --require-v2 (docs/OPERATIONS.md § 2.2)."
                echo "                      $([[ "${npairs}" -eq 0 ]] && echo 'No v2 pair is pinned yet.' || echo "${npairs} v2 pair(s) pinned.")"
                echo "                      (advisory: does not fail --check)"
                V1ACCEPTED=1
            fi
        else
            echo "  FAIL  pinned key    ${PUBFILE} does not parse — the shim refuses EVERY command."
            echo "                      Every non-blank, non-# line must be a v1 key (base64 of 32 bytes),"
            echo "                      a v2 pair (\"${PAIRTAG} <base64 of ${PAIRBYTES} bytes>\") or one"
            echo "                      \"min-version 1|2\"; \"min-version 2\" next to a v1 key is refused, and one"
            echo "                      malformed line rejects the whole file (fail-closed by design)."
            rc=1
        fi
    else
        echo "  FAIL  pinned key    ${PUBFILE} is missing"; rc=1
    fi
    if [[ -d "${NONCEDIR}" ]]; then
        echo "  ok    nonce store   ${NONCEDIR} ($(stat -c '%a %U:%G' "${NONCEDIR}" 2>/dev/null || echo '?'))"
    else
        echo "  FAIL  nonce store   ${NONCEDIR} is missing"; rc=1
    fi
    # PATH: do NOT probe with `su ... command -v`. su's PATH comes from
    # /etc/login.defs, sshd's from its compiled-in default (possibly overridden by
    # PAM) — they differ, so that probe can pass while every real sealed command
    # fails. /usr/bin is in every one of those default lists, so a binary there
    # resolves regardless of how sshd was built.
    if [[ -x "${PATHLINK}" ]]; then
        echo "  ok    PATH          ${PATHLINK} present (resolvable from sshd's default PATH)"
    else
        echo "  WARN  PATH          ${PATHLINK} missing. sshd runs the BARE force-command"
        echo "                      'infrabroker-shim' with its compiled-in PATH (a force-command is a"
        echo "                      non-login shell, so /etc/profile is never sourced). The distro"
        echo "                      packages do include /usr/local/bin, so ${BINDIR} may still resolve —"
        echo "                      but OpenSSH's own fallback does not. Re-run without --no-path-symlink"
        echo "                      to stop depending on how sshd was built."
        rc=1
    fi
    # sshd -T exits non-zero on a config it cannot evaluate; capture that instead
    # of letting set -e abort the report half-written.
    if command -v sshd >/dev/null 2>&1; then
        if [[ -z "${ACCOUNTS}" ]]; then
            echo "  SKIP  sshd_config   no --accounts given; ForceCommand probe not run"
        fi
        for acct in ${ACCOUNTS}; do
            if ! sshd_out="$(sshd -T -C "user=${acct},host=localhost,addr=127.0.0.1" 2>&1)"; then
                echo "  WARN  sshd_config   could not evaluate sshd config for ${acct}: ${sshd_out%%$'\n'*}"
                rc=1
                continue
            fi
            fc="$(printf '%s\n' "${sshd_out}" | awk 'tolower($1)=="forcecommand"{$1=""; sub(/^ /,""); print}')"
            if [[ -z "${fc}" || "${fc}" == "none" ]]; then
                echo "  ok    sshd_config   no ForceCommand applies to ${acct} (probed as host=localhost,"
                echo "                      addr=127.0.0.1 — a Match Address/Host block scoped elsewhere is"
                echo "                      NOT covered; re-probe with the real client address)"
            else
                echo "  FAIL  sshd_config   ForceCommand applies to ${acct}: ${fc}"
                echo "                      sshd_config's ForceCommand OVERRIDES the certificate's, so the shim"
                echo "                      never runs and the signed envelope is handed to that command in"
                echo "                      \$SSH_ORIGINAL_COMMAND. Remove it for sealed hosts."
                rc=1
            fi
            probe_authorized_keys_file "${acct}" "${sshd_out}"
        done
    else
        echo "  SKIP  sshd_config   sshd not on PATH; ForceCommand probe not run"
    fi
    if [[ -z "${ACCOUNTS}" ]]; then
        echo
        echo "NOTE: --accounts was not given, so the per-account checks (login shell,"
        echo "      startup files, authorized_keys, nonce-store write access, pinned-key"
        echo "      readability, ForceCommand) were SKIPPED. This is not a clean bill of"
        echo "      health — re-run as:"
        echo "        $0 --check --accounts \"<the SSH account(s) sealed sessions use>\""
        exit 1
    fi
    for acct in ${ACCOUNTS}; do
        entry="$(getent passwd "${acct}" || true)"
        [[ -n "${entry}" ]] || { echo "  FAIL  account       ${acct} does not exist"; rc=1; continue; }
        shell="${entry##*:}"
        case "${shell}" in
            */nologin|*/false)
                echo "  FAIL  login shell   ${acct} has ${shell}; sshd runs the force-command via the"
                echo "                      account's shell, so no sealed command can ever run"
                rc=1 ;;
            *)  echo "  ok    login shell   ${acct} uses ${shell}" ;;
        esac
        home="$(printf '%s\n' "${entry}" | cut -d: -f6)"
        if ! probe_account_hardening "${acct}" "${home}" "${shell}"; then
            rc=1
        fi
        if su -s /bin/sh -c "test -w '${NONCEDIR}'" "${acct}"; then
            echo "  ok    nonce write   ${acct} can write ${NONCEDIR}"
        else
            echo "  FAIL  nonce write   ${acct} cannot write ${NONCEDIR} — every sealed command will fail closed"; rc=1
        fi
        # The shim reads the pinned key AS THIS ACCOUNT. Root being able to read
        # it proves nothing: on a host that also runs a service, install.sh owns
        # /etc/infrabroker as 0750 root:infrabroker and an SSH account outside
        # that group cannot even traverse it.
        if su -s /bin/sh -c "test -r '${PUBFILE}'" "${acct}"; then
            echo "  ok    key readable  ${acct} can read ${PUBFILE}"
        else
            echo "  FAIL  key readable  ${acct} cannot read ${PUBFILE} (check the mode of $(dirname "${PUBFILE}")"
            echo "                      too — a service host has it 0750 root:infrabroker)"; rc=1
        fi
    done
    if [[ ${rc} -eq 0 ]]; then
        if [[ ${ADVISORIES} -gt 0 ]]; then
            echo "all checks passed — ${ADVISORIES} hardening warning(s) above do not fail this check;"
            echo "fix them to close the startup-file / authorized_keys routes around the shim"
            echo "(docs/OPERATIONS.md, \"Harden the sealed account\")"
        else
            echo "all checks passed"
        fi
        if [[ ${V1ACCEPTED} -eq 1 ]]; then
            echo "note: this host still ACCEPTS v1 (Ed25519-only) envelopes — see \"envelope fmt\" above"
        fi
    fi
    exit ${rc}
fi

[[ -n "${ACCOUNTS}" ]] || {
    echo "--accounts is required: list the SSH login account(s) sealed sessions land on," >&2
    echo "so the nonce store can be made writable by them (e.g. --accounts \"deploy\")." >&2
    exit 2
}
for acct in ${ACCOUNTS}; do
    getent passwd "${acct}" >/dev/null || { echo "unknown account: ${acct}" >&2; exit 1; }
done

# 1. Shim binary. Located like install.sh: this script sits at <tree>/deploy/,
# with the built binaries at <tree>/bin/.
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="${SRC:-$(dirname "${SCRIPT_DIR}")}"
[[ -f "${ROOT}/bin/infrabroker-shim" ]] || {
    echo "no bin/infrabroker-shim under ${ROOT}. Unpack the release tarball (it ships one) or pass --src DIR" >&2
    exit 1
}
install -d "${BINDIR}"
install -m 0755 "${ROOT}/bin/infrabroker-shim" "${BINDIR}/infrabroker-shim"
echo "installed ${BINDIR}/infrabroker-shim"

# 1b. Put it where sshd will actually find it. The certificate's force-command is
# the BARE name, run by a NON-login shell, so PATH is sshd's compiled-in default —
# /usr/bin:/bin:/usr/sbin:/sbin on Debian/Ubuntu (no /usr/local/bin) and
# /usr/local/bin:/usr/bin on RHEL/Fedora. /usr/bin is the intersection.
# Compare RESOLVED paths, not strings: "--bindir /usr/bin/" (a trailing slash is
# what shell completion produces) or a merged-usr /bin would otherwise make this
# link the file onto itself and destroy the binary just installed.
SHIMBIN="${BINDIR}/infrabroker-shim"
if [[ ${SYMLINK} -eq 1 ]]; then
    if [[ "$(readlink -f "${SHIMBIN}" 2>/dev/null || echo "${SHIMBIN}")" == "$(readlink -f "${PATHLINK}" 2>/dev/null || echo "${PATHLINK}")" ]]; then
        echo "skipped ${PATHLINK} symlink (--bindir already resolves there)"
    else
        ln -sfn "${SHIMBIN}" "${PATHLINK}"
        echo "linked ${PATHLINK} -> ${SHIMBIN}"
    fi
fi

# 2. Group for the nonce store. One shared system group holding every SSH account
# sealed sessions use; it grants nothing but write access to that directory.
if ! getent group "${SHIMGROUP}" >/dev/null; then
    groupadd --system "${SHIMGROUP}"
    echo "created group ${SHIMGROUP}"
fi
for acct in ${ACCOUNTS}; do
    # usermod fails on an account that is not local (LDAP/SSSD/AD) even though
    # getent resolved it. Do not abort a half-done install: report it and let the
    # operator add the account to the group in their directory, which the
    # nonce-write check below then confirms.
    if usermod -aG "${SHIMGROUP}" "${acct}" 2>/dev/null; then
        echo "added ${acct} to ${SHIMGROUP}"
    else
        echo "WARNING: could not add '${acct}' to ${SHIMGROUP} with usermod." >&2
        echo "         Not a local account? Add it to that group in your directory," >&2
        echo "         then re-run with --check to confirm it can write ${NONCEDIR}." >&2
    fi
done

# 3. Nonce store. 1770: group-writable so each account can CLAIM a nonce, sticky
# so one account cannot REMOVE ANOTHER'S claim (that would re-open someone else's
# replay window). It deliberately does not try to stop an account removing its
# own claim — that would only let it replay an envelope minted for itself, for a
# command already authorised for it — nor a group member filling the directory to
# deny sealed exec host-wide; both are inside the trust boundary of an account
# you have already granted sealed access to. The shim's own sweep only drops
# entries older than twice the envelope lifetime, and with the sticky bit each
# account sweeps its own — best-effort by design, and a missed sweep only ever
# makes the store stricter.
install -d -m 0755 -o root -g root "$(dirname "${NONCEDIR}")"
install -d -m 1770 -o root -g "${SHIMGROUP}" "${NONCEDIR}"
echo "installed ${NONCEDIR} (1770 root:${SHIMGROUP})"

# 4. Pinned envelope public key. PUBLIC material, world-readable: the shim reads
# it as the unprivileged SSH account. Only create ${ETCDIR} when it is absent —
# on a machine that also runs a service, install.sh owns that directory's mode
# and this script must not widen it.
if [[ ! -d "${ETCDIR}" ]]; then
    install -d -m 0755 -o root -g root "${ETCDIR}"
fi

# Every change to the pinned file is built beside it and renamed into place: a
# reader never sees a partial file, the mode is set before the content is
# visible under the real name, and a result the shim would refuse is never
# written. The scratch file is a mktemp in the same directory, removed by the
# EXIT trap: read_key_arg exits from inside on an invalid key, which used to
# leave an empty ${PUBFILE}.new behind.
PUBTMP=""
trap 'rm -f "${PUBTMP:-}"' EXIT
write_pubfile() {
    PUBTMP="$(mktemp "${PUBFILE}.XXXXXX")"
    printf '%s' "$1" > "${PUBTMP}"
    if ! pinned_summary "${PUBTMP}" >/dev/null; then
        echo "ERROR: refusing to write ${PUBFILE}: the result would not parse, and the shim" >&2
        echo "       would refuse every command. Nothing was changed." >&2
        exit 1
    fi
    chown root:root "${PUBTMP}"
    chmod 0644 "${PUBTMP}"
    mv -f "${PUBTMP}" "${PUBFILE}"
    PUBTMP=""
}

# V1 latch (#867): once a host carries "min-version 2", every write keeps it
# unless --allow-v1 says otherwise, and a v1 key is refused rather than pinned
# where it could never verify anything.
LATCH=0
if [[ ${REQUIREV2} -eq 1 ]] || [[ "$(file_min_version)" -eq 2 && ${ALLOWV1} -eq 0 ]]; then
    LATCH=1
fi
refuse_v1_under_latch() {
    if [[ ${LATCH} -eq 1 ]] && has_v1_key "$1"; then
        echo "refusing to pin a v1 (Ed25519-only) key: this host refuses v1 envelopes" >&2
        echo "(min-version 2), so it would never verify anything. Pass --allow-v1 to" >&2
        echo "re-enable v1 (a rollback), or pin the v2 pair line instead." >&2
        exit 1
    fi
}

# require_v2 drops every v1 key and the old directive from the pinned file and
# writes "min-version 2" — the last step of the v2 migration. Comments are kept.
require_v2() {
    local summary v1 pairs min line t out="min-version 2"$'\n' removed=0
    summary="$(pinned_summary "${PUBFILE}")" || {
        echo "ERROR: ${PUBFILE} does not parse; fix it or re-pin with --pubkey ... --require-v2" >&2
        exit 1
    }
    read -r v1 pairs min <<< "${summary}"
    if [[ ${pairs} -eq 0 ]]; then
        echo "refusing --require-v2: no v2 pair is pinned, so this host would accept nothing." >&2
        echo "Pin the pair first: --add-pubkey - <<< '${PAIRTAG} <base64>'" >&2
        echo "(broker-ctl envelope pubkey --seed <file> --mldsa-seed <file> prints it)." >&2
        exit 1
    fi
    while IFS= read -r line || [[ -n "${line}" ]]; do
        t="$(trim "${line}")"
        if [[ -n "${t}" && "${t}" != '#'* ]]; then
            case "$(key_kind "${t}")" in
                v1)   removed=$((removed + 1)); continue ;;
                min*) continue ;;
            esac
        fi
        out+="${line}"$'\n'
    done < "${PUBFILE}"
    write_pubfile "${out}"
    echo "require v2: removed ${removed} v1 key(s); ${PUBFILE} now refuses v1 envelopes (min-version 2)"
}

# allow_v1 removes the min-version directive (a rollback of --require-v2).
allow_v1() {
    local line out=""
    while IFS= read -r line || [[ -n "${line}" ]]; do
        [[ "$(trim "${line}")" == min-version* ]] && continue
        out+="${line}"$'\n'
    done < "${PUBFILE}"
    write_pubfile "${out}"
    echo "allow v1: removed min-version from ${PUBFILE}; any v1 key pinned there verifies v1 envelopes again"
}

if [[ -n "${PUBKEY}" ]]; then
    keys="$(read_key_arg "${PUBKEY}")" || exit 1
    refuse_v1_under_latch "${keys}"
    content=""
    if [[ ${LATCH} -eq 1 ]]; then
        content="min-version 2"$'\n'
    fi
    write_pubfile "${content}${keys}"
    echo "pinned $(describe_pinned "$(pinned_summary "${PUBFILE}")") in ${PUBFILE}"
elif [[ -n "${ADDPUBKEY}" ]]; then
    newkeys="$(read_key_arg "${ADDPUBKEY}")" || exit 1
    refuse_v1_under_latch "${newkeys}"
    if [[ ${ALLOWV1} -eq 1 && -f "${PUBFILE}" ]]; then
        allow_v1
    fi
    content=""
    if [[ -s "${PUBFILE}" ]]; then
        content="$(cat -- "${PUBFILE}")"$'\n'
        # A file pinned BY HAND before this script existed (echo -n, Ansible
        # `copy: content:`) may have no trailing newline. $(…) strips it either
        # way and the line above restores exactly one, so the outgoing and
        # incoming keys can never fuse onto one line (which the shim rejects —
        # bricking the host mid-rotation).
    fi
    added=0
    while IFS= read -r k; do
        [[ -n "${k}" ]] || continue
        if [[ -f "${PUBFILE}" ]] && grep -qxF -- "${k}" "${PUBFILE}"; then
            echo "already pinned, skipping: ${k:0:24}…"
        else
            content+="${k}"$'\n'
            added=$((added + 1))
        fi
    done <<< "${newkeys}"
    # Re-parse with the shim's predicate before writing: never report success on
    # a file it would refuse (e.g. a pre-existing line this script did not write).
    write_pubfile "${content}"
    echo "appended ${added} key(s); ${PUBFILE} now pins $(describe_pinned "$(pinned_summary "${PUBFILE}")")"
    if [[ ${REQUIREV2} -eq 1 ]]; then
        require_v2
    fi
elif [[ ! -f "${PUBFILE}" ]]; then
    if [[ ${REQUIREV2} -eq 1 || ${ALLOWV1} -eq 1 ]]; then
        echo "no pinned file at ${PUBFILE} to apply --require-v2 / --allow-v1 to; pin a key first" >&2
        exit 1
    fi
    cat >&2 <<EOF

WARNING: no envelope public key pinned at ${PUBFILE}.
The shim refuses EVERY command until one is present. Re-run with --pubkey once
the signer has logged it:

    sealed exec: N host(s) [...]; envelope public key (pin this on those hosts): <base64>

EOF
else
    # A plain re-run (no --pubkey/--add-pubkey) still heals the pinned key's
    # ownership and mode, like install.sh does for its files: a hand-pinned file
    # owned by another account lets that account replace the key the shim trusts.
    chown root:root "${PUBFILE}"
    chmod 0644 "${PUBFILE}"
    if [[ ${REQUIREV2} -eq 1 ]]; then
        require_v2
    elif [[ ${ALLOWV1} -eq 1 ]]; then
        allow_v1
    fi
fi

# 5. Verify what the operator cannot easily check by hand: that sshd's bare
# force-command "infrabroker-shim" actually resolves for each account, and that
# the account can claim a nonce. Both are WARNINGS, not failures — the house
# style of install.sh — because the fix is a local decision (a symlink, or a
# different account), but each one means every sealed command fails closed.
if [[ ${SYMLINK} -eq 0 && ! -x "${PATHLINK}" ]]; then
    cat >&2 <<EOF

WARNING: --no-path-symlink was given and ${PATHLINK} does not exist.
sshd runs the certificate's BARE force-command "infrabroker-shim" through the
account's login shell as a NON-login shell, so /etc/profile is never sourced and
PATH is sshd's compiled-in default. The distro packages do put /usr/local/bin on
it, so ${BINDIR} may work here — but OpenSSH's own fallback does not, so you are
now depending on how this host's sshd was built. Verify before you seal the host.

EOF
fi

for acct in ${ACCOUNTS}; do
    entry="$(getent passwd "${acct}")"
    case "${entry##*:}" in
        */nologin|*/false) cat >&2 <<EOF

WARNING: '${acct}' has login shell ${entry##*:}.
sshd runs a force-command via the account's shell, so no sealed command can run
on this host for that account. Give it a real shell, or seal a different account.

EOF
            ;;
    esac
    su -s /bin/sh -c "test -w '${NONCEDIR}'" "${acct}" || cat >&2 <<EOF

WARNING: '${acct}' cannot write ${NONCEDIR}.
Every sealed command for that account will fail closed until this is fixed — do
not treat it as transient. Likely causes: the usermod above failed (a directory
account), or the account is not in the ${SHIMGROUP} group. Confirm with
'id ${acct}' and re-check:

    ${BASH_SOURCE[0]} --check --accounts "${ACCOUNTS}"

EOF
    su -s /bin/sh -c "test -r '${PUBFILE}'" "${acct}" 2>/dev/null || cat >&2 <<EOF

WARNING: '${acct}' cannot read ${PUBFILE}.
The shim reads the pinned key AS THIS ACCOUNT, so it will refuse every command.
On a host that also runs an infrabroker service, install.sh owns $(dirname "${PUBFILE}")
as 0750 root:infrabroker and an SSH account outside that group cannot traverse it.

EOF
done

cat <<EOF

Done. This host is prepared. Seal it from the SIGNER side, IN THIS ORDER —
flipping sealed_exec before the host is ready refuses every session command:

 1. Set a dedicated envelope key (32 random bytes) if you have not already:
      sudo -u infrabroker-signer sh -c \\
        'umask 077 && head -c 32 /dev/urandom > /var/lib/infrabroker/signer/envelope.seed'
    (as the signer user, never root: that dir is signer-owned, so a root '>' or
    chown by path would follow a symlink the signer planted)
    then in signer.json: "envelope_key": "/var/lib/infrabroker/signer/envelope.seed"
 2. Confirm THIS host already pins that key — compare the two:
      broker-ctl envelope pubkey --seed /var/lib/infrabroker/signer/envelope.seed
      cat ${PUBFILE}
    (the signer also logs it at startup:
      journalctl -u infrabroker-signer | grep 'envelope public key')
 3. Only then mark the host sealed in signer.json ("sealed_exec": true) and
    reload: systemctl reload infrabroker-signer
 4. Sealed hosts accept mode=exec sessions only (shell/pty are not
    envelope-verifiable), and turning sealed_exec on does NOT seal sessions that
    are already open — close them.
 5. Optional, post-quantum: envelope v2 (Ed25519 + ML-DSA-44). Pin the pair this
    host's shim now understands, switch the host with "envelope_version": 2 on
    the signer, then refuse v1 here with --require-v2 — in that order.

Verify any time with:  ${BASH_SOURCE[0]} --check --accounts "${ACCOUNTS}"
Full runbook, including envelope-key rotation and the v2 migration:
docs/OPERATIONS.md section 2.2.
EOF
