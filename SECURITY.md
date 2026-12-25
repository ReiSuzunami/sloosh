# Security

## Credential and lease invariants

In bypass mode only, successful Master Password verification by InitVault,
AddCred, UpdateHost, RmCred or ListHosts publishes a daemon-owned unlock cache.
Desktop Hosts unlock already uses ListHosts. This proves possession of the
Master Password, not continuous human presence. No master password is stored
in the daemon; decrypted data and the derived key remain zeroizing in memory.
The cache has the shared idle timeout and an eight-hour absolute lifetime.
Reads and new leases cannot reset its absolute lifetime. The existing reaper
and access checks expire it even without active leases. Normal mode remains
lease-owned; dropping the last lease clears only lease-owned cache.

Dangerous Bypass Mode includes lazy automatic vault decryption. The
bundled macOS helper reads the existing Sloosh login-Keychain credential with
Keychain interaction explicitly forbidden; there is no Touch ID/PIN/password
prompt or host-approval fallback. Missing, inaccessible or stale credentials
fail closed with a Keychain-specific error. No second credential store is added.
The daemon verifies the credential against the current encrypted vault before
publishing the same bounded cache; concurrent cold requests share one unlock.
Expiry clears memory, but the next connection may unlock again. Thus expiry is
not an ongoing human-presence boundary in bypass mode: every same-user
client can use vault credentials after restart or expiry without manual unlock.
Normal mode never invokes this automatic path. GUI management unlock is separate.

A locked vault is not an absent profile. Target and jump resolution fail with
a locked-vault or automatic-Keychain-unlock error before network access,
including SSH-config-only hosts while a
vault exists but is locked. Verified absence, or no vault, permits normal
config/literal fallback. No plaintext alias index is stored.

Each connection resolves endpoint, user, route and authentication in one
immutable snapshot; every jump follows the same rule. Editing/removing a
profile cannot switch credentials during that handshake. Auth material is
zeroized when the operation ends, not retained in Connection.resolved.

Normal-mode lease anchors never use PID 1. CLI wrappers inherit a meaningful non-shell
parent; GUI/SDK callers anchor themselves. No safe parent means NoAnchor,
not a shared-root fallback. PID plus start-time and token checks remain.
Desktop locking affects its management session, not daemon leases or cache;
stop the daemon for immediate shutdown of all its authority.


## Dangerous Bypass Mode (explicit exception)

Default behavior below assumes this mode is disabled. Starting the selected
local daemon with `slooshd --dangerous-bypass-mode`, or explicitly enabling
`dangerous_bypass_mode` in protected local settings, disables lease authorization
for every same-user client of that daemon. Host operations need no `RequestLease`,
process anchor, host scope, lease token, or renewal. This is all-access startup
policy, not an automatically renewed lease. Resource bounds and the negotiated
owner-only Unix socket boundary remain enforced. `RequestLease` remains an optional
route/vault-readiness check returning `Ok` without creating pending or active leases.
Internal forwarding handles recheck the startup policy rather than lease expiry;
manual stop, route lifecycle, and connection failures still apply.
All SSH authentication methods remain available. SSH login credentials are still
required; encrypted vaults still require verified decryption, with their existing
cache limits. Bypass automatically supplies that decryption from Keychain.

Unknown SSH host keys, including ProxyJump hops, are automatically persisted
in Sloosh's protected known_hosts store on first connection. This forfeits
independent fingerprint verification and permits a first-connection MITM.
Existing key mismatches and trust-store write failures still fail closed.
Only plain SSH host keys are supported; host certificates do not establish CA trust
and are rejected, including in bypass mode.
Automatically added keys remain trusted after disabling this mode.

The mode is daemon startup policy, never a caller-supplied IPC flag. It defaults
off. CLI/desktop auto-spawn honors `dangerous_bypass_mode` in
`~/.sloosh/vault-settings.json` (under `SLOOSH_HOME` when set). Missing fields
default false; the startup flag ORs with the saved setting. Settings retain
owner-only permissions, bounded reads, symlink refusal, and atomic writes;
corrupt or unsafe settings prevent daemon startup, even with the flag.
The GUI Security page saves this setting only after explicit risk confirmation;
it does not restart or change the running daemon. Startup emits a prominent warning
and `dangerous_bypass_enabled` audit event. Compatibility `RequestLease` calls
remain recorded as `lease_requested`, but no bypass lease is created or approved.
First-use trust emits a daemon warning.
Disable the saved setting and restart without the flag to disable the mode.
Stopping loses active sessions, forwards, and leases. There is no remote control API.


This document defines the current threat model and capability boundaries. It
describes implemented controls, not a claim that a same-user daemon can isolate
hostile code running under that user account.

## 1. Assets

Sloosh handles these security-sensitive assets:

- the vault master password and SSH passwords;
- the approval PIN verifier, persistent failure count, and lockout state;
- decrypted vault entries and the derived vault key while leases are active;
- active lease host scopes and `SLOOSH_LEASE` bearer tokens;
- authenticated SSH connections, persistent PTY sessions, and port forwards;
- local upload/download contents and remote SFTP contents;
- trusted SSH host keys;
- Agent instruction integrity under the configured Skill directories;
- local state under `~/.sloosh`, including vault, socket, daemon log, audit log,
  known_hosts, and spool output.

Command text and spool output can contain application secrets even when sloosh
credentials are correctly protected. Do not place secrets in command arguments
unless they may also appear in audit/spool state.

## 2. Trust assumptions

Sloosh assumes:

- the kernel correctly reports Unix socket peer credentials;
- the OS user account, installed binary path, and human approval terminal are
  not already fully compromised;
- for scopes that require approval, the human checks the exact host list; the
  human always verifies new host-key fingerprints against an independent
  source when needed;
- remote SSH servers and their filesystems may fail or behave maliciously, but
  cannot bypass local UDS permissions without a separate local compromise.

Root, an administrator, a kernel compromise, a debugger with access to sloosh
process memory, or full compromise of the current OS user is outside the strong
protection boundary.

## 3. Adversaries considered

The design reduces risk from:

- another unprivileged OS user trying to connect to the local daemon or read
  state files;
- a prompt-injected agent trying to approve its own request from the same
  process tree;
- a stale or malicious socket endpoint impersonating the daemon at a different
  executable path;
- an agent asking the daemon to open an arbitrary local path during SFTP;
- a local path or symlink redirecting Agent Skill installation outside its
  selected directory;
- unbounded single-message, single-frame, or per-session spool allocation;
- accidental exposure of a local forward beyond loopback, or an unintended
  remote listener;
- approval-time ProxyJump scope changing between human preview and daemon
  activation.

The design does not fully isolate a malicious process already running as the
same UID. See Section 8.

## 4. Implemented guarantees

### 4.1 Daemon identity from the CLI

Every verified client connection checks both:

- socket peer eUID equals the client effective UID; and
- socket peer executable canonical path equals the explicitly selected
  `slooshd` executable canonical path.

CLI and desktop refuse either mismatch and select by one rule. In release
builds, an installed app's daemon always wins:
`/Applications/Sloosh.app/Contents/Helpers/slooshd` on macOS and
`/usr/lib/io.github.reisuzunami.sloosh/slooshd` on Linux. Without one, each
copy uses the `slooshd` it shipped with. Debug builds keep selecting their
build-tree daemon. Selection never searches `PATH`. Before using an app
daemon, clients reject a symlink at any component from the app bundle, or from
the private Linux package directory, through `slooshd`, an unexpected owner
other than root or the effective UID, and group- or other-writable components.
A rejected installed daemon is an error, not a reason to use another copy. The
client then negotiates exact protocol version; daemon keeps a
per-connection gate and rejects ordinary requests before side effects until
negotiation succeeds.
[`protocol.md`](docs/internals/protocol.md#1-version-rule) owns exact sequencing
and pre-negotiation messages.

This prevents simple socket squatting by a different executable. It is a path
and process check, not code signing or inode pinning.

`sloosh daemon stop` is the deliberate exception: it skips both client-side
socket-peer eUID and executable-path authentication and sends only the
pre-negotiation `Shutdown` request, so a daemon can still be stopped after its
on-disk helper was removed or replaced. That message carries no credential,
cannot open the ordinary protocol gate, and only reduces authority. The macOS
installer uses the same narrow shutdown path before both fresh installations
and replacements.

### 4.2 Client identity and host authorization in the daemon

The daemon gets the peer PID from `SO_PEERCRED` on Linux or `LOCAL_PEERPID` on
macOS. It never accepts a caller-supplied PID as identity.

In normal mode, an active lease is anchored to a PID plus process start time. The daemon keeps
the kernel-provided subsecond resolution: Linux clock ticks and macOS `timeval`
microseconds are not truncated to whole seconds. A later caller is authorized
only when:

- its current ancestry contains that exact anchor process instance; or
- it presents the active lease's `SLOOSH_LEASE` token;

and the lease includes the requested host alias.

`RequestLease` may activate that same bounded lease without human approval
only when every target and ProxyJump alias uses the default system
`$SSH_AUTH_SOCK`, with no `IdentityFile` or custom `IdentityAgent` fallback.
Vault profiles qualify only with explicit `Agent` authentication and only
after the daemon can authoritatively inspect the unlocked vault. Automatic
leases retain this authentication restriction: every host operation and
stable forward-grant check revalidates it, so a changed method fails closed.
SSH connection setup also carries the automatic-grant restriction to the exact
credential snapshot it authenticates with; a concurrent host edit cannot swap
in Password, Key File, `IdentityFile`, or custom `IdentityAgent` authority
after lease validation.
Unknown and changed host keys keep their separate human-confirmation boundary.

System SSH configuration includes are loaded before scope and authentication
classification. Include loading preserves conditional Host guards and
first-value-wins order, with at most 16 nested levels, 128 included file reads,
and 256 KiB per included file. Unmatched paths are optional; read failures,
invalid syntax, exceeded limits, dynamic `%`/`$` paths, `~user`, and recursive
`**` globs fail closed for affected hosts. Included `Match` remains unsupported
and fails closed within the enclosing include scope. Diagnostics omit path and
directive values. Sloosh does not execute OpenSSH commands to expand config.

Vault-backed ProxyJump aliases need their own host coverage. Lease approval
compares the human CLI's expanded `approved_hosts` list with an independent
daemon-side expansion after unlock. A missing, reordered, stale, or changed
list fails closed. ProxyJump cycles and over-depth chains are errors at every
scope-expansion boundary: Sloosh never warns and presents a partial host list
as though it were complete. A route failure after unlock preserves the pending
request and clears a preview-only vault cache when no active lease owns it.

The DMG-installed macOS path stores a copy of vault master password in local
login Keychain. Bundled helper verifies its parent is the daemon helper or
desktop executable,
releases password only to that trusted parent over anonymous pipe so daemon can
expand scope. A system-agent-only scope is activated automatically. Otherwise,
native UI confirms every target and ProxyJump dependency in a bounded scroll
view and presents direct Touch ID, PIN, and Master Password buttons. Clicking
one starts that method without a list selection or generic confirmation step.
Only after that choice does helper run Touch ID and compare LocalAuthentication
biometric domain state with enrollment, collect a 6-digit PIN, or collect the
vault Master Password through a native secure field. Raw PIN never enters
Svelte, the WebView, Tauri command arguments, logs, or the daemon wire protocol.
Master Password never enters
Svelte, the WebView, Tauri command arguments, or logs; Rust verifies a selected
Master Password by reopening the vault and repeats the exact-scope comparison
before lease activation. The preceding Keychain-backed scope preview does not
reset the pending request's Master Password failure budget; only final
successful authentication does. Vault initialization sends the existing
redacted `SecretString` over the verified owner-only Unix socket to the daemon,
which remains the vault authority. After Master Password, Touch ID, or PIN
unlock, the Tauri Rust process may retain one zeroizing `SecretString` for the
configured desktop vault timeout; the WebView receives only method, lock state,
and bounded countdowns. The session is dropped on manual lock, idle or 8-hour
absolute expiry, app exit, macOS sleep, screen sleep, or user-session
deactivation. It does not approve password, key-file, or custom-agent lease
requests; system-agent-only activation is daemon policy, not desktop-session
authority. SSH Password entered in the desktop Hosts form is
transient WebView state, crosses the local Tauri command boundary and verified
owner-only Unix socket only as a redacted `SecretString`, and is cleared from
the form after every submission attempt. It is never logged. Daemon
independently verifies the PIN before activation. At runtime Sloosh rejects a
native helper that is a symlink, has an
unexpected owner, or is group- or other-writable; the installer separately
validates the bundle signature.
Cancellation or helper failure leaves request pending. Unknown SSH host keys
force separate human confirmation: either the terminal approval flow or the
unlocked desktop Hosts screen must show the resolved endpoint and SHA256
fingerprint. New and changed keys are separate states; a changed key displays
both fingerprints and the owning trust file. Desktop confirmation re-resolves
and re-probes immediately before Add or Replace, and a changed preview refreshes
without writing. Only a simple entry in `~/.sloosh/known_hosts` is replaceable;
`~/.ssh/known_hosts` is never modified. Native success returns no bearer lease
token to requester.

The Linux helper, which no package ships yet, differs in four ways:

- The vault master password is stored in Secret Service, such as GNOME Keyring,
  once PIN is enabled. Any process of the same user can read it there while the
  keyring is unlocked; macOS Keychain limits access to the helper. The PIN
  attempt limit slows guessing through Sloosh and does not protect the store.
- The daemon and app read the store without prompting. When it is missing or
  locked, approval asks for the Master Password, and Dangerous Bypass Mode fails
  before network access.
- The helper accepts only `Sloosh` or `slooshd` in its own directory as its
  parent, serves one request, and exits when that parent dies or closes its
  pipe. It makes itself non-dumpable before reading the request, so other
  processes of the user cannot read its memory.
- The daemon and app stay readable, because peer checks and ancestry walks need
  their executable paths. They disable core dumps. Reading their memory from
  another process of the same user is blocked only by the system's
  `kernel.yama.ptrace_scope` setting at 1 or higher.

The PIN verifier is Argon2id with a random salt and versioned parameters in
`~/.sloosh/approval-pin.json`. The file is bounded, owner-only, symlink-refused,
and atomically replaced at mode `0600`. Failed PIN attempts persist across
process restart: attempts 5, 10, and 14 impose 30-second, 2-minute, and
10-minute delays; attempt 15 disables PIN until the human re-enables it with
the Master Password. PIN failures never increment or reset a pending request's
Master Password attempt budget. Touch ID remains usable while PIN is locked.
The same PIN can unlock the desktop vault, but only the native helper receives
it; Rust independently verifies it before retaining or using the returned
vault password.

The shared idle setting lives in `~/.sloosh/vault-settings.json`. It accepts
only 1, 5, 15, or 30 minutes, defaults to 15, and applies to both the desktop
vault session and idle daemon leases. The file is bounded, owner-only,
symlink-refused, and atomically replaced at mode `0600`. Unsafe or corrupt
state fails closed to one minute at runtime. The setting never changes the
8-hour absolute lease/session ceiling.

Long-lived forwards store an opaque `LeaseGrant` scoped to one host and active
lease. They do not retain a short-lived creator CLI PID. Real traffic refreshes
the lease; background validation does not.

Remote routes have a monotonic `Pending -> Active -> Closed` gate. A server-
initiated channel can dial the local target only while the route is `Active`.
The local connect is bounded to 10 seconds and races closure; authorization is
checked again before accept. Stop and expiry close the route before awaiting a
remote cancellation reply, bound that reply to 2 seconds, then drop the SSH
connection regardless.

### 4.3 Local file authority

For SFTP, the CLI alone opens local paths:

- `put`: CLI opens a local regular file and sends its bytes over raw frames;
- `get`: CLI creates a temp file in the destination directory with requested
  mode `0666`, allowing the caller's umask to determine its effective mode,
  and commits it only after a successful final daemon response.

The daemon receives `local_path` only as an audit/display label. It owns the
remote SFTP handle but never opens that local path. This removes the prior
confused-deputy surface where a raw client could ask the daemon to read or
overwrite an arbitrary local file.

`get` refuses overwrite by default. `--force` uses same-directory rename.
Normal transfer failures leave an existing destination unchanged.

The daemon checks the host lease before opening the remote SFTP handle and
sending `TransferReady`. That start-time grant covers the complete in-flight
operation; authorization is not reevaluated during the stream. Idle or absolute
lease expiry blocks a new transfer but does not abort one already ready. This
avoids turning lease lifetime into a NAS file-size or transfer-duration limit.
The daemon replaces `russh-sftp`'s default 10-second per-request timeout with
the pinned Tokio release's far-future timer (roughly 30 years). This is
operationally unbounded, not mathematical infinity, and intentionally trades
bounded wait time for correctness on slow storage. SSH/server/network failure
or explicit daemon/process termination remains the termination path.

### 4.4 Bounded local resources

- NDJSON control message: at most 1 MiB including newline.
- Raw transfer frame: at most 1 MiB. Total transfer size has no application
  cap because a stream may contain any number of frames.
- Session ring: 256 KiB.
- `run`/`peek` reply output: approximately 30,000 trailing Unicode characters;
  the reply reports truncation and points to the bounded spool file when
  persistence is available.
- Spool file: 64 MiB per run, then an explicit truncation marker.
- Spool retention: 64 MiB budget per session directory, oldest first,
  best-effort.
- Spool root: 1 GiB hard application budget across every host/session, charged
  by bytes actually persisted.
- Active spool: active paths are protected but reserve no unused capacity.
  One lazy root index seeds an incremental ledger; later run start/end paths do
  not rescan the full tree. Cleanup deletes oldest inactive files when actual
  output needs room. Delete failure is logged and may stop persistence at the
  cap, but is not propagated as a command failure and never deletes active
  files. Failure to create or write the current run's spool is likewise logged;
  the command and bounded in-memory ring continue, and `spool_path` is empty if
  no run file was created.
- An incomplete initial index pauses new persistence and retries after a
  backoff instead of granting against unknown bytes. Run files use
  collision-safe `create_new`, so reused sequence numbers cannot truncate
  retained history.
- ProxyJump recursion: at most 8 hops, with cycle rejection.
- Vault host mutations bound aliases, hostnames, users, key paths, and route
  expressions before writing the vault; port zero and managed self-routes are
  rejected. Managed routes must reference an existing profile and cannot form
  cycles or exceed 8 hops; referenced profiles cannot be removed. Connection
  route expansion repeats the global 8-hop/cycle checks.

Spool limits cover PTY command output only. They never cap SFTP bytes or
duration. Other resources still have no global process, connection-count,
host-count, audit-log, daemon-log, or user-selected SFTP disk quota.
Operational warning suppression is process-local and bounded to 1,024 hashed
`(diagnostic_code, scope)` keys; it evicts the oldest window at the cap.

### 4.5 Filesystem permissions and path handling

Sloosh-owned private directories are created or repaired to `0700`.
`ensure_private_dir` rejects symlinks, non-directories, and wrong ownership,
then opens with `O_DIRECTORY | O_NOFOLLOW`. On macOS it clears extended ACLs
before applying mode `0700`.

A non-default `$SLOOSH_SOCKET` parent is not owned by sloosh and is never
repaired. It must already be a current-eUID-owned mode-`0700` directory; on
macOS it must also have no extended ACL. Otherwise bind fails without changing
its mode or ACL.

Specific files use these controls:

- daemon socket: `0600` inside a private directory;
- daemon log and audit log: opened `0600` with `O_NOFOLLOW`; macOS extended
  ACLs are cleared;
- spool files: encoded single-component host/session directories,
  collision-safe `create_new`, `0600`, and `O_NOFOLLOW`;
- vault: random `create_new` temp file at `0600`, then atomic rename inside the
  private state directory;
- sloosh known_hosts: set to `0600` after recording;
- local download temp: random `create_new` file requested at `0666`, reduced by
  the caller's umask in the destination directory, then atomic commit.

Agent Skill installation is a local operation (CLI or desktop adapter) and never contacts the daemon
or reads the vault. Targets are fixed beneath the current `HOME`:
`~/.agents/skills/sloosh` for Codex-compatible readers and
`~/.claude/skills/sloosh` for Claude Code. Each path component is opened
relative to an already-open directory descriptor with
`O_DIRECTORY | O_NOFOLLOW`; missing components are created at `0755` and then
opened the same way. Directories and files must belong to the effective UID and
must not be group- or other-writable. Skill and marker reads are bounded to 1
MiB. Writes use a same-directory random `openat(O_CREAT | O_EXCL | O_NOFOLLOW)`
file at `0644`, fsync, and a descriptor-relative atomic commit.

The adjacent `.sloosh-managed.json` marker records the embedded Skill hash.
Sloosh automatically replaces only an unchanged, previously managed Skill.
Externally managed, malformed-marker, or locally modified content is preserved
unless the human explicitly uses `--force` or `--force-skill`. A Skill already
matching the embedded content remains externally managed rather than silently
changing ownership.

Read-only status checks may resolve a final Skill-directory symlink beneath
the same HOME after validating its parent. The resolved directory is opened
with the same ownership, permissions, bounded-read, and no-follow checks.
Broken links and targets outside HOME are errors, not missing installations.
An already-current linked Skill needs no write; installation skips it without
changing ownership. Updates and forced writes through links remain refused:
update the direct managed target instead. Auto installation processes the
portable Codex target before Claude's possible link to it.

These controls protect against other users and common symlink/path mistakes.
They do not stop the owner UID from modifying its own files.

GitHub Release macOS artifacts use a fixed self-signed code-signing identity;
local packaging falls back to ad-hoc signing unless an identity is configured.
The DMG contains a signed native installer and `Sloosh.app` payload. The payload
contains the GUI and private `Contents/Helpers/slooshd`, but no public `sloosh`
executable. The installer installs only `/Applications/Sloosh.app` and creates
no CLI link. It rejects a symbolic-link, non-application, or unrecognized
directory at the app target, validates the new payload's code signature, stages
it on the Applications filesystem, and keeps a same-directory backup until
replacement succeeds.
Before every install, it sends the fixed pre-handshake `Shutdown` request to an
existing private daemon socket without executing any installed bundle. This
also stops a daemon started by a Homebrew, Cargo, archive, or source CLI before
the app existed; the confirmation warns that active sessions and forwards end.
After replacement it removes only a `~/.local/bin/sloosh` symbolic link whose
stored destination exactly matches the legacy helper path inside that target
app. An unrelated file, directory, or link is preserved.

After a successful install, a copied cleanup executable runs outside the disk
image, ejects only the volume that contained the installer, and moves only the
`.dmg` path reported for that mount by `hdiutil` to Trash after explicit user
choice. Ejection or Trash failure leaves the installation intact and is
reported. The installer has no privileged helper and does not bypass normal
macOS filesystem permissions, Gatekeeper, or Privacy controls.

### 4.6 Secret and log handling

The vault uses Argon2id and ChaCha20-Poly1305. A fresh salt and nonce are used
for each save. Successful AEAD decryption is the password check.
Vault envelope version 3 adds inline private keys; version 2 added typed authentication and routing. Version-1/2
plaintext is accepted and rewritten on the next mutation; unknown newer
versions fail with an upgrade-required error before decryption.

Vault mutations and `unlock_for_lease` share one async mutation lock across disk
read-modify-write and cache publication. Unlock reads one `VaultFile` envelope,
derives the key from that envelope's KDF parameters, decrypts that same
envelope's nonce/ciphertext, then publishes the cache as one unit. This prevents
mixed disk snapshots and an older unlock/cache refresh overwriting a newer
mutation. In normal mode the daemon cache is cleared and zeroized after the last active lease
expires. Approval creates a separate temporary cache in the human CLI, which is
cleared after preview and host-key confirmation. Native approval previews in
the daemon use one explicit post-preview cleanup boundary: every error path
discards that preview cache exactly once when no active lease owns its
lifetime; successful activation transfers cache lifetime to the active lease.

`SecretString` redacts `Debug` and zeroizes on drop. The daemon logs request
type, not complete request fields. Audit does not record credentials or command
output, but it does record command text and transfer paths.

Diagnostics use stable codes and value-free scopes where input may contain
paths, commands, or credentials. SSH-config diagnostics retain normalized
directive names and line numbers, never directive values. Repeated operational
failures may be suppressed for 60 seconds and later reported with a count;
fail-closed request errors are still returned to every caller. Desktop command
adapters never render an unexpected wire response through `Debug`.

Vault KeyFile profiles use unencrypted
Ed25519/ECDSA keys directly. RSA and encrypted OpenSSH key files instead supply
their public identity: Sloosh asks the external ssh-agent to authenticate with
that exact public key at most once, never another identity. OpenSSH's public
identity is readable without decrypting its private payload. Encrypted formats
without readable OpenSSH public metadata are rejected. Vault key-file reads
are bounded to 256 KiB and the input buffer is zeroizing.

KeyFile and PrivateKey remain key authority and do not qualify for system-agent-only
automatic leases just because signing is delegated. Inline keys use redacted,
zeroizing secret buffers, encrypted vault storage, and the same 256 KiB limit.
The desktop can run `/usr/bin/ssh-add` once after a successful save when the
human explicitly selects it. Inline keys use child stdin, never argv, env, or
plaintext temporary files. Child output is suppressed to avoid key comments;
failure is a warning distinct from the successful vault save. The inherited
SSH_AUTH_SOCK must match the daemon; encrypted keys require SSH_ASKPASS or
manual loading. Other clients of that agent gain use of the key. Sloosh does
not configure persistence, decrypt these keys, or generate public-key sidecars.
SSH-config hosts retain their existing agent-first, then unencrypted
IdentityFile authentication order. Unencrypted RSA files use the patched
RustCrypto RSA implementation; the RUSTSEC-2023-0071 advisory is not exempted
from dependency checks.

Audit writes are best-effort. Audit is operational evidence, not an
append-only, remote, signed, or tamper-resistant security control.

### 4.7 Host-key bootstrap

HostKeyAlias is honored for both lookups and Sloosh-owned trust writes, verbatim
without adding the network port, as in OpenSSH. The real network endpoint stays
unchanged and is shown alongside the key alias in confirmation previews. The
alias is part of the stale-preview comparison; mismatches remain fail closed.

Explicit named SSH-config aliases are system-owned and resolve before vault
lookup, even while the vault is locked. Their system endpoint, route and
authentication are authoritative; a legacy vault record cannot shadow them.
Unmatched aliases retain vault-first resolution and fail closed when locked.
System-agent automatic grants still reject IdentityFile fallback/custom agents.
Desktop system edits and Agent-auth CLI additions write SSH config directly:
bounded owner-checked no-follow reads, validated directive values, unique exact
root stanzas only, same-directory 0600 temporary file and atomic rename.
Include/shared/ambiguous definitions require manual editing; no private key is
written into config or duplicated into the vault for system-managed hosts.
The desktop's public-key preview may run without vault unlock for explicit
system aliases; vault-backed dependencies still require their credentials.

Approval orders host-key confirmation by dependency: jump hosts first, then
targets. A target reachable through ProxyJump is probed through that route.
Intermediate hops use strict known-host verification and normal authentication.
Only the final unknown target uses a temporary key-capture handler, and the
probe stops before authenticating to that target.

By default, keys require human confirmation. Explicit
`sloosh request --trust-new-host` opts into TOFU for that request's targets and
ProxyJump route after normal lease authorization. It creates no global trust
policy and cannot bypass method-restricted leases. Pending approval does not
connect. Each target connection is limited to 30 seconds and is discarded
after authentication; no reusable session is created. Unknown keys may be
recorded before authentication succeeds. A later failure does not roll back
recorded keys or the lease. Existing-key and algorithm changes remain errors
in either trust store. TOFU does not independently authenticate first contact.
Without explicit TOFU or Dangerous Bypass Mode, probe failure or rejection
leaves the host unknown and connections remain fail closed.

The desktop Hosts screen and `sloosh host trust` expose the same bootstrap as
an explicit human-only operation. It temporarily unlocks a process-local vault
cache, probes only the first actionable key in dependency order, and clears
that cache after each operation. Before writing, it independently unlocks
again, re-resolves the route, and re-probes; alias, endpoint, algorithm, state,
source, and old/new SHA256 fingerprints must match the human-reviewed preview.

Unknown keys may be added. A changed key may be replaced only when the old
entry is one simple Sloosh-managed host line in `~/.sloosh/known_hosts`.
Mismatches sourced from `~/.ssh/known_hosts`, hashed entries, multi-host lines,
and ambiguous duplicates remain hard failures requiring manual investigation.
Sloosh serializes cooperating writers with an owner-only lock, verifies the
expected old fingerprint under that lock, and atomically renames a mode-0600
file. A stale preview, rejected action, failed probe, or pre-rename write
failure does not commit a trust change. Rename is the commit point; a later
parent-directory sync failure is logged instead of falsely reporting an
uncommitted operation.

The desktop connection test follows the daemon's startup policy. In normal mode
it requests an ordinary exact-scope lease, which may activate automatically only
under the system-agent-only policy. Bypass uses an optional readiness check,
not a lease. Both modes run `true` in a fresh reserved PTY session and then kill
that session. Success therefore covers TCP reachability, SSH handshake,
host-key verification, configured authentication, and a working remote shell.
Pending approval, unknown keys, mismatches, ProxyJump lease coverage, and
authentication errors remain fail closed.

## 5. Request capability boundary

The daemon, not the CLI, is the authority for host operations. Current request
classes are below. Except for `Status`, `Hello`, and `Shutdown`, every wire
request first requires a negotiated protocol 3 connection; the table lists
additional authority after that gate in normal mode. Dangerous Bypass Mode
removes the active-lease requirements for host operations, including vault-backed
ProxyJump hops and forwarding traffic. Vault CRUD still requires the Master Password;
credential-cache expiry, SSH authentication, and resource bounds are not bypassed.

| Request or command | Required authority | Notes |
|---|---|---|
| `Run`, `Peek`, `Send`, `Interrupt` | active human-approved or system-agent-only lease for host | PTY access |
| `Open`, `Kill` | active lease for host | create/reuse or terminate session |
| `Put`, `Get` | negotiated connection plus active lease at start | after `TransferReady`, current stream completes under the start-time grant |
| `Forward -L` | active lease for host | loopback listener only; stable grant retained |
| `Forward -R` | active lease for host | remote listener; stable grant retained; exposure follows sshd policy |
| `Status` | no handshake or lease | protocol/version and read-only state disclosure |
| `Hello` | exact protocol version | opens per-connection gate; wrong version leaves it closed |
| `Ls`, `ForwardLs` | negotiated connection, no lease | read-only state disclosure to same UID |
| `ForwardStop` | no lease | only reduces access |
| `Shutdown` / `daemon stop` | no handshake or lease | operational control; same-UID DoS surface |
| `RequestLease` | peer PID, no active lease | creates pending request and anchor; exact system-agent-only scope activates automatically, otherwise DMG macOS may complete it through one direct Touch ID, PIN, or Master Password button and return existing `Ok` |
| `DescribeLeaseRequest` | no active lease | exposes pending request details |
| `ApproveLease` | master password, ancestry proven separate, exact host list | CLI requires TTY; daemon cannot prove TTY from raw protocol |
| `VaultExists` | no lease | metadata only |
| `InitVault` | no existing vault plus new master password | CLI requires TTY |
| `AddCred` | master password | may create first vault; carries explicit agent/password/key-file auth; CLI requires TTY |
| `EnrollHost` | existing vault; native master-password prompt, or existing Keychain credential in bypass | Agent-callable, add-only; no replacement, lease grant, or host-key trust; SSH passwords entered in native helper; no master password returned to caller |
| `ListHosts` | master password | returns sorted non-secret connection metadata; CLI requires TTY |
| `UpdateHost` | master password | preserves current auth unless an explicit replacement is supplied; CLI requires TTY |
| `RmCred` | master password | CLI requires TTY |
| `log` | local file read | no daemon request |

A TTY check is CLI policy, not a server-side protocol credential. A raw same-UID
client can send the underlying vault requests, but still needs the relevant
password and state preconditions.

Desktop host-key preview/record operations are not daemon wire requests. They
are reachable only through the unlocked human desktop control plane, perform
key exchange only against the final unknown target, and retain the same strict
ProxyJump dependency behavior described above.

Touch ID, PIN, and Master Password are local helper policy, not proof carried
on wire. Security property comes from trusted helper checking its parent
executable, completing LocalAuthentication, matching enrolled biometric domain
state or returning native secure input for daemon-side PIN or vault
verification, and returning final approval only after exact scope confirmation.
Helper is the daemon's child, and clients start the daemon through a double
fork, so it does not stay a child of the client that started it. Before
starting the helper and again before activation, the daemon walks its own
ancestry. It refuses native approval when the requesting process is an
ancestor, or when the walk cannot reach the root of the process tree; the
request then stays pending. The same rule applies to the process that runs
`sloosh approve`. Pre-approval vault material goes only to trusted daemon and
is cleared on failure. No
Developer ID certificate or notarization is assumed. Release CI's fixed
self-signed identity keeps the Keychain designated requirement stable across
updates without adding a system trust anchor; local ad-hoc signing and
Gatekeeper limits are documented in installation guide.

## 6. Lease and forward timing

- Pending lease request: 15 minutes before approval must be requested again.
- Lease idle limit: shared vault timeout (1, 5, 15, or 30 minutes; default 15).
- Lease absolute limit: 8 hours.
- Lease reaper interval: 60 seconds. API use also prunes synchronously.
- Forward grant check interval: 15 seconds without touching idle time.
- Real accepted forward traffic revalidates and touches the lease.
- Remote target connect timeout: 10 seconds.
- Remote listener cancellation timeout: 2 seconds, followed by SSH teardown.
- Native helper interaction timeout: 2 minutes; Touch ID evaluation: 60 seconds.
- Session idle limit: 8 hours, checked every 5 minutes.

Lease expiry does not terminate persistent PTY sessions or their remote
processes. It blocks later access. A forward is live network access, so expiry
closes its listener and existing tunnels, with up to the forward reaper interval
of detection delay when no new connection arrives.

An SFTP stream already past `TransferReady` is also allowed to complete. The
8-hour absolute cap applies to starting later operations, not to truncating an
authorized in-flight file transfer.

## 7. Host-key and remote-host limitations

The routed approval probe proves only the key observed through the selected
route. A compromised network path or already-trusted jump host may present a
false target key. The human must compare the SHA256 fingerprint with an
independent source for high-value hosts.

SFTP `put` opens the remote path with create/truncate/write. Interruption can
leave a partial remote file. There is no remote atomic replace, checksum, or
resume protocol. `get` protects the local destination with a temp file and
atomic commit, but an abrupt CLI process kill can leave an orphan temp file.

## 8. Explicit non-guarantees and residual risks

Sloosh does not guarantee protection from hostile same-UID code. Such code may:

- connect as a raw UDS client because the daemon intentionally accepts
  same-user tools and derives authority from peer PID/ancestry, not client
  executable identity; ordinary requests still require a correct protocol 3
  `Hello` first;
- issue pre-handshake `Status` or `Shutdown`, then negotiate and issue unleased
  `Ls`, `ForwardLs`, `ForwardStop`, lease-request, and metadata requests;
- inherit a lease when injected into or launched under the authorized anchor's
  process tree, or use a stolen `SLOOSH_LEASE` token;
- replace or inject into a process at the expected canonical executable path;
- replace bundled native helper or installed app as same UID; self-signed or
  ad-hoc signing is integrity structure and update identity, not protection
  from hostile owner writes;
- delete, replace, or tamper with owner-writable vault, known_hosts, audit,
  spool, socket, or daemon state;
- exhaust CPU, memory, descriptors, pending requests, sessions, connections,
  audit/daemon logs, or user-selected SFTP storage even though protocol frames
  and PTY spool are bounded;
- read process memory or environment if OS permissions/debug policy already
  permit it.

Client daemon verification compares eUID and the selected `slooshd` canonical
path. It does not verify a code signature, binary hash, inode identity, launch
service identity, or absence of runtime injection.

Human approval and automatic system-agent policy both grant host capability,
not command intent. Once authorized, an agent can run arbitrary remote
commands, transfer files, and create allowed local or remote forwards for that
host. Any same-UID process able to request a qualifying scope and use the
system agent can therefore obtain this capability without a Sloosh approval
prompt. A remote forward may expose a server-
side listener according to sshd policy. Sloosh does not inspect shell commands
for safety.

Spool append and eviction still use synchronous filesystem calls. A slow or
stalled spool filesystem can delay PTY consumption and other spool writers at
budget pressure, although the ledger avoids per-run full-tree scans and keeps
cleanup errors out of command results.

Audit can be missing, partially written, deleted, or modified by the owner. Do
not use it as the sole control for compliance or incident evidence.

The UDS protocol is not encrypted at the application layer. Confidentiality
relies on local OS isolation and point-to-point socket access.

## 9. Reporting a vulnerability

Prefer a
[private GitHub Security Advisory](https://github.com/ReiSuzunami/sloosh/security/advisories/new)
when that feature is enabled. Include affected version/commit, platform,
reproduction steps, impact, and any proposed fix.

If private advisory reporting is unavailable, contact a maintainer privately
using contact information published on the repository or maintainer profile.
Do not open a public issue containing exploitable details before a coordinated
fix is available. Never include real vaults, passwords, lease tokens, private
keys, or sensitive spool/audit contents in a report.
