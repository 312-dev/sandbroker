# macOS port (plan)

Target: Graysons-MBP-16, replacing the broker on GRAYTHINKPAD (retired). The Python core is
portable: on macOS 274 tests run and the only failures are the two `SessionBusIsNeverLaunched`
tests, which count stray D-Bus daemons through `/proc`, a Linux-only problem (macOS `op` uses
no session bus). The work is the install and service layer, and where the tokens live.

## Linux piece -> macOS piece

| Linux | macOS |
|---|---|
| system user `sandbroker`, group `claude-broker` (`useradd`, `groupadd`) | hidden role account `_sandbroker` (uid < 500, no home, shell `/usr/bin/false`) and group `claude-broker` via `dscl`; `gray` joins the group |
| `sandbroker@<vault>.service` (one process per vault) | one LaunchDaemon per vault, `dev.312.sandbroker.<vault>`, `KeepAlive`, `UserName _sandbroker`, `Umask 077` |
| `sandbroker-sweep.timer` | LaunchDaemon `dev.312.sandbroker-sweep` with `StartInterval` |
| `sandbroker-bridge` user unit (bubblewrap sandbox relay) | not ported: it exists for bubblewrap's seccomp and network namespace, and sessions on the Mac do not run under bubblewrap |
| systemd hardening (`ProtectSystem`, `ProtectHome`, `PrivateTmp`, `/dev/shm` mask) | none of these exist under launchd. What remains is the uid boundary: `_sandbroker` owns `/opt/sandbroker/var` mode 0700 and `gray` cannot read it. Named below as the main loss |
| tokens: `/opt/sandbroker/var/tokens/<vault>.token`, 0600, plaintext | the System keychain (below) |
| socket dir `/opt/sandbroker/run`, socket 0660 group `claude-broker` | same path and modes; `SO_PEERCRED` is not used, the group check is filesystem permissions, which macOS honours the same way |
| `/proc/<pid>/cmdline` world-readable | `ps` shows every user's argv on macOS too, so the existing rule (secrets in env, never argv) carries over unchanged |
| `install.sh` (systemctl, `/etc/systemd`) | `install-macos.sh` beside it; `install.sh` stays Linux-only |
| `sandbroker unlock` via sudo | same, sudo works the same way |

## Tokens: keychain, not files

The Mac rule is no secret on disk in plaintext. The token files are 0600 to the broker uid, but
they are still plaintext. Proposed: each vault's service-account token is a generic password in
the **System keychain** (`/Library/Keychains/System.keychain`, encrypted, readable only by
root). launchd starts the daemon as root; a small root-only step reads that vault's token and
hands it to the broker over a pipe, and the process drops to `_sandbroker` with
`setgid`/`initgroups`/`setuid` before it opens the socket. The token is only in memory. Code
change: `config.token_file()` gains a keychain source, read once at start-up.

Moving the tokens off the laptop without anyone seeing them: the laptop's root reads the file
and streams it over ssh into `security -i` on the Mac (a command on stdin, so the value never
appears in argv). No agent and no terminal prints it; a fingerprint (sha256 of each side,
compared, never shown) proves the copy.

## Order

1. Branch `mac-port` (this file). `install-macos.sh`, the launchd plists, the keychain
   token source, the privilege drop, skip the two `/proc` tests on Darwin.
2. Tests on the Mac: the suite plus a new one for the token source and the uid drop
   (perturbed: a daemon that keeps root must fail the test).
3. Grayson approves, then install on the Mac for the Dev vault only. Check from a session:
   `list_items` works, `gray` cannot read `/opt/sandbroker/var`, and a resolved value is
   redacted.
4. Production vault, then the MCP registration for every session (`sandbroker-dev`,
   `sandbroker-production`, same names as on the laptop so nothing else changes).
5. The laptop broker stops only after step 4 is verified; its alerts are acknowledged first.

## Open

- Leak alerts: `notify_command` (ntfy) needs its token on the Mac too; same keychain path.
- The Mac mini forced-command key in `/opt/sandbroker/ssh/` (Last.fm env push) is re-keyed
  from the Mac's broker after step 4.
