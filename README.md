# NetRiser

Lost access to a remote computer? Or need to revive a broken one? NetRiser
helps you get back in. It monitors connectivity and attempts targeted recovery
before you need someone on site to restart the machine, and it finds and
disables software and firewall rules on the machine itself that block remote
access. On a machine that is already cut off, install it from a USB drive: it
needs no internet and undoes what is blocking access.

NetRiser is a cross-platform network watchdog for systems that use physical and
mesh-network interfaces. It checks external and optional mesh connectivity,
records incidents, and can perform bounded recovery actions when routes or DNS
fail. The application is a standalone Go executable for Linux, Windows, and
macOS.

NetRiser does not guarantee network availability or protect against every
misconfiguration. Recovery changes system routes and may restart network or
overlay services. Review the configuration and test it on a system you can
access locally before enabling remediation on a remote host.

## Install

Linux and macOS require administrator privileges. Windows requires an elevated
PowerShell session. Installers migrate an existing Mesh Watchdog configuration
and install the NetRiser service.

```sh
curl -fsSL https://netriser.repentandliveholy.org/install.sh | sh
```

```powershell
irm https://netriser.repentandliveholy.org/install.ps1 | iex
```

**Windows without the internet (USB drive).** The program file is its own
installer: double-click `netriser-windows-amd64.exe` (or run
`netriser install` as Administrator). It asks for administrator rights,
then at most three questions: the language; whether to disable software that
blocks connections on the computer, if it finds some (see
[Local block recovery](#local-block-recovery)), and whether to restart
Windows if that is still needed; otherwise whether to use the recommended
settings (`n` asks every setup question). It installs to
`%ProgramFiles%\NetRiser` with the same backup, rollback and migration as the
PowerShell installer, and needs no network access. Windows may warn about a
downloaded file ("Windows protected your PC": More info, Run anyway); a copy
from a USB drive usually does not. `netriser install --yes` answers every
question with its default.
It is the same file that `install.ps1` downloads, so one program serves both
cases: installed online on a reachable computer, or carried on a USB drive to
one that cannot be reached.

**Linux and macOS without the internet.** Copy `netriser-<os>-<arch>` (from
the Downloads section) to the machine and run:

```sh
chmod +x netriser-linux-amd64
sudo ./netriser-linux-amd64 install
```

It runs the same steps as `install.sh` (questions, backup, migration,
rollback, service) with this file instead of a download, and needs no network
access. `--yes` answers every question with its default; `--lang=ru` selects
the language.

Downloads, checksums, and release metadata are available from the
[distribution page](https://netriser.repentandliveholy.org). Source and release
history are published at [GitHub](https://github.com/repentandliveholy/netriser).

The installer prints download, checksum, backup, configuration and service
steps. Before it stops or changes anything, the verified binary asks every setup
question (see [Setup](#setup)). Unix prompts read from the terminal, including
with `curl | sh`. On a rerun, each question offers the current setting and Enter
keeps it. Declining to save cancels the installation without changes.

For unattended installation, choose settings with environment variables on the
`sh` process (PowerShell reads the same variables):

```sh
curl -fsSL https://netriser.repentandliveholy.org/install.sh | \
  NETRISER_NONINTERACTIVE=1 NETRISER_OBSERVATION_MODE=false \
  NETRISER_AUTO_UPDATE=true NETRISER_ENABLE_REBOOT=false \
  NETRISER_ALLOW_VPN_BYPASS=false sh
```

Without a terminal, a new installation uses the defaults (recovery on, VPN
bypass off, reboot off, updates on); an existing installation keeps its
settings except those selected by the variables.

## Setup

`netriser setup` (alias `nr setup`) asks the installation questions and applies
the answers. Run it at any time to change them; it restarts a running service
when something changed.

The first question chooses the language of the questions: English, Русский or
Français (stored as `language`; the installers ask it too, or take
`NETRISER_LANG=en|ru|fr`). Every question explains what it does and shows what
Enter selects, for example `[Y/n · Enter = yes (default)]` or
`[Enter = no (current) · default: yes]`. Answers are `y`/`n` in every
language. Output is colored on terminals;
set `NO_COLOR=1` to disable colors. The questions cover:

1. **Observation mode**: read-only operation that records incidents and planned
   actions without changing anything, and so repairs nothing. Off for new
   installations.
2. **Connectivity probes**: the internet probes are tested live; if this network
   blocks them, enter targets it can reach. Optional mesh/VPN endpoints are
   monitored separately.
3. **VPNs and overlays**: the interfaces present on the host are listed. The
   full-tunnel answer (`full_tunnel`) selects the mode described under
   [VPNs and overlays](#vpns-and-overlays); hosts with a full tunnel name the
   interfaces that carry it (`allowed_default_interfaces`) and choose whether
   access or keeping traffic in the VPN comes first (`allow_vpn_bypass`).
   Unrecognised VPNs can be described.
4. **Recovery actions**: route cleanup, overlay quarantine, network restart,
   DNS recovery (Linux), and the uplink interface (or auto-detection).
5. **Emergency reboot** and the minimum outage before it.
6. **Automatic updates**.

The answers end with a summary of changes and a confirmation. Comments and
unrelated settings in the configuration file are preserved.
`netriser setup --non-interactive --observation-mode=false` applies explicit
settings without questions; `netriser init-config` creates a missing
configuration without asking.

### Trying NetRiser on a production host

Turn observation mode on (answer yes in setup, or `nr observe on`). NetRiser
then records incidents and the actions it would have taken, but changes no
routes, services, DNS configuration or binaries. Review the log (`nr logs`, or `nr live` in real time) and the
incident directory (`nr check-config` shows its path) for a while, then enable
recovery with `nr observe off`. Switch back at any time with `nr observe on`.

## Migration from Mesh Watchdog

The 1.2.0 installers stop and disable the legacy service before migration. They
run `netriser migrate`, install the NetRiser service, and restore the legacy
service if migration or service installation fails. Existing configuration is
retained, including reboot policy and user-selected settings. Historical state,
log, incident, and lock paths remain in place; migration does not move or erase
those files. The default update URL changes to the NetRiser distribution host;
custom update URLs remain unchanged. See [MIGRATION.md](MIGRATION.md) for the
manual procedure and platform paths.

The installed command is `netriser`. `nr` is a short alias, and
`mesh-watchdog` remains available as a compatibility alias. Windows adds the
command directory to the machine `PATH`; its `.cmd` aliases invoke the
canonical executable so updates affect the service binary. The background
service is named `netriser`.

## Configure

The default configuration is `/etc/netriser/config.yaml` on Linux and macOS,
and `%ProgramData%\netriser\config.yaml` on Windows. Copy
[config.example.yaml](config.example.yaml) as a starting point. Run commands
with `--config PATH` to use a different file.

Important settings:

| Setting | Purpose |
| --- | --- |
| `canary_targets` | Public network probes, specified as `host:port` values. |
| `min_healthy_targets` | Distinct internet probes that must answer (default 2, capped at the number configured). |
| `mesh_canaries` | Optional endpoints reachable through the mesh. |
| `dns_canaries` | Hostnames used to check system DNS resolution. |
| `allow_dns_recovery` | Permit restoration of a known healthy Linux resolver configuration. |
| `management_interface`, `management_gateway` | Optional physical uplink overrides. |
| `observation_mode` | Read-only mode: log incidents without recovery actions or updates. Off for new installations. Toggle with `nr observe on\|off`. |
| `allow_route_sanitation` | Permit targeted cleanup of suspicious routes. |
| `allow_service_quarantine` | Permit stopping an overlay service that publishes a rogue route. |
| `max_restore_attempts` | Restarts of a stopped overlay that may cut connectivity again before it is left stopped (default 3, `0` = unlimited). |
| `monitored_services` | Services eligible for quarantine; `"*"` means any service of a detected overlay. |
| `allowed_default_interfaces` | Overlay interfaces allowed to carry the default route, such as `tailscale0` on a host that uses a Tailscale exit node. |
| `allow_vpn_bypass` | Permit removing the routes of, or stopping, a full-tunnel VPN that cut the host off. Off for new installations. |
| `overlays` | Definitions for VPNs and overlays that are not recognised automatically. |
| `allow_network_restart` | Permit supported network-stack recovery. |
| `local_block_recovery` | Windows: disable software on the host that blocks its own access ports (see [Local block recovery](#local-block-recovery)). Default `true`. |
| `access_ports` | TCP ports used for remote access and the local block check (default `[22, 3389]`). |
| `protected_components` | Services and drivers local block recovery never disables, in addition to the built-in list (`*` wildcards allowed). |
| `enable_reboot` | Permit emergency host reboot. Defaults to `false`. |
| `auto_update`, `update_url` | Control update checks and the distribution endpoint. |
| `update_public_keys` | Extra trusted release-signing keys for a self-hosted mirror. |
| `check_interval_sec`, `recovery_interval_sec` | Wait after a completed check: 60 seconds while healthy, 15 seconds during an IP outage. |
| `reboot_min_outage_sec` | Require a measured continuous outage before an enabled reboot; defaults to 300 seconds. |

Set only recovery actions appropriate for the host. Configurations created
before 1.3.0 that do not mention `observation_mode`, `allow_vpn_bypass` or
`monitored_services` keep their previous behaviour (recovery on, VPN bypass on,
the five original overlay services); `netriser setup` can change them.

## VPNs and overlays

NetRiser recognises these protocols by interface name (on Windows also by
adapter description):

| Kind | Protocols |
| --- | --- |
| Mesh overlay | NetBird, Tailscale/Headscale, ZeroTier, Nebula, Yggdrasil |
| Full-tunnel VPN | WireGuard, OpenVPN (including DCO), IPsec (strongSwan, Libreswan, Windows IKEv2/L2TP/SSTP), Mullvad, NordVPN, Cloudflare WARP, ProtonVPN, Cisco AnyConnect, GlobalProtect, FortiClient, generic `tun`/`tap`/`utun` tunnels |

NetRiser exists to keep a machine reachable. Internet access is the
precondition for that, so it is restored first, except on a host that must
never send traffic outside its VPN. `netriser setup` asks whether the host
routes all of its traffic through a VPN or exit node and stores the answer as
`full_tunnel`. Three modes follow:

| Setup answers | A VPN or exit node holding the default route | When checks fail |
| --- | --- | --- |
| No full tunnel (`full_tunnel: false`) | Removed immediately, even while the internet works; a VPN stopped for this is not restarted | Overlay routes removed, services stopped |
| Full tunnel, access first (`full_tunnel: true`, `allow_vpn_bypass: true`) | Allowed on `allowed_default_interfaces` | A VPN that cut the host off is stopped, then restarted at most `max_restore_attempts` times |
| Full tunnel, privacy first (`full_tunnel: true`, `allow_vpn_bypass: false`) | Allowed | The VPN is never bypassed; only the uplink below it is repaired |

**Access check.** Internet probes show whether the machine reaches the
internet, not whether you can reach the machine: a working full tunnel with a
kill-switch, or a broken Tailscale, leaves the internet up and access down.
`mesh_canaries` lists 2-3 always-on hosts in the network you connect through
(an address alone is pinged, `host:port` is connected to; Windows hosts do not
answer ping by default). If none answers in two consecutive checks while the
internet works, a host with a full tunnel where access comes first stops the
VPN that carries all traffic; other hosts log it. `nr status` shows
"Remote Access".

### Local block recovery

Software on the machine itself can cut it off while the machine keeps
running: a firewall driver (a Windows Filtering Platform callout) that holds
every new connection, a firewall rule or service that drops SSH, a kernel
module. The VPN client may still answer pings, but SSH and RDP time out.
Route repair, network restarts and reboots do not help, because the cause is
loaded again at startup.

The host connects to its own listening `access_ports` on its own address
(every 5 minutes while the internet checks pass, in every check during an
outage or once a block was seen). Nothing outside the host is involved, so a
failure means something on the host blocks it. After two such checks in a row
NetRiser undoes what is new since the host last worked, then checks again.

**Windows.** Disabled (start type set to Disabled and stopped):

- the loaded drivers and automatic services that are new or changed since the
  host last worked (a record of the working state, `components.json` in the
  state directory, is updated at most hourly while checks pass; anything first
  seen less than an hour before the block counts as new). When a new driver
  is found, services are disabled only if they start it;
- without such a record (NetRiser installed on a host that is already
  blocked): loaded drivers created without a signed driver package and
  without a trusted signature, which Windows loads only in test mode, and the
  services that start them;
- with a record, when nothing is new: the same untrusted drivers, even if
  they ran for a long time without blocking (a test build can start blocking
  later with nothing changed). Set `local_block_untrusted_drivers: false`
  (asked in `nr setup` and by the `.exe` installer) to disable only what
  changed since the host last worked.

Never disabled: components signed by Microsoft as part of Windows, device
drivers, boot drivers, remote access tools and VPN clients (SSH, RDP,
Tailscale, ZeroTier, NetBird, WireGuard, OpenVPN, AnyDesk, TeamViewer, Radmin,
Cisco, Fortinet, GlobalProtect and others), and `protected_components`. If a
disabled driver cannot be unloaded, a restart finishes the fix; it happens
only with `enable_reboot`, once per outage. Otherwise the log says to restart.

**Linux and macOS.** A connection from the host to its own address goes over
loopback there, and firewalls usually let loopback through, so NetRiser
creates a temporary virtual Ethernet pair for each check (Linux: `nrprobe0`
and `nrprobe1`, veth; macOS: `feth3170` and `feth3171`) with the addresses
198.18.231.1–2, sends a TCP SYN to the host's address from the far side and
removes the pair afterwards. The connection arrives on a real interface and
passes the input rules like a remote one. Policy routing rules for the
host's address (NetRiser's own management table, VPN clients) are bypassed
for the probe addresses during the check. On macOS with
`net.inet.ip.check_interface=1` (strong host model, which drops a packet for
the address of en0 that arrives on another interface) the probe asks for the
pair's own address, 198.18.231.1, instead; pf rules limited to en0 are then
not seen. A port counts only after it has
accepted this check at least once: a firewall that admits SSH only from
certain networks or interfaces is not mistaken for a block (`nr blockers`
lists such ports as "Not counted").

Undone, when new or changed since the host last worked:

- Linux: nftables tables and iptables tables (legacy and nft backends) that
  filter traffic to or from the host: a new table is removed (a new iptables
  table emptied), a changed one is put back to its copy from before the
  change (copies are kept in `rules/` in the state directory while checks
  pass). Changes in chains managed by Docker, Kubernetes, VPN clients and ban
  tools (fail2ban, CrowdSec) and set contents are ignored. Enabled systemd
  services that load firewall rules (firewalld, ufw, nftables, iptables,
  shorewall, a unit running `nft`, `iptables`, `ipset` and the like) are
  stopped and disabled. Kernel modules without a signature built outside the
  kernel tree are blocked from loading (`/etc/modprobe.d/netriser-disabled-*`)
  and unloaded; without a record, or when nothing is new and
  `local_block_untrusted_drivers` is on, they are chosen even if old.
  Graphics, ZFS and virtualization modules are never touched.
- macOS: pf turned on, the pf ruleset and anchors (Apple's own anchors
  excepted), the application firewall's "Block all incoming connections",
  and launch daemons in `/Library/LaunchDaemons` that load firewall rules
  (`launchctl disable`). Network extensions (content filters such as LuLu or
  Little Snitch) are only reported: removing one needs your approval in
  System Settings.

Never touched on Linux and macOS: SSH, remote desktop tools, VPN and overlay
clients, NetworkManager, systemd-networkd and resolved, Docker and
Kubernetes, NetRiser, and `protected_components`.

**Firewall changes and allowlists (since 1.3.7).** The probe's address
198.18.231.2 is a stranger to the host's firewall, so a host that admits SSH
only from some addresses drops it although nothing is wrong. Before 1.3.7
NetRiser took that for a block and put back the world-open copy of the table
the administrator had just restricted, while `ufw status` kept showing the
restricted rules. Now:

- Linux: when a port fails, the probe is tried again with a rule admitting
  only the probe (`-i nrprobe0 -s 198.18.231.2 -p tcp --dport <access_ports>`,
  comment `netriser-probe`) at the top of every input and output chain of the
  filter tables (iptables legacy and nft, native nftables tables such as
  firewalld's). It exists for those few seconds and matches only the
  temporary veth, so nothing from outside can use it. A port that passes then
  is "restricted by firewall rules": not a block, unless those rules changed
  since the host last worked.
- Before disabling anything, NetRiser checks whether people still get in:
  an SSH login since the probe began failing (sshd in the journal), or a
  connection to the failing port that is still sending (`ss -ti`). If so,
  the host is not cut off and nothing is changed, firewall or not; the log
  says so once, `nr status` shows "Local Block Held", `nr blockers` shows
  "Real clients", and it looks again every 10 minutes (Linux).
- A firewall change (a changed or new ruleset, a new service that loads
  rules; Linux and macOS) is **only reported** by default: the probe cannot
  tell an allowlist from a lockout. `nr blockers disable` undoes it on
  request. `nr setup` asks whether to undo such changes automatically
  (`local_block_undo_firewall: true`); then one is undone once the block has
  lasted `local_block_rules_grace_sec` (default 3600) with nobody connecting
  or logging in. Answer no if SSH is admitted from certain addresses only.
- **Closed to everyone is a mistake.** On Linux NetRiser also reads the
  rules: when a change leaves an access port admitted from no address and
  no interface at all, where it was admitted from somewhere before (ufw
  enabled without an SSH rule, the last allow rule deleted), that is no
  allowlist. NetRiser writes a warning to every logged-in terminal (`wall`)
  and to the log at once, waits while a session is alive, and puts the
  previous rules back once nobody has connected or logged in for
  `local_block_rules_grace_sec`, whatever `local_block_undo_firewall` says.
  What it cannot read (named sets, maps, negations) counts as admitting:
  it may miss such a lockout, never take an allowlist for one. To keep a
  port closed on purpose, add the ruleset to `protected_components`.
  A login after such a change accepts it as deliberate (`nr status`:
  "Firewall Accepted"); a session that merely survived the change does not,
  since `ufw enable` keeps established sessions while locking out new ones.
- When NetRiser does replace a ruleset, the live rules no longer match what
  ufw or firewall-cmd shows. `nr status` and `nr blockers` then say
  "FIREWALL DIFFERS" (and the log repeats it daily) until you run
  `nr blockers restore <name>` or reload the firewall configuration.

Kernel modules, Windows drivers and services and other non-firewall causes
are still undone at the second failed check when nobody gets in.

```sh
nr blockers                  # local access check and what would be disabled now
nr blockers disable          # disable it now (asks; --yes to skip the question)
nr blockers restore all      # undo: start types, services, rules and modules back
```

The files stay in place. A restored Windows component or Linux/macOS service
starts again at the next restart; restored rules are loaded at once. If it
blocks the host again, it is disabled again unless it is listed in
`protected_components`. On Windows, filters that exempt the host's own
connections (loopback) are not detected. If a firewall service loads the old
rules again at boot, the check finds the block again and repeats the undo.

In the field on 2026-11-24 a Windows workstation had been unreachable over SSH
and RDP for days; restarting did not help because a test-signed firewall
driver started again with Windows. NetRiser was installed from a USB drive
with the double-click installer. 84 seconds after the service started it
disabled the driver and the service that starts it, and SSH and RDP answered
again without a restart.

Configurations without `full_tunnel` (before 1.3.2) keep the earlier
behaviour: overlay routes are handled only when checks fail. `nr status` shows
the active mode as "Default Route".

A **mesh overlay** should never carry the host's default route. If it does (for
example an exit node selected by mistake), NetRiser removes the route and, if
needed, stops the overlay's service, then restarts it after recovery. List the
interface in `allowed_default_interfaces` when the host uses an exit node on
purpose.

A **full-tunnel VPN** carries the default route on purpose, often with a
kill-switch. NetRiser leaves it alone unless `allow_vpn_bypass` is true. With
bypass enabled, a VPN that cut the host off has its routes removed or its
service stopped (WireGuard for Windows: `WireGuardTunnel$<tunnel>`, Linux:
`wg-quick@<iface>`, plus the known services of the products above); traffic then
leaves outside the VPN until the VPN is restarted after recovery. Enable it only
on hosts where regaining access matters more than keeping traffic inside the VPN.

`ppp*` interfaces are not treated as VPNs because they are often the physical
PPPoE uplink. Describe anything else under `overlays`:

```yaml
overlays:
  - name: corp-vpn
    interface: "^corp[0-9]+$"    # regular expression; Windows: alias or description
    kind: vpn                    # vpn (full tunnel) or mesh
    services: ["corp-vpn.service"] # "{iface}" expands to the interface name
```

On Windows, an overlay without a known service is contained by disabling its
adapter and re-enabling it after recovery. On macOS, Tailscale, NetBird and most
VPN clients share `utun` interfaces, so they are handled as generic tunnels.

If the physical uplink adapter is disabled by hand, NetRiser on Windows keeps
the last confirmed adapter as the uplink; at stage 3 it enables the adapter,
waits for an IPv4 address and restores the default route. If another working
connection keeps the host online, nothing is changed. Emergency reboot is
disabled by default and should remain disabled unless unattended reboot is an
explicit operational requirement.

With default thresholds, recovery stages 1, 2 and 3 occur on consecutive failed
checks, separated by 15 seconds plus probe/action time. Initial outage detection
can take up to the normal monitoring interval plus probe time. Existing explicit
stage thresholds are retained. Reboot additionally requires the configured
minimum outage, startup grace, final connectivity check and reboot budget;
DNS-only failure never triggers reboot. NetRiser reboots at most once per
outage: after the restart, checks and stages 1-3 run again, and if access
still does not return it stops acting and only keeps checking until
connectivity returns (`nr status` shows "Recovery Paused").

Blocked probes are told apart from a missing internet: if the internet probes
fail but the system resolver still resolves `dns_canaries` and the router
answers ping, the probe addresses are probably blocked on this network (a
national firewall, a corporate filter). Stages 1-2 still run, but network
restart and reboot are held back; NetRiser logs it, suggests replacing
`canary_targets`, and `nr status` shows "Internet Probes: look BLOCKED".

## DNS recovery

DNS failures are detected separately from loss of IP connectivity. On Linux,
NetRiser can restore a previously confirmed resolver configuration and restart
its managed DNS service. On Windows and macOS, DNS diagnostics are available;
this resolver-file recovery mechanism is Linux-specific. DNS-only failures do
not trigger overlay quarantine, WAN restarts or emergency reboot.

## Commands

```sh
netriser status
nr status                    # same application, short command
netriser setup               # answer the installation questions again
netriser check-config        # validate settings; show log and incident paths
netriser logs                # last 50 log entries (nr logs 200, nr logs all)
netriser live                # log entries in real time (Ctrl+C to stop)
netriser init-config         # create defaults if missing; keep an existing config
netriser run                 # foreground mode
netriser observe on|off      # read-only observation mode or active recovery
netriser blockers            # software or firewall rules on this host blocking connections
netriser service install     # install or update the system service
netriser service stop
netriser update --check
netriser autoupdate off
```

The `--config PATH` flag can be used before the command, for example:
`netriser --config /path/to/config.yaml status`. Use `netriser --help` for the
complete command list. On Linux, service installation requires systemd.

## License

NetRiser is licensed under the [MIT License](LICENSE).
Copyright (c) 2026 Muslim Bayraktar.

Third-party components retain their own licenses. Their copyright notices and
license texts are included in [THIRD_PARTY_NOTICES](THIRD_PARTY_NOTICES).
Installers place both files in `/usr/local/share/doc/netriser` on Linux/macOS,
or the `licenses` directory beside `netriser.exe` on Windows.

## Build

Requires a Go toolchain compatible with the version in `go.mod`.

```sh
./build.sh
./scripts/build-release.sh
```

Both scripts build pure-Go binaries (`CGO_ENABLED=0`) for Linux amd64/arm64,
Windows amd64, and macOS amd64/arm64. The release script creates canonical
NetRiser asset names, SHA-256 checksums, a signed update manifest, installer
scripts, public docs, and a static distribution page in `dist/`. Signing needs
the offline release key; see [RELEASING.md](RELEASING.md). The historical
Mesh Watchdog download host remains separate during the migration so older
clients continue receiving matching legacy binaries and checksums.

## Security and limitations

- The service needs administrator/root privileges to inspect and repair routes,
  manage services, and apply network changes.
- Recovery can temporarily affect connectivity. Use observation mode and
  validate behavior before enabling actions on production or remote systems.
- IPv4 route recovery is the primary remediation scope. IPv6 information may
  appear in diagnostics, but IPv6 routes are not actively repaired.
- Updates are accepted only when the release manifest (`version.json`) carries a
  valid Ed25519 signature (`version.json.sig`) from a key built into NetRiser or
  listed in `update_public_keys`. The manifest holds each binary's SHA-256, so a
  compromised or spoofed distribution host cannot push a binary. Older releases
  are never installed, even with `--force`. Automatic updates run only outside
  observation mode, while connectivity is healthy.
- The initial `curl | sh` installation trusts HTTPS and the distribution host.
  To verify a download independently, check `sha256sums.txt` against
  `sha256sums.txt.sig` with the public key published in the repository
  (`internal/updater/releasekey.go`): `go run ./cmd/netriser-sign verify sha256sums.txt`.
- NetRiser relies on operating-system tools such as `ip` and `systemctl` on
  Linux, PowerShell networking cmdlets on Windows, and `route`/`launchctl` on
  macOS. Linux service management requires systemd.
