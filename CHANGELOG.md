# Changelog

All notable changes to Sopdet are documented here. The format is based on
Keep a Changelog, and this project adheres to Semantic Versioning.

## [Unreleased]

### Fixed

- Go inventory deltas no longer report records omitted by the byte budget as
  removed. They preserve the total count and omission details, and the next
  delta accounts for changes confirmed during a trimmed scan. A delta that
  leaves out an entity also retains its last confirmed fingerprints.
- The Go agent and PowerShell package now follow queued inventory with a
  current snapshot even when the endpoint and key are unchanged. Previously,
  a change that reverted during an outage could replay and remain on the
  receiver despite successful later scans. A failed repair no longer leaves
  the old baseline available for another delta.

## [0.3.1] - 2026-12-31

### Security

- The Windows deployment wrapper rejects reparse-point or untrusted install
  directories, replaces inherited permissions with a SYSTEM/Administrators-only
  DACL, refuses existing contents that SYSTEM or Administrators do not own,
  downloads to a randomized staging path, and verifies the installed file again
  before privileged execution.
  An existing directory holding files owned by an individual account must be
  reviewed and cleaned up first (GHSA-8cc2-7cx4-48h6).

### Fixed

- The rolling `unsigned-latest` release is published only after the `ci` workflow
  succeeds for the current tip of `main`. It previously published on every push,
  including commits whose CI run failed. Manual runs have the same requirement.

### Development

- The secret gate supports reviewed false positives. A blocking finding now
  prints only its detector, ggshield `ignore_sha` and location. A matching entry
  in `.secret-gate-false-positives.json`, read from the destination branch so a
  push can't approve itself, lets that exact finding pass. The first entry
  covers a `Generic Password` match on collector code in the initial commit.
  That match made every new tag or branch push fail its full-history scan,
  which blocked the `v0.3.0` release tag.
- The secret gate now scans annotated tags before they are pushed, instead of
  refusing them. It scans the complete text of every tag object in the chain
  (headers, message and signature) alongside the commit history, so a signed,
  annotated release tag such as `v0.3.0` can be published. It also brings
  sopdet's gate up to the current shared version: commit messages are scanned
  too, every scanned document needs its own clean result, and commits with
  merged tag annotations are refused.

## [0.3.0] - 2026-11-18

### Fixed

- Windows artifact signing now resolves each setting from explicit parameters,
  environment variables, then the local envfile, including both trust profiles.
  Release and Make signing commands pass both Windows binaries as one array.
- Signing runbook uses separate Public and Private identity validation IDs for
  their matching certificate profiles.

- Serve mode now sweeps stale per-job script staging files
  (`sopdet-job-*.ps1` in the configured work dir) once at startup, covering
  leftovers from crashes/kills/power loss that the per-run cleanup cannot
  reach. The sweep is bounded: configured work dir only (never the shared
  temp dir), top-level pattern matches only, plain regular files only
  (symlinks never followed), and only files older than 24h. The sweep runs
  before the agent stages any script, so it cannot meet the agent's own
  active file; age preserves recent foreign files but is not unconditional
  protection for a concurrent foreign job running longer than 24h in the
  same dir. Claim-lease renewal is
  deliberately not implemented: the frozen M0 device protocol exposes no
  renewal endpoint, so long jobs still rely on the server's `lost` policy;
  renewal tracks `Midtown-Technology-Group/bifrost#1059`.
  Inspection and removal failures during the startup sweep are reported in
  the serve log, including the count of files already removed.

- Inventory delivery (Go agent and PowerShell package) now counts a chunk as
  delivered only when the Bifrost endpoint reports workflow status `Success`.
  Bifrost answers HTTP 200 for failed and timed-out workflows too (and
  `Pending` for async ones). Previously those counted as delivered and advanced
  the delta baseline, so changes were silently lost. An answered but unconfirmed
  chunk is not retried or spooled, because the workflow may have run. The
  baseline stays put, so the next scan resends the changes, and the run exits
  with code 3 and lists the unconfirmed chunks. The ingest workflow must use
  sync execution for delivery to be confirmed.

- A delta baseline is now tied to the endpoint and ingest key it was delivered
  with: it records the retry spool's scope, so a baseline and the chunks still
  spooled for it share one identity. A run that delivers somewhere else,
  including a new endpoint or a rotated key, sends a full snapshot instead of a
  delta against inventory that target never received, and discards the old
  baseline before posting, because replaying its own spooled chunks can change
  what the receiver holds. Dry runs
  no longer leave a baseline that a later real run would diff against. State
  files written by earlier versions record no endpoint, so the first scan after
  upgrading is a full snapshot. Applies to the Go agent and the PowerShell
  collector.

### Development

- Add a fail-closed ggshield commit-history gate before local pushes and PRs.


### Security

- Signing and App Control runbooks use protected environment variables and
  synthetic lab language instead of tracked cloud, operator, endpoint, or
  customer identifiers. CI signing role assignment uses an approved
  service-principal object ID and creates no password credential.

- Platform collectors now surface access, execution, parse, and file failures
  through `entity_errors` instead of reporting a clean empty result. When a
  secondary source fails after records were collected, the records and error
  are both retained so partial posture evidence is explicit.

- Fleet fanout accepts only a validated collection profile and passes it as a
  typed argument to the remote collector. SMB/schtasks deployment, which put
  administrative passwords in process command lines, is removed; WinRM remains.

- Inventory ingest requires HTTPS except for loopback testing and refuses
  redirects before sending device data or the engagement key.

- Release publication starts only from a pushed, annotated version tag whose
  target is the triggering commit on main. Signing and release jobs have scoped
  token permissions; arbitrary-tag manual dispatch is removed.

- Pending inventory is isolated by collector implementation, ingest endpoint,
  and credential identity. Legacy unscoped spool files are retained for manual
  review and are not replayed automatically.

- Device-control HTTP and WebSocket clients refuse redirects before sending
  device credentials or trusting a redirected claim response.

- Windows bootstrap and fleet fanout require an out-of-band SHA-256 pin before
  executing or copying an artifact. Same-channel manifests and the bootstrap
  verification bypass are no longer trusted for publisher authentication.

### Changed

- Device job logs preserve UTF-8 character boundaries and budget the normalized
  bytes actually sent, keeping multibyte output within the platform job cap.

- Ingest, enrollment, and device credentials are accepted through environment
  variables or protected configuration instead of command-line flags. The
  deployment wrapper no longer copies those secrets into child arguments.

- Optional process inventory no longer reads or exports process command lines,
  which can contain unrelated credentials.

## [0.2.0] - 2026-10-03

### Added

- Device-assessment entity batch (15 new entities, both implementations,
  unified keys/fields): `network_profiles`, `wifi_networks`, `proxy_config`,
  `routes`, `arp_neighbors`, `scheduled_tasks`, `remote_access`,
  `privileged_members`, `password_policy`, `update_health`, `reliability`,
  `machine_certs`, `usb_history`, `runtimes`, `recovery`. Windows sources are
  read-only WMI/registry/CLI queries (no admin); Linux adds cron/systemd
  timers, `/proc` routes/ARP, sshd and login.defs posture; macOS adds
  launchd jobs, netstat/ARP tables, sshd config, and install history. All
  text parsers are shared pure functions with unit tests.
- Go `network_interfaces` enrichment (gateway/DNS/DHCP/link-speed parity with
  the PowerShell collector), SMART `predictive_failure` on physical disks,
  `quser` sessions in `logged_on_users`, and `install_source`/
  `uninstall_string` on software records.
- Firewall profile keys now use canonical case (`firewall:Domain`,
  `firewall:Private`, `firewall:Public`) in both implementations; older Go
  baselines churn these three records once.
- PowerShell backfills: `raid_controllers` and `antivirus_threats` (were
  Go-only), NIC `status`/`up`, disk `predictive_failure`, and a monitor
  serial fallback. Agent version 0.4.0.
- Equivalence gate: `cmd/equivcheck` compares Go and PowerShell envelopes
  from one host (entity sets, counts, keys, per-record field names with
  documented join/warn rules), wired as `make equivalence-check` (in `make
  check`, Windows-only) and a CI `equivalence` job on `windows-latest` that
  also runs native `go vet` over the Windows-only files.
- Schema: `raid_controllers` and `antivirus_threats` added to the entity
  enum (the Go agent already emitted them, so full Windows output could not
  validate), plus the 15 new entities and advisory record definitions.

- **Heartbeat `agent_version` + `SOPDET_DISABLE_HINTS`** (device control
  plane `Midtown-Technology-Group/bifrost#818`, poll-only drill `#852`):
  every heartbeat now carries the build version (`main.Version`, ldflag-
  overridden) as `agent_version`, sanitized (control characters stripped)
  and truncated to the platform's 64-wide column; an empty version omits
  the field instead of sending `""`, so the runbook's "agent_version set"
  check reflects a real build. New environment-only knob
  `SOPDET_DISABLE_HINTS` (`1`/`true`/`yes`/`on`, case-insensitive) resolves
  `ServeConfig.EnableHints` to false, so the WebSocket hint channel does
  not start and the agent claims over the HTTP poll alone for the M6.3
  poll-only drill. Hints remain enabled by default.
- **Serve orchestration loop** (`internal/agent/loop.go`, M3.5 #842):
  `sopdet -serve` now actually serves — WS hint or timed claim poll (server
  poll hint honoured), **max one concurrent job**, heartbeat every 30s that
  renews activity, drains the spool, and observes the cooperative-cancel
  flag. Job outcomes follow the frozen rules: real-spawn `running` report
  before logs, timeout/failed/succeeded results, **fenced rejections
  accepted with no local re-run**, shutdown mid-job leaves `running` for
  the server's `lost` policy (nothing posted), cooperative cancel kills the
  local tree and posts `cancelled`. Startup sweeps stale spool files. The
  `-serve` placeholder is replaced by the real loop; integration-tested
  against a mock Bifrost lifecycle (httptest).
- **WebSocket hint loop** (`internal/agent/ws.go`, M3.3 #840): derives
  `wss(s)://<base>/ws/connect` with **`Authorization: Bearer` header only**
  (no query credential, ever), explicitly subscribes to `device:{id}`,
  dispatches `device_job_available` hints to a callback (HTTP claim stays
  authoritative), and reconnects with capped exponential backoff + jitter
  honouring context cancellation. When the socket is down the heartbeat's
  poll interval is the fallback — hint and poll both reach claim. New
  dependency: `github.com/coder/websocket`.
- **Device protocol HTTP client + durable result/log spool**
  (`internal/agent/client.go`, M3.2 #839): `Heartbeat` (poll hint +
  cooperative-cancel flag), `Claim` (frozen claim-response shape; 204 =
  idle), `ReportRunning` (additive spawn-report route from Bifrost #874 —
  feedback #1), fenced `PostLogs` (idempotent seq batches) and
  `ReportResult`, all with retry/backoff on network/5xx errors (4xx never
  retried), `X-Bifrost-Key` on every call, and structured error envelopes.
  Fence/terminal rejections surface as `ErrFenced` — the agent accepts the
  server verdict and **never re-runs locally**. Transient failures spool
  payloads to disk (mode `0600`; installer DACL on Windows) with
  `DrainSpool` on reconnect (fenced records are dropped, never replayed
  against a terminal job) and `SweepSpool` enforcing the M0 7-day
  retention window.
- `scripts/Deploy-Sopdet.ps1`: Windows deployment entry point that installs the
  agent from the GitHub release, verifies SHA-256 against `MANIFEST.sha256`, and
  runs a one-shot scan or serve mode. Secrets read from `SOPDET_*` env vars so
  NinjaOne need not pass them on the command line. Verified end-to-end on a
  Server 2019 host (checksum match, scan delivered).
- Resident **serve mode scaffold** (`-serve`) for the Bifrost device control
  plane (MTG Bifrost epic #818 / sopdet M3.1): `-bifrost-url`, `-device-key`
  (env `SOPDET_DEVICE_KEY`), `-enroll-token` (env `SOPDET_ENROLLMENT_TOKEN`),
  `-serve-state`, `-poll-interval`, `-work-dir`, and optional `-serve-config`
  JSON (flags > env > file). First run exchanges a single-use `bfen_`
  enrollment token at `POST /api/devices/enroll` for the `bfdk_` device key
  and persists it (mode `0600`; installer DACL on Windows). Serve refuses to
  start without a URL plus a key or enrollment token. Secrets never appear in
  logs or errors. The claim/run loop arrives with M3.5; inventory mode is
  unchanged.
- **PowerShell runner** (`internal/agent.Runner`, M3.4): temp script file with
  UTF-8 BOM, `powershell.exe -NoProfile -NonInteractive -File`, context
  timeout with process-tree kill (taskkill `/T /F` on Windows), combined
  stdout/stderr byte cap with truncation, size/interval log batching
  (32 KiB / 500 ms), a globally monotonic log `seq`, and a **spawn-ordered
  running notification** — `onStart` fires exactly once after a real
  `cmd.Start` and before any log entry, so the platform can distinguish
  safe reclaim from `lost` (feedback #1). Standalone-testable without
  network; inventory mode unchanged.
- Rolling unsigned download channel: every push to `main` republishes the public
  tier to a stable `unsigned-latest` GitHub release, giving permanent
  `/releases/latest/download/<asset>` URLs (no SAS expiry). See the README
  "Download (unsigned)" section.
- Provisioned Azure Artifact Signing with a Basic-SKU account and a scoped
  Artifact Signing Identity Verifier grant. Environment-specific resource names,
  identities, and endpoints remain outside the repository. Identity validation
  and certificate-profile creation remain portal steps. See
  [docs/signing.md](docs/signing.md).
- Progress and branding: every run now emits a shared event stream rendered by
  a branded terminal reporter (banner, live progress meter, per-collector lines,
  summary; plain-log fallback when not a TTY or with `-quiet`) and, with `-ui`,
  by a loopback-only web page. The page is token-gated, needs no external
  runtime, streams over Server-Sent Events, and replays the run for late
  connections.
- PowerShell collector now targets **Windows PowerShell 3.0** (Windows 7 SP1 /
  Server 2008 R2 with WMF 3+ through Windows 11): .NET 4.0-safe GZip constructor,
  registry firewall-profile fallback when `Get-NetFirewallProfile` is absent, and
  a PSScriptAnalyzer compatibility gate (`make compat-check`).
- Fix: legacy PowerShell 3.0/4.0 `ConvertTo-Json` throws on string values ending
  in a backslash (Windows paths). The pretty payload now falls back to the
  compressed form, which is unaffected; validated on Server 2012 R2 (PS 4.0) and
  Server 2012 (PS 3.0).
- Fix: legacy PowerShell 3.0 ignores a `Content-Type` supplied via
  `-Headers` on `Invoke-RestMethod`, so the ingest POST was rejected and chunks
  were spooled. The request now sets the `-ContentType` parameter, restoring
  direct ingest from Server 2012 (PS 3.0) — 21 entities delivered.

- Release workflow (`.github/workflows/release.yml`): tag `v*` builds all
  platforms, optionally signs the Windows binaries with Azure Artifact Signing
  (Public + Private Trust) when Azure OIDC secrets are configured, publishes the
  public tier as a GitHub Release, and keeps the private tier as a workflow
  artifact.
- Windows collector parity: volume encryption (BitLocker), monitor EDID detail
  with Win32_DesktopMonitor fallback, antivirus threat detections, running
  processes (gated by `-include-processes`), and RAID/SCSI controllers.
- Linux collectors: DMI BIOS, virtualization, Secure Boot, TPM, local users,
  listening ports, and multi-distro software (dpkg, rpm, pacman, apk).
- macOS collectors: hardware/serial/UUID (system_profiler + ioreg), BIOS/firmware,
  virtualization, installed applications, and graphics.

### Fixed

- `make analyzer` and `make compat-check` now actually fail on findings;
  the trailing `echo` previously swallowed the analyzer exit code.

## [0.1.0] - 2026-09-20

### Added

- Go agent (`cmd/sopdet`) emitting the schema v2 inventory envelope:
  - cross-platform collectors via gopsutil (host, os, hardware, volumes, network)
  - Windows collectors via registry and WMI (os, hardware, virtualization,
    secure boot, UAC, firewall profiles, processors, memory modules, graphics,
    BIOS/board/chassis, TPM, OS patches, local users, logged-on users, printers,
    batteries, antivirus, services, drivers, physical disks, listening ports,
    USB devices, startup items, monitors, AppX packages)
  - delta mode with per-device fingerprint state (`sha256-canonical-json/v1`)
  - gzip + entity-boundary chunking + retry/backoff + durable spool ingest
  - payload size budgeting with `summarized`/`omitted` provenance
- PowerShell assessment package (`powershell/`): no-admin single-file collector,
  config file, launcher, schema, consent template, guarded one-hop fan-out, and
  signing tooling (PSScriptAnalyzer clean).
- Shared contract `schema/inventory.schema.json`, validated in tests.
- Distribution tooling: Azure Artifact Signing provisioning, Public/Private
  trust signing, publish tiers, and a supplemental App Control policy builder.
