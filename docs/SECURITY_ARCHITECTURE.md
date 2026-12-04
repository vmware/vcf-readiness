# Security Architecture Whitepaper
## VCF / vSphere 9.1 HCI Readiness Assessment Tool (`vcf_hci`)

> **Target Audience:** Information Security (InfoSec), Cybersecurity Architecture, Compliance, and Security Operations (SOC) teams evaluating authorization for execution in enterprise datacenter environments.

---

## 1. Executive Summary and Scope

The **VCF / vSphere 9.1 HCI Readiness Assessment Tool** is a non-intrusive, read-only hardware auditor designed to evaluate enterprise server compatibility against VMware Cloud Foundation (VCF) 9.1 and vSAN Express Storage Architecture (ESA) standards.

Security review must distinguish native BMC collection from optional plugin workflows. Native Redfish collection is read-only with respect to managed hardware configuration and data; it still creates local reports and normal authentication/session records. Managed VDT appliance collection requires SSH/root access, separate SSO credentials, uploaded executable code and temporary appliance writes. It must not be described as having the native scanner's no-deployment/no-host-access boundary. Experimental MTAT workload assessment is a separate workstation-side read of vCenter or Operations: it requires acknowledgement, does not deploy code, and does not change those systems. The [VDT limits](#35-optional-vdt-plugin-security-boundary) and [MTAT boundary](#36-optional-experimental-mtat-workload-assessment) apply to those optional workflows. Upstream VDT is not bundled.

The native scanner uses these boundaries:

1. **Zero Hypervisor / OS Footprint:** Requires **no** host agents, kernel modules, OS daemons, or in-band credentials. It operates entirely out-of-band (OOB).
2. **Principle of Least Privilege:** Connects via **read-only** Baseboard Management Controller (BMC) accounts. The usual path is HTTPS on port 443. HTTP on port 80 is accepted only with a warning because credentials are unencrypted. Zero write, reboot, firmware flashing, or configuration mutation actions are performed.
3. **No Required Third-Party Runtime Packages:** Native scanning runs on Python 3.9+ standard-library modules and has no required third-party runtime packages. The optional vault uses installed `pycryptodomex` or `pycryptodome` for AES when available, with a stdlib fallback. The hash-pinned pyVmomi wheel loads when the experimental MTAT vCenter adapter or the vSphere Inventory vCenter adapter opens a session; Operations collection, workbook import, and native BMC scanning do not load it. Python, OpenSSL, bundled assets, optional packages and build tools still require normal vulnerability and provenance review.
4. **Complete Source Auditability (No Opaque Binaries Required):** The tracked and supported launch path is plain-text Python source (`python3 vcfr_web.py` or `python3 -m vcf_hci`). This repository does not require or promise a prebuilt executable.
5. **Local Assessment and Disclosed Egress:** There are no analytics, crash telemetry, or license check-ins. The browser server checks public GitHub release metadata once per launch by default; set `VCF_READINESS_CHECK_UPDATES=0` before launch to disable that request. Web UI launch also starts a background public vSAN/Memory Tiering HCL refresh and local bundle rebuild; use `--no-hcl-auto-refresh` to suppress it, or preload `--import-hcl` for offline HCL startup. A failed refresh keeps the last valid local cache, and Memory Tiering falls back to that cache or the packaged catalog. Dell warranty enrichment and external credential providers require explicit operator action.
6. **Air-Gap / Dark-Site Support:** Operates seamlessly in isolated air-gapped networks. Public Broadcom Hardware Compatibility List (HCL) datasets can be packaged offline (`--bundle-hcl`) and imported (`--import-hcl`), eliminating any need for dual-homed management workstations.
7. **Deterministic Data Obfuscation:** Built-in cryptographic PII sanitization hashes IPs, MACs, serial numbers, hostnames, and WWNs with a random salt while preserving essential hardware and topology relationships for external review.
8. **Hardened Local Web UI:** The Web UI binds to `127.0.0.1` by default, validates a one-time launch token and then a session cookie, enforces Host/Origin checks to prevent DNS rebinding, and blocks SSRF access to cloud metadata endpoints. A non-loopback listener requires an explicit allow flag and TLS material, and it disables the vault and jump-host features.
9. **Source and License Visibility:** Source is available for inspection. `LICENSE.md` contains the governing CA, Inc. terms; it does not explicitly address uploading code to an external AI or audit service. See section 9.

---

## 2. Architecture & Data Flow

```
┌──────────────────────────────────────────────────────────────────────────┐
│              OPERATOR WORKSTATION / BASTION HOST                         │
│                                                                          │
│   ┌──────────────────────────────────────────────────────────────────┐   │
│   │  Local Web UI (127.0.0.1:7182) or CLI (vcfr_collector.py)        │   │
│   │  • Bound to localhost loopback by default                              │   │
│   │  • Protected by CSRF & high-entropy launch token                 │   │
│   │  • SSRF filtering blocks cloud metadata endpoints                │   │
│   └────────────────────────────────┬─────────────────────────────────┘   │
│                                    │                                     │
│   ┌────────────────────────────────▼─────────────────────────────────┐   │
│   │  Python 3.9+ Standard Library Runtime Engine                     │   │
│   │  • urllib.request / ssl / json / hashlib / concurrent.futures    │   │
│   │  • No required pip packages; optional vault AES support      │   │
│   └─────────────────┬───────────────────────────────▲────────────────┘   │
│                     │                               │                    │
│                     │ (Read-Only JSON Scans)        │ (Offline Import)   │
│                     ▼                               │                    │
│   ┌──────────────────────────────────┐  ┌───────────┴────────────────┐   │
│   │ Standalone HTML Reports          │  │ Offline HCL Zip Bundle     │   │
│   │ (Standard & Obfuscated Copies) │  │ (vcf_hcl_bundle_*.zip)     │   │
│   └──────────────────────────────────┘  └────────────────────────────┘   │
└───────────────────────┬──────────────────────────────────────────────────┘
                        │
                        │ Out-of-Band Network (HTTPS/443 usual; HTTP/80 warned)
                        │ Redfish reads, session POST/DELETE, WS-Man read POST
                        │ TLS encryption by default; identity check is opt-in
                        │
                        ▼
┌──────────────────────────────────────────────────────────────────────────┐
│               ISOLATED MANAGEMENT NETWORK (OOB BMCs)                     │
│                                                                          │
│   ┌───────────────────────┐  ┌───────────────────────┐  ┌────────────┐   │
│   │ Dell iDRAC9 / iDRAC8  │  │ HPE iLO 5 / iLO 6     │  │ Lenovo XCC │   │
│   │ (Read-Only Account)   │  │ (Read-Only Account)   │  │ (Read-Only)│   │
│   └───────────────────────┘  └───────────────────────┘  └────────────┘   │
│   ┌───────────────────────┐  ┌───────────────────────┐  ┌────────────┐   │
│   │ Supermicro BMC        │  │ Cisco IMC (M5 / M6)   │  │ Intel BMC  │   │
│   │ (Operator / Read-Only)│  │ (Read-Only Account)   │  │ (Read-Only)│   │
│   └───────────────────────┘  └───────────────────────┘  └────────────┘   │
└──────────────────────────────────────────────────────────────────────────┘
```

---

## 3. Principle of Least Privilege: Credentials & Access

Native assessment requires access to the Out-of-Band management plane with read-only credentials. Inventory coverage depends on each OEM’s privilege and license model; denied or unavailable evidence remains unknown.

### Access Boundaries & Privilege Matrix

| Dimension | Tool Requirement | Security Impact / Boundary |
|---|---|---|
| **Network Path** | Out-of-Band (OOB) BMC IP network over HTTPS (TCP 443) | No route to production VM traffic or internal application networks is required. |
| **In-Band / Host Access** | **None** | No ESXi, Windows, or Linux OS credentials; no SSH access to hypervisors; no host-level agents or daemons. |
| **BMC Account Role** | **Read-Only / Operator** | Use the least-privileged account that exposes the needed inventory. Some security evidence may be unavailable without additional rights. |
| **Allowed HTTP Verbs** | `GET`, `OPTIONS`, `HEAD`; narrowly scoped `POST` / `DELETE` | Redfish session authentication uses `POST` only to create an ephemeral session and `DELETE` only to close that session. WS-Man and Cisco XML inventory use read-semantic `POST` requests because those protocols tunnel reads through POST. |
| **Prohibited Actions** | Configuration `PATCH` / `PUT` and action `POST` | **Zero** power state changes, **zero** reboot commands, **zero** firmware updates, **zero** BIOS configuration modifications. |

### Recommended BMC Role Configuration by Vendor

- **Dell iDRAC:** Assign the default `ReadOnly` role (or custom role with `Login` privilege only).
- **HPE iLO:** Assign a user account with `Login` privilege only. Ensure `Configure iLO Settings`, `Administer User Accounts`, and `Virtual Power and Reset` are **unchecked**.
- **Lenovo XCC:** Assign `Read-Only` or `Supervisor` with all write/remote control privileges disabled.
- **Cisco IMC:** Assign the `read-only` role.
- **Supermicro BMC:** Assign `Operator` or `User` role.

### 3.3 Optional Encrypted Local Credential Vault (opt-in, off by default)

Fleets with several server generations frequently use different BMC passwords per rack or cluster. To avoid plaintext credential CSV files lingering on operator workstations, the tool ships an **optional** encrypted local vault (`vcf_hci/vault/`). It is **never** used unless the operator explicitly opts in (`python -m vcf_hci.vault init`, `vcfr_collector.py --vault`, or the Web UI *Encrypted Credential Vault* card). All pre-existing credential paths (`--username` / `--password-env`, environment variables, Web UI per-host inputs, OS-keychain-backed profiles) are unchanged.

**What it protects against / what it does not**

| Threat | Protected? | Notes |
|---|---|---|
| Vault file copied, backed up, or exfiltrated at rest | **Yes** | Ciphertext only; brute force is gated by a 600,000-iteration PBKDF2 |
| Other local OS users reading the file | **Yes** | File `0600`, directory `0700`; Windows `icacls` owner-only ACL |
| Plaintext credential CSVs left on disk | **Yes** | Import once, then delete the CSV (the tool reminds you) |
| Passwords transiting the browser during a Web UI scan | **Yes** | With *Use vault* enabled, credentials are resolved **server-side**; the browser never receives them |
| Malware running as the same user *while the vault is unlocked* | **No** | Same boundary as any local secret store; locks explicitly or on shutdown |
| Forgotten passphrase | **No recovery** | Delete the vault file and re-create it |
| Secrets lingering in process memory | **Best effort** | Python cannot reliably zero memory; `lock()` drops references |

**Cryptographic construction (`vcf_hci/vault/crypto.py`)**

The vault features progressive enhancement across two cryptographic operating modes:

1. **Hardware-Accelerated AES-256-GCM (Preferred):** When the optional `pycryptodomex` library is present (installable via `pip install "vcf-readiness[crypto]"` or `pip install pycryptodomex`), new vaults default to standard NIST **AES-256-GCM** using CPU hardware acceleration (AES-NI). Nonces are 12 random bytes from `secrets.token_bytes`, and the 16-byte authentication tag is verified in constant time prior to decryption.
2. **Pure Standard-Library Fallback (Zero-Dependency):** When running from pure source on bare bastion or air-gapped hosts without external wheels, the vault uses an OpenSSL-backed Encrypt-then-MAC construction built exclusively from Python stdlib primitives (`hashlib`, `hmac`, `secrets`):

| Step | Primitive | Parameters |
|---|---|---|
| Key derivation | PBKDF2-HMAC-SHA256 (`hashlib.pbkdf2_hmac`) | 600,000 iterations, 16-byte random salt, 32-byte master key; iteration floor of 100,000 is enforced on read |
| Sub-key separation | HMAC-SHA256(master, label) | Distinct labels for the encryption key and the MAC key |
| Confidentiality | HMAC-SHA256 counter-mode keystream XOR plaintext | Fresh 16-byte random nonce (`secrets.token_bytes`) on every save |
| Integrity / authenticity | HMAC-SHA256 over `header ‖ nonce ‖ ciphertext` | Verified with `hmac.compare_digest` **before** any decryption; the canonical JSON header (format, version, KDF parameters, cipher id) is bound as associated data so lowering the iteration count or swapping the salt is detected |

In both modes, the canonical JSON header (format, version, KDF parameters, cipher ID) is bound into the authentication tag as Additional Authenticated Data (AAD), ensuring any header tampering (such as lowering iteration counts or swapping the cipher ID) causes immediate verification failure. A wrong passphrase and a tampered file are indistinguishable by design.

**Storage and hygiene**

- Location: `~/.vcf-readiness/credentials.vault` (override with `--vault PATH`). Written atomically (temp file + `os.replace`) with `0600` permissions; on Windows an `icacls /inheritance:r /grant:r <user>:(R,W)` ACL is applied.
- Contents: JSON envelope with base64 fields — no plaintext usernames, passwords, hostnames, or notes are ever on disk.
- Passphrases and BMC passwords are never accepted on the command line (`argv` is visible to other processes); they are read via `getpass` or from an environment variable you name (`--vault-passphrase-env`, `--password-env`).
- `list` / `GET /api/vault/entries` return targets, kinds, usernames, and notes — **never passwords**. There is deliberately no "reveal" or "export plaintext" command.
- Resolution precedence at scan time: exact host → longest-prefix CIDR → `default`. The resolved map is passed directly to the scanner and dropped (`lock()`) when the scan ends.

---

**Plugin service credentials.** The encrypted payload also holds separately typed vCenter and VCF Operations instances. Authenticated local vault APIs list only labels, endpoints, usernames and opaque IDs, never stored passwords. All four plugin connection handlers resolve the selected ID server-side, enforce source type, and use the stored endpoint authoritatively rather than attaching its secret to a caller-supplied hostname. Operations authentication-source metadata is preserved. Same-origin/local-listener restrictions, explicit locking, encryption and passphrase rotation remain unchanged. BMC exact/subnet/default matching and external BMC providers cannot supply plugin accounts. VDT SSO remains separate from appliance SSH, whose credentials and host-key trust stay explicit. A locked/deleted/wrong-type selection fails before new collection; an already-started job can finish with the credential handed to it.

## 3.4 Ephemeral remote execution and jump hosts (Experimental)

> **Preview / Experimental Status:** Ephemeral remote execution via jump hosts is an experimental capability provided for preview testing in isolated or network-segmented environments.

A remote scan is still started from the workstation UI on `127.0.0.1`. The workstation opens SSH to a Linux jump host and runs a short-lived copy of the collector.

- The jump host process is unprivileged. It writes only under `/tmp/vcfr_remote_<hex>` with mode `0700`.
- BMC passwords are sent on the collector's stdin (`--creds-stdin`). They are not placed in argv and not written into the remote directory.
- SSH to a jump host requires a pinned host key (`StrictHostKeyChecking=yes` against an isolated `known_hosts` file). There is no trust-on-first-use. `ssh-keyscan` reads the public key without logging in. The web UI shows that fingerprint and stores it only after **Trust & Pin**. The CLI equivalent is `jump-host pin-key` (interactive confirmation, or `--accept-fingerprint` of a value already checked out of band). Until a key is pinned, the SSH client is not started, so jump credentials and BMC passwords are not sent.
- An embedded SSH private key has to be a file because OpenSSH reads `IdentityFile` from disk. The workstation writes it as mode `0600` in a private temp directory and deletes that directory when the SSH session ends. A key path such as `~/.ssh/id_ed25519` is not copied into the vault.
- Remote deletion runs a small Python program that rejects every path except the sandbox pattern, resolves symlinks with `realpath`, and reads `.vcfr_marker` before `rmtree`.
- Jump-host profiles, including any stored private key, sit in the same PBKDF2-HMAC-SHA256 vault as BMC passwords.
- `--allow-remote` (binding the web server beyond localhost) still disables the vault. Remote *execution* requires the opposite: a localhost UI and an unlocked vault.

## 3.5 Optional VDT plugin security boundary

The VDT integration has distinct modes. Installing a ZIP or importing an export does not start appliance execution.

| Workflow | Access and prerequisites | Execution and writes |
| --- | --- | --- |
| Native BMC assessment | Least-privileged BMC credentials; access to the BMC management network. Optional jump-host execution additionally needs an unprivileged SSH account, pinned host key and Python on that jump host. | Reads BMC evidence, with the session/protocol exceptions in section 3. Local reports are written; jump-host mode also deploys its temporary collector. No appliance VDT payload or hypervisor credentials are needed. |
| Local VDT ZIP installation and discovery | Operator-supplied original VDT ZIP; authenticated local UI; a writable plugin destination. | Creates `Plugins/` on demand in the source root or beside the executable, or uses `--plugins-dir`. Validates and extracts into a private staging directory, then installs atomically. Discovery/installation does not import or execute uploaded Python. Upstream payloads remain outside scanner shipments. |
| Import of existing VDT JSON and hybrid reporting | An operator-provided export and explicit product/target labels. No appliance credentials or SSH connection are needed for manual import. | Parses bounded JSON locally into session-owned evidence. Downloads and reports create local files. Importing evidence does not install VDT on an appliance or authorize its execution. |
| Managed VDT appliance collection | Local UI; system OpenSSH tools on the workstation; already-enabled appliance SSH with a verified, pinned host key; an account whose effective UID is root (automatic sudo is unsupported); separate valid vCenter SSO credentials; noninteractive appliance Python 3.9+ and its existing native libraries; writable `/tmp` with at least 192 MiB free. | Uploads the reviewed payload and adapter, executes on the appliance, writes temporary runtime configuration/logs/exports, retrieves private local results and attempts scoped cleanup. This is privileged remote execution with bounded intended writes, not a zero-write scan. |

**Supported execution scope.** Managed execution accepts only the source-hash-pinned VDT 2.3.2 vCenter profile. Its thirteen selected native check IDs cover appliance/inventory information, proxy observations, root expiry, service state/priority, storage/inodes/logs, core/heap files and cluster SSL options where applicable. Legacy VDT 1.1.4 remains manual-only; SDDC Manager and VKS execution are unsupported by this adapter. Version selection or a valid ZIP does not bypass the runtime and source-hash checks. Missing native dependencies or insufficient diagnostic access are failures or missing coverage, not permission to install packages or escalate access automatically.

**Intended writes and restrictions.** Deployment, the adapted runtime copy, configuration, logs and exports use a marker-owned `/tmp/vcfr_vdt_<run-id>` directory. The reviewed profile restricts subprocess executable/argument combinations and filesystem writes, opens SQLite read-only, suppresses support-bundle manifest registration and excludes unreviewed checks and machine/Supervisor credential extraction. It does not enable SSH, alter account/login-shell settings, configure sudo, install packages, restart services, reboot, flash firmware or perform remediation. Normal service authentication/audit logs and transient API sessions may still occur. These application-level restrictions apply to the exact reviewed payload; they are not an OS sandbox for arbitrary root Python or a guarantee about independently executed upstream VDT.

**Identity, credentials and data.** Optional anonymous HTTPS ServiceContent discovery identifies a vCenter version/build before credential entry. It accepts appliance certificates without certificate identity verification; that discovery is not authenticated appliance identity or HTTPS pinning. Appliance SSH trust is separate and requires the verified pinned host key. SSH/root and SSO authentication are separate contexts; the BMC read-only account cannot substitute for either. Credentials are transient and are not saved in preferences, the vault or job/report metadata, or placed in command arguments. Diagnostic exports and hybrid reports can contain identifiers, paths, configuration and free-form details. Native-report obfuscation does not automatically sanitize VDT/hybrid evidence; review those artifacts separately before sharing.

**Lifecycle and coverage.** Successful transfer requires bounded regular files, verified checksums and valid native JSON before the adapter removes its own remote directory. Cleanup failures are reported with the retained location while preserving valid local results. Failed/cancelled runs retain remote evidence; cancellation targets only the owned process group, and network loss can delay confirmation until bounded execution stops. The appliance runner has a fifteen-minute execution limit. The native export and hybrid appendix preserve selected, excluded and unexecuted checks. Reduced diagnostic coverage, collection errors or absent checks must not be represented as full VDT parity or a passing readiness/compliance decision.

Security review should identify which of these modes is in scope and review the actual upstream payload, its notices/dependencies, appliance privileges, network paths, temporary storage, retained evidence and cleanup outcome. The [customer SBOM guide](CUSTOMER_DELIVERABLE_SBOM.md#optional-vdt-runtime-and-review-scope) distinguishes scanner shipment contents from operator/appliance runtime requirements. The scanner's bundled **Help → Optional VDT Collection** provides operator instructions.

## 3.6 Optional experimental MTAT workload assessment

Experimental MTAT workload assessment (`vcf_hci/plugins/mtat/`) is its own access and write boundary, separate from native BMC collection, jump-host scratch, and managed VDT. The panel is mounted without a startup flag. Collection still requires acknowledgement. `build_app_html()` inserts `MTAT_PANEL`, `AppHandler` includes `MtatApiMixin`, and `/api/plugins/mtat` is dispatched. It does not use BMC credential matching, jump-host SSH, or managed VDT's appliance root context. It can use explicitly selected typed vCenter or Operations entries in the local encrypted vault; the server resolves them for the run. The controls below describe that module path. Operator detail is in [MTAT Workload Assessment (Experimental)](MTAT_WORKLOAD_ASSESSMENT_EXPERIMENTAL.md).

**Acknowledgement.** Live collection and workbook import require a per-run acknowledgement. `VcenterAdapter._open`, `OperationsRestAdapter._open`, and `OperationsXlsxAdapter._start` raise `PermissionError` unless `CollectionRequest.acknowledged` is set. `MtatApiMixin` rejects a preflight or job body whose `acknowledged` field is not `true`. The current `AppHandler` dispatches these authenticated local plugin endpoints.

**Credentials.** vCenter and Operations REST take a username and password on the collection request. The vCenter target must be an HTTPS host or URL without embedded credentials (`_connection_target`); a browser URL such as `https://vc-01.rainpole.net/ui/` is reduced to that host, and an explicit port is kept. Operations REST requires an HTTPS endpoint with no userinfo, query, or fragment. The password is cleared after it is handed to the session (`request.password._value = ""`). Run-supplied passwords are not persisted. Explicitly saved service credentials use the encrypted Credential Vault and are resolved only on the server; jobs, browser storage, command arguments and exports do not contain passwords. A local Operations workbook does not use a live password: the API substitutes a non-secret placeholder and deletes the temporary workbook. Failure logs record the operation, stage, error code, and exception type (`failure_payload` in `vcf_hci/web/mtat_api.py`).

**TLS verification versus certificate pin.** Verify TLS is the default (`verify_tls` defaults to true) and uses `ssl.create_default_context`, with `ca_file` when the operator supplies one. Loopback operators can use a CA bundle path; exposed listeners reject client filesystem paths and accept PEM text in memory. The credential test follows the same rule for `ca_bundle`, and an invalid in-memory bundle fails closed. Clearing Verify TLS uses `ssl._create_unverified_context()` and records that certificate verification is disabled. For vCenter only, **Review certificate / TOFU** calls the existing credential-free certificate inspection (`GET /api/inspect-cert`) and, after the operator accepts the displayed SHA-256 fingerprint, sends `certificate_pin`. `PinnedContext` in `vcf_hci/plugins/mtat/tls.py` compares that fingerprint with `hmac.compare_digest` before the wrapped socket is returned, so API credentials are not sent when the pin does not match. A pin replaces CA-chain verification for that vCenter connection. The pin stays in the current page for that endpoint and is not stored in the vault. Removing it restores the Verify TLS choice. The review control accepts a DNS name or IPv4 address; an IPv6 literal stays on system CA verification. An Operations or Redfish connection does not inherit a vCenter pin.

**Pinned pyVmomi wheel.** Native scanning still has no required third-party packages. The wheel loads for MTAT or vSphere Inventory vCenter collection: `VcenterAdapter._open` calls `load_pyvmomi()` in `vcf_hci/plugins/mtat/vendor.py`. That loader reads `vcf_hci/_vendor/pyvmomi-9.0.0.0-py3-none-any.whl` and refuses a missing file, a different filename, a SHA-256 other than `PYVMOMI_SHA256`, or a wheel `Version` other than `PYVMOMI_VERSION` (`9.0.0.0`) from `vcf_hci/plugins/mtat/constants.py`. The recorded SHA-256 is `7812642a62b6ce2b439d7e4856d27101ad102734bce41daf77bedfb3e2d9cbf2`. Importing the MTAT package does not import pyVmomi, and a failed import removes the wheel from `sys.path`. Operations REST and workbook import do not load it.

**Writes.** The adapters do not change vCenter inventory, host or VM configuration, power state, statistics settings, or Operations resources. vCenter collection logs in, reads properties and performance, creates a temporary ContainerView for the query, destroys that view, and logs out (`CreateContainerView`, `RetrievePropertiesEx`, `QueryPerf`, `QueryOptions`, `Destroy`, `Disconnect`). Operations REST acquires and releases an authentication token and POSTs `/resources/stats/query`; inventory and stat-key calls are GET. Those session and query calls are not configuration writes. Results are local CSV and ZIP downloads. The export manifest rejects secret field names (`SECRET_FRAGMENTS` in `manifest.py`). Native-report obfuscation does not sanitize these downloads.

### 3.7 vSphere Inventory local retention

vSphere Inventory reads vCenter inventory after acknowledgement using the same pinned SDK and TLS/pin controls as MTAT. It creates and destroys query views but does not change managed inventory or configuration. Completed live collections automatically save an original JSON snapshot and summary metadata under `~/Desktop/VCF-Scans/vSphere-Inventory`, then attach to the current session for reconciliation. Imports remain session-owned.

Saved files are unencrypted, restricted to the workstation account (POSIX mode 0600 and Windows owner-only file ACLs), and persist across restarts until explicitly deleted. They contain original environment identifiers and may contain VM paths, IP addresses and datastore details; they are distinct from encrypted credential-vault records and contain no collection credentials. Authenticated application sessions share this workstation library. Load/delete endpoints validate opaque IDs, reject symlink files and bound parsed file sizes. The app checks its normal session and same-origin request protections. Local retention is not a managed vCenter write.

Obfuscated downloads transform only the exported copy. They do not rewrite saved originals, downloads already shared, or backups. Deleting a saved collection removes its snapshot and metadata, while an already loaded session copy remains until removed or the application ends. Review retained evidence before sharing and protect the local workstation account and backups.

### Wizard and operator-supplied runtime boundaries

The assessment wizard coordinates selected hardware, Inventory and MTAT scopes. Its Review/start action authorizes the selected collections; the wizard does not require a separate experimental acknowledgement checkbox. Standalone plugin request acknowledgement checks remain separate. Hardware and vCenter tasks may overlap, with bounded concurrency and cancellation tied to the accepted run. Saved account certificate pins remain in the encrypted vault; new certificate trust requires explicit review.

**ESXi USB Redfish (experimental).** This is an opt-in, initially Dell-only path requiring already-enabled SSH, a verified pinned SSH host key, an account permitted to read host network/platform diagnostics, existing host Python, and separate BMC credentials. It executes original broker code transiently through SSH and reads the existing USB interface/route/DHCP evidence before bounded host-local HTTPS reads. It does not install packages, upload a persistent agent, open a listener/forward, enable SSH, configure USB networking, alter permissions, or change managed state. No other OEM coverage is implied. Normal authentication logs and transient processes remain observable. Approving ordinary BMC scanning does not select or authorize this SSH execution path.

**Upstream MTAT packages.** Operator-supplied source ZIPs are separate from scanner shipments. Discovery/installation validate bounded paths, hashes and notices without importing the payload. Installation does not activate it. Explicit activation starts a session-owned local Python process over private pipes; source-package contract v1 needs Python 3.11+, and native-app users must configure an external supported Python when required. The embedded engine remains available. Integrity hashes do not authenticate the publisher, and a subprocess is not an OS security sandbox: review and trust supplied code and dependencies before activation. Active code runs with the workstation user's permissions and receives the selected service credentials for its workload. It can access local resources; scanner-side transport restrictions are not a containment guarantee for arbitrary upstream code.

Runtime workspaces, worker diagnostics and imported/saved workload data are private local evidence and may retain original identifiers. Review them before sharing; obfuscated hardware reports do not automatically sanitize upstream workload exports. No upstream MTAT ZIP, installed runtime, lab capture or maintainer handoff is a scanner release asset. Upstream MTAT and VDT have distinct prerequisites and execution boundaries.

## 4. Source Code and Runtime Auditability

Security teams often restrict pre-compiled binaries due to opacity and potential code injection risks. The tool addresses this directly:

### Running from Pure Python Source
You do not need to execute compiled binaries (`.exe` or macOS `.app`). The tool is distributed as plain-text Python source code that can be verified and executed using any standard Python 3.9+ interpreter:

```bash
# Verify Python version (stdlib only)
python3 --version

# Launch the hardened Web UI directly from source
python3 vcfr_web.py

# Or execute a CLI scan directly from source
python3 vcfr_collector.py --targets 192.0.2.10-20 --username readonly_audit --output-dir ./audit_reports
```

### Core and optional runtime dependencies
The core scanner has no required third-party runtime packages (`pyproject.toml` declares an empty `dependencies` list). Its normal runtime uses Python standard-library modules; the opt-in vault can dynamically load installed AES support. The hash-pinned pyVmomi wheel described in [section 3.6](#36-optional-experimental-mtat-workload-assessment) loads when an MTAT or vSphere Inventory vCenter adapter opens a session. Native scanning, Operations collection, and workbook import do not load it. The native runtime imports are:

```python
# Permitted Runtime Imports (Enforced via static analysis & CI lint gates)
import argparse, base64, concurrent.futures, csv, gc, glob, hashlib
import html, ipaddress, json, logging, os, re, secrets, socket, ssl
import sys, threading, time, urllib.parse, urllib.request, zipfile
```

**Banned Packages:** `requests`, `urllib3`, `aiohttp`, `pandas`, `jinja2`, `beautifulsoup4`, `lxml`, `cryptography`, `paramiko`.

The list above is the native runtime policy. pyVmomi is outside that policy and is loaded only by `load_pyvmomi()` for an MTAT or vSphere Inventory vCenter session, after the filename, SHA-256, and version checks in `constants.py`.

*Security scope:* A small required dependency set reduces supply-chain exposure. It does not eliminate vulnerabilities in Python, native runtime libraries, bundled assets, the optional MTAT wheel, optional crypto packages, or build tooling.

---

## 5. Network Egress, Telemetry & Air-Gapped Operation

### Public-network behavior

- **No Scan Telemetry:** The scanner does not transmit scan results, analytics, usage metrics, or license status to the project. Ordinary HCL loads use local data.
- **Default-On UI Release Notice:** At browser-server launch, `vcf_hci/web/update_check.py` sends one bounded HTTPS request to GitHub’s public releases API, including the tool version in its User-Agent. It checks release metadata without downloading or installing software. Set `VCF_READINESS_CHECK_UPDATES=0` before launch to suppress the release request. Also use `--no-hcl-auto-refresh` to suppress public HCL startup requests. CLI collection does not start this checker.
- **Public HCL Refresh and Explicit Service Requests:** Web UI launch refreshes public vSAN and Memory Tiering BCG data in a background task unless `--no-hcl-auto-refresh` or `--import-hcl` is supplied. `--import-hcl` preloads an existing bundle and skips that refresh; `--no-hcl-auto-refresh` skips it without importing a bundle. `--refresh-hcl`, `--bundle-hcl`, and the Web UI HCL refresh action also permit public Broadcom downloads. A failed or partial download keeps the last valid local cache: `load_vsan_hcl_json` writes `all.json` only after a successful download, and `load_memory_tiering_catalog` keeps the existing `memory_tiering.json` or the packaged catalog. `start_hcl_refresh` logs the failure and leaves offline data in place. Dell TechDirect warranty enrichment and HashiCorp Vault / SDDC Manager credential providers make outbound requests only after the operator supplies credentials and explicitly enables or constructs those features.
- **Self-Contained Evaluation:** All compatibility rules (CPU generation matrices, vSAN ESA certification logic, BIOS security benchmarks) are embedded directly in the local source code (`vcf_hci/compat/` and `vcf_hci/constants.py`).
- **No Unsolicited Remote Execution:** Reports are generated as self-contained static HTML files with inline CSS and client-side JavaScript. No external CDNs, fonts, or tracking pixels are referenced. Experimental jump-host execution is a separate, explicit Web UI action that deploys an ephemeral stdlib zipapp over pinned-host-key SSH.

### Air-Gapped / Dark-Site Operation (Isolated OOB Networks)

Disable the UI release notice before launch with `VCF_READINESS_CHECK_UPDATES=0`; see [platform-specific commands](INSTALL.md#offline-and-air-gapped-operation). No internet connection is required for local scanning or report generation. Imported HCL data is a dated snapshot, and a match does not alone certify an entire configuration.
To prevent security concerns where an operator device would require simultaneous access to the public internet and an isolated OOB BMC network (dual-homing), the tool provides an offline database bundling workflow. CLI `--bundle-hcl` and browser export package the active datasets. Their data members are `all.json`, `vsan_drives.csv`, `io_nics.json`, and `memory_tiering.json` (`DATA_MEMBERS` in `vcf_hci/hcl/export_bundle.py`), with `bundle_metadata.json` alongside them. `--bundle-hcl` always writes `all.json`, `vsan_drives.csv`, and `memory_tiering.json`, and it writes `io_nics.json` when a Network I/O catalog file is present. A failed or partial public download keeps the last valid local cache. Memory Tiering then uses that cache or the packaged catalog, and vSAN `all.json` is replaced only after a successful download. When neither a download nor a local `all.json` exists, `--bundle-hcl` places a small `baseline_offline` stub in the new ZIP rather than a full Broadcom dataset. `--import-hcl` loads the ZIP for an offline scan and, on Web UI launch, preloads an existing file and skips the background public refresh. `--no-hcl-auto-refresh` skips that refresh when no bundle is preloaded. Import uses the ZIP's `memory_tiering.json`, including its retrieval date, ahead of local data. A ZIP that omits that member uses the packaged snapshot. An invalid Memory Tiering member fails the import.

```
[ Step 1: Internet-Connected Workstation ]
$ python3 -m vcf_hci --bundle-hcl
  └─► Downloads the public Broadcom vSAN dataset and Memory Tiering catalog
  └─► Packages vcf_hcl_bundle_YYYYMMDD.zip
  └─► Data members: all.json, vsan_drives.csv, io_nics.json, memory_tiering.json
  └─► Also writes bundle_metadata.json
  └─► A failed download keeps the last valid local cache; Memory Tiering uses that cache or the packaged catalog

[ Step 2: Transfer via Approved Secure File Ingestion (USB / Bastion) ]

[ Step 3: Air-Gapped Bastion Workstation on OOB Network ]
$ python3 -m vcf_hci --targets 192.0.2.10-20 --import-hcl vcf_hcl_bundle_YYYYMMDD.zip
  └─► Offline correlation against the imported datasets and their recorded scope
  └─► A ZIP without memory_tiering.json uses the packaged Memory Tiering snapshot
  └─► Zero internet connectivity required

$ VCF_READINESS_CHECK_UPDATES=0 python3 vcfr_web.py --import-hcl vcf_hcl_bundle_YYYYMMDD.zip
  └─► Preloads the bundle and skips the background public HCL refresh

$ VCF_READINESS_CHECK_UPDATES=0 python3 vcfr_web.py --no-hcl-auto-refresh
  └─► Keeps startup HCL data offline when no bundle is preloaded
```

---

## 6. Data Obfuscation & PII Protection

When assessment reports must be shared with external Solution Architects or Broadcom engineering teams, the tool can generate separate server-side obfuscated artifacts with `--obfuscate` or the corresponding scan option.

### Redacted vs. Preserved Attributes

| Data Category | Raw / Standard Report | Obfuscated Report (`--obfuscate`) | Obfuscation Mechanism |
|---|---|---|---|
| **IP Addresses** | `10.0.0.45` | `192.0.2.114` | Mapped to RFC 5737 `192.0.2.x` documentation block via deterministic hash. |
| **Hostnames / FQDNs** | `esx-blade01.rainpole.net` | `Host-1` / `Host-1.example.com` | Replaced by generic sequential aliases and sanitized domain. |
| **System Serials & Asset Tags** | `CN-0ABC12-12345` | `SN-D04C1E`, `TAG-8A91F0` | SHA-256 salted hash token with prefix. |
| **Component Serials** | DIMM, Drive, GPU, NIC serials | `SN-B812DE`, `PN-77A1C0` | SHA-256 salted token replacing hardware serial numbers. |
| **MAC Addresses** | `00:50:56:AB:CD:EF` | `02:D4:E8:11:A3:99` | Converted to IEEE 802 locally-administered MAC format (`02:` prefix). |
| **Storage WWNs / WWPNs** | `50:06:0b:00:00:c2:62:46` | `50:D1:4A:88:E2:0F:7B:1C` | Hashed 8-byte colon-separated synthetic token. |
| **SEL Logs & Check Notes** | Raw message strings | Scrubbed text | Regex scan replaces IPs, MACs, hostnames, and serials in log bodies. |
| **Hardware Architecture** | Intel Xeon 6248, 768GB RAM | **Preserved intact** | Retained to verify VCF 9.1 CPU microarchitecture & ESA readiness. |
| **Drive & Controller Models** | Samsung PM1733, Dell HBA330 | **Preserved intact** | Retained to match against Broadcom vSAN certified HCL entries. |
| **Firmware Versions & BIOS** | BIOS 2.14.0, iDRAC 6.10.30 | **Preserved intact** | Retained to evaluate security CVE mitigation and driver alignment. |

### Cryptographic Salt & Topology Integrity
- **Per-Execution Random Salt:** A high-entropy 128-bit salt (`os.urandom(16)`) is generated for each obfuscated run.
- **Relational Consistency:** The same real identifier within a scan batch produces the identical token across all host reports (e.g., two servers connected to the same switch port receive identical masked switch IDs `SW-A3F9B2`), preserving cluster and network switch matrix topology analysis without revealing physical infrastructure details.
- **Display masking:** The browser toggle changes text shown on screen. The standard document, including its source, attachments, and frames, remains private. Fleet download links open the separately generated obfuscated companions when those files are present. Use the obfuscated artifacts for transfer review and keep reverse-mapping keys local.
- **Artifact checks:** The scan package and selected export endpoints compare supported rendered content and member names against identities learned from available source summaries. These checks have a defined source and format scope. Review unclassified OEM data, plugins, raw captures, and any output prepared without source evidence before sharing.
- **Local Review:** Security auditors can inspect the report generators and create approved synthetic or obfuscated output locally before assessing production targets.

---

## 7. Local Web Server Hardening Specification

When running the interactive Browser UI (`vcfr_web.py`), the internal HTTP server (`vcf_hci.web.server`) implements enterprise-grade application security controls:

```mermaid
flowchart TD
    Req[Incoming HTTP Request] --> OriginCheck{Host / Origin Valid?}
    OriginCheck -- No --> Block403[403 Forbidden: Invalid Host/Origin]
    OriginCheck -- Yes --> AuthCheck{Valid Launch Token or Session?}
    AuthCheck -- No --> Block401[401/403 Unauthorized: Invalid Token]
    AuthCheck -- Yes --> SSRFCheck{Target in Cloud Metadata or Prohibited IP?}
    SSRFCheck -- Yes --> BlockSSRF[400 Bad Request: SSRF Prohibited Target]
    SSRFCheck -- No --> BodyCap{Payload <= 32MB?}
    BodyCap -- No --> Block413[413 Payload Too Large]
    BodyCap -- Yes --> ProcessReq[Process Request & Inject CSP / Security Headers]
```

1. **Loopback by default:** Binds to `127.0.0.1` unless the operator explicitly requests a non-loopback listener. That mode is the TLS-only case in item 2. Remote access is off by default.
2. **One-time launch token.** At startup the server generates a 128-bit token (`secrets.token_hex(16)`) and prints it once (`http://127.0.0.1:7182/?token=...` on loopback). That value is accepted only on `GET /`, and only until the browser presents the session cookie minted from it. A retry of the same URL is accepted for at most 5 seconds, and only when that cookie has not been presented yet, so a lost redirect can finish. It is not stored as the session, it is not accepted as `X-Server-Token`, and it does not authorize scan or credential APIs. Redemption answers `302` to `/` with `Set-Cookie: vcf_session=<new 192-bit token>; Path=/; HttpOnly; SameSite=Strict` and `Cache-Control: no-store`, so the token leaves the address bar. Debug access logs redact `token=`. A missing session is `401` on `GET /` and `403` on every other route.

   **Network-exposed listeners are HTTPS-only.** `--allow-remote`, or any `--bind` other than `127.0.0.1`, `::1`, or `localhost`, refuses to start unless `--tls-cert` and `--tls-key` are both set. The socket is wrapped with TLS 1.2+. Startup prints the certificate SHA-256 fingerprint and does not open a browser, so the one-time URL is not consumed on the server host. On that listener the session cookie also carries `Secure`. Loopback HTTP, including an SSH local forward, does not set `Secure` (browsers will not store a Secure cookie on `http://127.0.0.1`). Prefer the SSH forward in `docs/INSTALL.md` over binding the UI to a reachable interface.
3. **Anti-CSRF & DNS-Rebinding Defense:** Request validation inspects `Host`, `Origin`, and `Referer` headers. On an exposed HTTPS listener, `Host` must match a specific bind or socket address, an explicit `--allow-host` value, or a DNS/IP subjectAltName in the listener certificate; empty `Host` is rejected. Loopback keeps its local allow-list, and `Origin` / `Referer` must match the addressed host and server port.
4. **Security Response Headers:** UI and docs responses include:
   - `Content-Security-Policy: default-src 'self' 'unsafe-inline' data:; connect-src 'self';`
   - `X-Frame-Options: SAMEORIGIN`
   - `Cache-Control: no-store`
   - `Referrer-Policy: no-referrer`
   HTML under `/reports/` is a different document. Inline script stays so fleet and host controls keep working. Those responses set `connect-src 'none'`, `Cross-Origin-Opener-Policy: noopener-allow-popups`, and `Referrer-Policy: no-referrer`, and the UI opens them with `noopener`. `POST /api/keychain/store` and `POST /api/keychain/retrieve` also require a `Referer` whose path is `/`, so a report document cannot read or write OS-keychain secrets with the session cookie.
5. **SSRF Target Protection:** The target parser strictly validates scanning targets and blocks Server-Side Request Forgery attempts aimed at cloud metadata endpoints (`169.254.169.254`, `169.254.170.2`, `fd00:ec2::254`, `metadata.google.internal`).
6. **DoS Mitigation:** Enforces a 32MB maximum request body size cap (`MAX_BODY_SIZE`) to prevent memory exhaustion attacks.
7. **Credential Vault Endpoints (`/api/vault/*`, opt-in):** `status`, `create`, `unlock`, `lock`, `entries` (list / upsert), `remove`, `import-csv`, `coverage`. Every one of them:
   - requires the launch-token session **and** passes the same-origin check (`Sec-Fetch-Site` / `Origin` port) used by the OS-keychain endpoints;
   - is refused with `403` whenever the server was started with `--allow-remote` (the vault is a local-workstation feature only);
   - never returns a password in any response body — entry listings and coverage previews are password-free;
   - answers `423 Locked` when no vault is unlocked, `401` on a wrong passphrase (with a 0.5 s delay on top of the PBKDF2 cost), and `409` if a create would overwrite an existing vault.
   At most one vault is held unlocked in server memory (`vcf_hci/web/vault_session.py`); it remains unlocked until explicitly locked or closed through `/api/shutdown` or Ctrl-C. When a scan is submitted with `use_vault: true`, credentials are resolved on the server; the browser-supplied username/password become only a fallback for targets with no vault match. `use_vault` defaults to `false` and the UI checkbox is disabled until a vault is unlocked.

   The Wizard and standalone scan UI share `/api/test-creds` for single and batch BMC authentication checks. The client derives the explicit vault choice through `bmcVaultRequested()`; the default root URL (`/`, with no hash) is the Wizard section and is detected through `activeAppSection()`. Probe and certificate review do not resolve credentials. The test endpoint resolves the selected host (or each reachable batch host) only when `use_vault` is true, then tries a supplied password as fallback. Wizard start repeats resolution for the submitted scan targets in `/api/scan`, so a successful UI unlock alone does not imply the request selected vault use.

   Credential troubleshooting logs record the requested vault flag, whether a vault session was unlocked, whether a match was found, the chosen source (vault, fallback or missing), and auth/TLS outcome. Batch and scan-start logs summarize coverage with counts. These logs omit target identifiers, usernames and credential values. A `vault_match=true` followed by auth failure points past lookup to the BMC authentication or connection result; a false match points to the submitted target and exact/CIDR/default entry coverage. See [Wizard flow and diagnostics](../ARCHITECTURE.md#web-wizard-flow-and-diagnostics) for the code path.

---

## 8. TLS / SSL Security & Certificate Trust Models

Because enterprise BMCs frequently utilize self-signed certificates or private enterprise PKI, the tool supports three granular TLS trust modes:

```
                       ┌──────────────────────────────────────────────────┐
                       │           TLS Configuration Options              │
                       └────────────────────────┬─────────────────────────┘
                                                │
         ┌──────────────────────────────────────┼──────────────────────────────────────┐
         ▼                                      ▼                                      ▼
┌─────────────────────────────┐   ┌─────────────────────────────┐   ┌─────────────────────────────┐
│ 1. Default (Tolerant)       │   │ 2. Strict Enterprise CA     │   │ 3. TOFU Thumbprint Pinning  │
│ • ssl.CERT_NONE             │   │ • --verify-ssl              │   │ • Inspect cert SHA-256      │
│ • Handles self-signed BMCs  │   │ • --ca-bundle <corp-ca.pem> │   │ • PinnedHTTPSConnection     │
│ • TLS 1.2/1.3 encrypted     │   │ • Strict PKI chain checking │   │ • Aborts on thumbprint delta│
└─────────────────────────────┘   └─────────────────────────────┘   └─────────────────────────────┘
```

1. **Default Mode (Lab & Factory BMCs):** Establishes encrypted TLS connections using `ssl.CERT_NONE` to prevent scan interruption on unmanaged, factory-default self-signed BMC certificates.
2. **Strict Enterprise PKI Mode:** Passing `--verify-ssl` and `--ca-bundle /path/to/corporate-ca.pem` forces strict X.509 certificate path validation against your internal Root and Intermediate Certificate Authorities.
3. **Trust-On-First-Use (TOFU) & SHA-256 Thumbprint Pinning:**
   - The UI and CLI can inspect remote server certificates prior to scanning (`inspect_server_certificate`), extracting the Subject CN, Issuer CN, validity window, and SHA-256 fingerprint.
   - Using `PinnedHTTPSConnection`, the tool verifies the presented DER certificate hash against pinned thumbprints. Any certificate change or man-in-the-middle condition immediately aborts the connection.

---

## 9. Source Review and License Scope

The governing [license](../LICENSE.md) grants use, copying, modification and distribution for use in connection with CA, Inc. products, subject to its terms. This architecture document does not expand that grant. Third-party components retain their own notices; see [third-party notices](../THIRD_PARTY_LICENSES.md).

The license does not explicitly name SAST tools, cloud audit services or AI/LLM ingestion. Apply your organization’s code-handling and service policies when selecting an audit environment. Private assessment documents, captures, operator-supplied VDT and credentials are outside the scanner’s shipment source.

---

## 10. Security Evaluation Checklist

This checklist is provided for InfoSec risk assessors completing internal architecture reviews:

| Security Question | Architecture Finding | Evidence / Reference |
|---|---|---|
| **Does the tool deploy code to managed systems?** | Native BMC scanning installs no host agent. Optional jump-host mode deploys its temporary collector; managed VDT uploads and executes code on the appliance, without installing a persistent daemon. Experimental MTAT does not deploy code to vCenter or Operations. | [Sections 3.4](#34-ephemeral-remote-execution-and-jump-hosts-experimental), [3.5](#35-optional-vdt-plugin-security-boundary), and [3.6](#36-optional-experimental-mtat-workload-assessment) |
| **Are administrator privileges or remote writes required?** | Native BMC scans use read-only credentials. Managed VDT requires appliance root, separate SSO credentials and writable temporary storage; configuration/remediation actions remain excluded. Experimental MTAT uses separate vCenter or Operations credentials, or a local Operations workbook, and does not change those systems. | [Section 3](#3-principle-of-least-privilege-credentials--access), [VDT boundary](#35-optional-vdt-plugin-security-boundary), [MTAT boundary](#36-optional-experimental-mtat-workload-assessment) |
| **What code and runtimes need review?** | Scanner source is inspectable. Standalone builds include Python/native libraries and a bootloader. Operator-supplied VDT and appliance dependencies require separate review; they are not covered by inspecting the core scanner alone. Experimental MTAT vCenter collection and vSphere Inventory vCenter collection additionally load the hash-pinned pyVmomi wheel; native scanning does not. | [Customer SBOM](CUSTOMER_DELIVERABLE_SBOM.md), `LICENSE.md`, [section 3.6](#36-optional-experimental-mtat-workload-assessment) |
| **Does the tool introduce external supply-chain dependencies?** | Core scanning has no required pip packages. Optional AES, bundled assets and build runtimes have notices. The experimental MTAT vCenter path and the vSphere Inventory vCenter path load one hash-pinned pyVmomi wheel and do not load it for native scanning. Managed VDT additionally depends on the separately supplied payload and existing appliance libraries. | `pyproject.toml`, [VDT review scope](#35-optional-vdt-plugin-security-boundary), [MTAT wheel](#36-optional-experimental-mtat-workload-assessment) |
| **Does the tool transmit customer data outside the company?** | **No scan telemetry.** A default-on UI GitHub release check sends version metadata; disable it before launch. Web startup also refreshes public HCL data unless disabled or an offline bundle is preloaded. Warranty and credential-provider requests are explicit. | [Section 5](#5-network-egress-telemetry--air-gapped-operation) |
| **Can the tool function in an air-gapped network?** | **Yes.** Offline bundles include `all.json`, `vsan_drives.csv`, `io_nics.json`, and `memory_tiering.json`. A failed refresh keeps the last valid cache or the packaged Memory Tiering fallback. | `vcf_hci/hcl/export_bundle.py`, `vcf_hci/hcl/bundle_manager.py` |
| **Can sensitive identifiers be redacted before sharing reports?** | Native obfuscated exports mask selected identifiers. VDT/hybrid exports require separate review and are not automatically sanitized by native obfuscation. | `vcf_hci/obfuscation.py`, [VDT data boundary](#35-optional-vdt-plugin-security-boundary) |
| **Is the local web UI protected against CSRF and DNS rebinding?** | **Yes.** Loopback by default, one-time launch token exchanged for an `HttpOnly` / `SameSite=Strict` session cookie (`Secure` on HTTPS), strict host headers. Exposed listeners require TLS. | `vcf_hci/web/server.py` |
| **Can enterprise CA certificates and TLS pinning be enforced?** | **Yes.** `--verify-ssl`, `--ca-bundle`, and TOFU thumbprint pinning. | `vcf_hci/tls_utils.py` |
| **How are per-host BMC passwords stored if the operator opts in?** | **Encrypted, off by default.** PBKDF2-HMAC-SHA256 (600k) + AES-256-GCM (with optional pycryptodomex) or stdlib HMAC-SHA256-EtM, `0600` file, no plaintext export, disabled under `--allow-remote`. | [Section 3.3](#33-optional-encrypted-local-credential-vault-opt-in-off-by-default), `vcf_hci/vault/` |
| **Does the audit align with federal CISA/NSA BMC hardening guidance?** | **Partial evidence alignment.** Controls map to the guidance; unavailable and procedural evidence cannot establish compliance. | [Section 12](#12-regulatory--hardening-compliance-baselines-cisa-nsa-nist-vcf-scg) |
| **Where are code-use terms defined?** | `LICENSE.md` governs use; it does not explicitly authorize external AI/audit-service uploads. Apply organizational policies. | `LICENSE.md`, section 9 |

---

## 11. Recommended Execution Procedure for Security Teams

The procedure below is for native BMC assessment. Approving that procedure does not authorize managed VDT execution or experimental MTAT collection. Use the distinct prerequisites and write boundaries in [section 3.5](#35-optional-vdt-plugin-security-boundary) and [section 3.6](#36-optional-experimental-mtat-workload-assessment) for those optional workflows.

1. **Create Read-Only Credentials:** Provision temporary `ReadOnly` accounts on target BMCs with no configuration or reboot permissions.
2. **Inspect the Python Source:** (Optional) Run `git clone`, inspect the codebase, and verify runtime dependencies using your internal SAST/LLM tools.
3. **Run on an Isolated Workstation:** Execute from an operator workstation or bastion host connected to the OOB management network:
   ```bash
   python3 vcfr_collector.py \
       --targets 192.0.2.10-192.0.2.30 \
       --username sec_audit_user \
       --obfuscate \
       --output-dir ./vcf_assessment_results
   ```
4. **Review & Revoke:** Inspect the resulting standalone HTML reports in `./vcf_assessment_results/`, then deactivate the temporary BMC audit credentials.

---

## 12. Regulatory & Hardening Compliance Baselines (CISA, NSA, NIST, VCF SCG)

The out-of-band management controller audit engine evaluates server hardware against an 84-control security catalog anchored in authoritative federal cybersecurity standards, virtualization hardening benchmarks, and open industry specifications.

### 12.1 Regulatory & Standards Alignment

1. **CISA & NSA Joint Guidance (Federal Baseline):**
   - **Guidance:** [CISA/NSA Cybersecurity Information Sheet: Harden Baseboard Management Controllers (PDF)](https://media.defense.gov/2023/Jun/14/2003241405/-1/-1/0/CSI_HARDEN_BMCS.PDF)
   - **Alignment:** Maps collected evidence and operational recommendations to the guidance, including credential protection (default passwords, account lockout), network segmentation (management VLAN, dedicated NIC), configuration lockdown (TLS 1.2+, IPMI/Telnet disablement, boundary escape mitigations), routine firmware updates, hardware silicon root of trust verification, and fleet discovery.
2. **VMware Cloud Foundation Security Configuration Guide (SCG 9.1):**
   - **Guidance:** [VCF Security and Compliance Guidelines](https://github.com/vmware/vcf-security-and-compliance-guidelines)
   - **Alignment:** Evaluates 84 canonical controls establishing compliance baselines across cryptographic protocol requirements, service minimization, and credential management. Mapped against upstream ESXi hardware management controls (`esx-9.hardware-management-security`, `esx-9.hardware-ports`, `esx-9.hardware-virtual-nic`, `esx-9.hardware-management-log-forwarding`).
3. **NIST SP 800-193 (Platform Firmware Resiliency):**
   - **Alignment:** Reports available vendor evidence for root-of-trust and firmware-resiliency capabilities. This is not independent attestation or certification of NIST compliance; missing or procedural evidence remains unknown or requires manual review.
4. **DMTF Redfish Standard (DSP0266 & DSP2059):**
   - **Alignment:** Uses open standard schema models (`/redfish/v1/Managers/.../NetworkProtocol`, `AccountService`, `CertificateService`) for vendor-neutral querying and verification.

---

### 12.2 Control Catalog Provenance & Architectural Lineage

Users and auditors frequently inquire about the provenance and numbering of the `C01`–`C59` controls. The catalog structure was established through a formal normalization and alignment process:

1. **Origin of the C01–C59 Taxonomy (Dell iDRAC9 Normalization):**
   - When the BMC security audit engine was designed, Dell was the only server OEM with an exhaustive, setting-by-setting published hardening manual: the *Dell iDRAC9 Security Configuration Guide* (revision A01).
   - This guide was normalized into an audit catalog of 84 canonical controls:
     - **`C01`–`C59` (59 Configuration Controls):** Audited BMC and BIOS configuration settings spanning web, TLS, certificates, SSH, network isolation, service exposure, credentials, directory services, and system lockdown.
     - **`O01`–`O16` (16 Operational Recommendations):** Procedural lifecycle controls (firmware currency, external vulnerability scanning, incident response, credential rotation).
     - **`I01`–`I09` (9 Platform Assurance Capabilities):** Hardware-anchored silicon trust checks, secure boot attestation, and factory component supply-chain verification.
2. **Vendor-Neutral Governance:**
   - While the numbering originates from Dell's comprehensive guide, the **security intent** of the controls is governed by vendor-neutral standards: CISA/NSA's 8 defensive pillars, VMware Cloud Foundation SCG 9.1 hardening directives, and NIST SP 800-193.
   - Out of the 59 configuration controls, **36 controls** represent universal baseline hardening practices applicable to any enterprise virtualization deployment.

---

### 12.3 Three-Tier Multi-OEM Portability Architecture

To audit heterogeneous server environments (Dell PowerEdge, HPE ProLiant, Lenovo ThinkSystem, Cisco UCS, Supermicro, Intel) without forcing proprietary Dell settings onto other platforms, the engine implements a strict three-tier portability model:

```
┌─────────────────────────────────────────────────────────────────────────┐
│                     84 CANONICAL CONTROLS                               │
│         (59 Configuration C01-C59, 16 Operational, 9 Assurance)         │
└────────────────────────────────────┬────────────────────────────────────┘
                                     │
         ┌───────────────────────────┼───────────────────────────┐
         ▼                           ▼                           ▼
┌──────────────────┐       ┌──────────────────┐        ┌──────────────────┐
│  Tier 1: 8 DMTF  │       │ Tier 2: 40 OEM-  │        │ Tier 3: 11 Dell- │
│ Universal Stds   │       │ Neutral Concepts │        │ Specific Controls│
│ (Standard RF)    │       │ (OEM Adapters)   │        │ (Held N/A)       │
└──────────────────┘       └──────────────────┘        └──────────────────┘
```

1. **Tier 1: Universal DMTF Redfish Controls (8 Controls)**
   - **Controls:** `C09` (SSH exposure), `C21` (IPMI-over-LAN), `C23` (Telnet disabled), `C24` (SNMPv3), `C29` (Redfish session auth), `C37` (least-privilege roles), `C43` (central directory), `C53` (UEFI Secure Boot).
   - **Behavior:** Implemented purely via standard DMTF Redfish schemas (`ManagerNetworkProtocol`, `AccountService`, `CertificateService`, `SecureBoot`). Evaluated identically across **all** vendors, including platforms without custom OEM adapters such as Intel Server Systems and Supermicro.

2. **Tier 2: OEM-Neutral Concepts with Per-OEM Adapters (40 Controls)**
   - **Controls:** `C01`–`C08`, `C10`–`C17`, `C20`, `C22`, `C25`–`C28`, `C33`–`C36`, `C38`–`C42`, `C44`–`C47`, `C49`–`C52`, `C54`.
   - **Behavior:** Represent portable security outcomes (e.g. minimum TLS version, syslog over TLS, account lockout threshold, source IP blocking, authenticated NTP) where the underlying API attributes differ by OEM.
   - **Resolution:** Evaluated via vendor-specific telemetry adapters:
     - *Dell iDRAC9:* Evaluated via `DellAttributes` (e.g. `WebServer.1.TLSProtocol`, `SysLog.1.securesyslogenable`).
     - *HPE iLO 5/6:* Evaluated via HPE OEM `SecurityService` (e.g. `SecurityState: HighSecurity/FIPS/CNSA`, `DisableWeakCiphers`).
     - *Lenovo XCC / Cisco CIMC:* **Experimental support.** Evaluators use the standard DMTF Redfish eight-control path only. Tier-2 OEM attribute maps and sanitized `*_security.json` fixtures are not yet proven. Callers and `audit_api` surface `oem_support: experimental`. Unknown findings never count as pass. SUDI/KMIP/Security Mode evidence may be collected as annotations but does not invent C-control compliance.

3. **Tier 3: Dell-Specific Controls (11 Controls)**
   - **Controls:** `C18` (Auto-discovery), `C19` (Auto Config/SCP), `C30` (SEKM workflow), `C31`–`C32` (Group Manager), `C48` (Dell System Lockdown), `C55` (LCD control panel), `C56` (BIOS Live Scanning), `C57`–`C58` (Lifecycle Controller import/export), `C59` (Dell Field Service Debug).
   - **Behavior:** These controls reflect Dell-proprietary architectures or workflows. On HPE, Lenovo, Cisco, Supermicro, and Intel platforms, these 11 controls are strictly evaluated as **`not_applicable`** rather than failing or remaining unknown.

4. **OEM Feature Gap Stubs (`G-*`):**
   - High-value security capabilities unique to other OEMs (e.g. HPE iLO `SecurityState` / `TFA`, Cisco `CNSA` / `SUDI`, Lenovo `System Guard`) are tracked in the architecture as dedicated gap stubs (`G-HPE-*`, `G-CISCO-*`, `G-LEN-*`) to maintain strict separation without corrupting the canonical `C01`–`C59` baseline.
