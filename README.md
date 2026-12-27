# Graph Permission Diagnostics

Pinpoints why Microsoft Graph calls fail with 401/403 from the Microsoft Graph
PowerShell SDK (delegated sign-in) on Windows PowerShell 5.1.

Read-only: every Graph call is a GET and nothing on the machine is changed.
The only file it writes is the optional `-ReportPath` report.

## How to run

**1. Copy** `Invoke-GraphPermissionDiagnostics.ps1` to the affected machine.

**2. Unblock it** (files copied from another machine get marked as
downloaded, and execution policy may refuse to run them):

```powershell
Unblock-File .\Invoke-GraphPermissionDiagnostics.ps1
```

If scripts are blocked entirely, allow them for just this session:

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
```

**3. Connect to Graph** the same way your failing workload does — same
account, same scopes, **same PowerShell window**:

```powershell
Connect-MgGraph -Scopes "User.Read"
```

**4. Run it:**

```powershell
.\Invoke-GraphPermissionDiagnostics.ps1
```

## Common variations

```powershell
# Diagnose the one cmdlet that keeps failing
.\Invoke-GraphPermissionDiagnostics.ps1 -Cmdlet Get-MgGroupMember

# Diagnose a raw Graph URI instead
.\Invoke-GraphPermissionDiagnostics.ps1 -Uri '/auditLogs/signIns'

# Save a text report for review
.\Invoke-GraphPermissionDiagnostics.ps1 -ReportPath .\graph-diag.txt

# Environment/token checks only, skip the live probe battery
.\Invoke-GraphPermissionDiagnostics.ps1 -SkipProbes
```

**Upgrading?** New reports show only the proxy scheme, host and port, and
omit user info from URLs. Updating the script leaves earlier files unchanged.
Review older saved and shared copies, and regenerate and replace them as
needed. Check each new report before sharing it.

No Graph session yet? It still runs — layers 1–2 (environment, connectivity)
work standalone and it tells you how to connect for the rest.

## Reading the output

- **Green PASS** — that layer is fine, look further down.
- **Yellow WARN** — suspicious but not fatal (e.g. mixed module versions).
- **Red FAIL** — a found problem; each one prints a `fix:` line with the
  exact command or portal location to remediate.
- The **Summary** at the end repeats every FAIL/WARN and, if scopes were
  missing, gives you a ready-made line like:

  ```powershell
  Disconnect-MgGraph; Connect-MgGraph -Scopes "Group.Read.All", "User.Read.All"
  ```

- A proxy is shown as scheme, host and port, and a URL in any line is printed
  without its user-info part.

Rule of thumb: 401s are fixed in layers 1–3 (TLS, clock, stale token);
403s are fixed in layers 4–6 (missing scope, missing consent, or the user
also needs an Entra admin role).

## Companion: retrieve security alerts & incidents

Once the diagnostics show the security probes passing, use
`Get-GraphSecurityAlerts.ps1` to actually pull the data (read-only, same
session):

```powershell
Connect-MgGraph -Scopes "SecurityAlert.Read.All","SecurityIncident.Read.All"

# High/medium alerts from the last 14 days, plus incidents
.\Get-GraphSecurityAlerts.ps1 -Days 14 -Severity high,medium -IncludeIncidents

# Last 30 days to CSV
.\Get-GraphSecurityAlerts.ps1 -Days 30 -CsvPath .\alerts.csv
```

Needs the scopes above **and** a security role on the signed-in user
(Security Reader, Compliance Administrator, or Global Reader — PIM roles
must be activated _before_ connecting).

## Running the tests

The tests need [Pester](https://pester.dev) 5 and PowerShell 7. They stand in
for the Graph SDK, so they need no module, sign-in or network:

```powershell
Invoke-Pester ./tests
```

## Requirements

- Windows PowerShell 5.1 (works under PowerShell 7 too)
- `Microsoft.Graph.Authentication` module (the script tells you if it's
  missing or version-mismatched)
- No admin rights needed

Design notes: `docs/superpowers/specs/2026-06-12-graph-permission-diagnostics-design.md`
