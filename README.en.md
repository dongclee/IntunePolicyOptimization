# Intune Policy Optimizer (IPO)

> A menu-driven PowerShell tool that finds **duplicate and conflicting settings** across all your Intune policies, evaluates **effective conflicts per user, group and device**, and produces an **optimized policy blueprint**.

<img width="1800" height="1000" alt="ipo_architecture" src="https://github.com/user-attachments/assets/00d9de88-0baa-4627-8f68-8ed49a660c20" />

---

## Why?

When you inherit an Intune tenant, it is impractical to open dozens or hundreds of policies one by one. The same setting scattered across policies (duplicate) adds management overhead; the same setting with different values (conflict) is reported as **Conflict** on devices, and no value is guaranteed.

| Step | Output |
|---|---|
| Collect all policies and flatten every setting | Inventory cache (JSON) |
| **Report A**: duplicates / conflicts across all policies | HTML |
| **Report B**: effective duplicates / conflicts for users, groups, devices | HTML + JSON |
| **Report C**: optimization blueprint combining A + B | HTML + recommendations CSV + Settings Catalog JSON |

## Features

- Runs on **Windows PowerShell 5.1 and PowerShell 7.x** (UI and reports are in Korean)
- **Read-only analysis** via Microsoft Graph (beta) — no tenant changes during analysis
- **Three sign-in methods**: interactive browser / device code (ISE-friendly, code copied to clipboard + Edge InPrivate) / app-only (certificate or secret)
- **Prerequisite check**: PS version and host, language mode, execution policy, .NET, TLS 1.2, script encoding, Graph module, network, work folder
- **State management**: resumes from the saved stage; every tenant object created is tracked immediately
- **Complete cleanup**: tracked objects, prefix residue scan (`IPO-Demo-` / `IPO-Proposed-`), purge of deleted users, local data
- **UI verification paths** to the Intune / Entra portals in every report and menu
- **Customer demo mode**: creates sample users, nested groups and deliberately overlapping policies, then runs A → B → C

## Coverage

Settings Catalog, Endpoint security / Security baselines, Device configuration (templates, custom OMA-URI), Compliance, Administrative templates (ADMX), legacy intents, assignments (include/exclude, All users/All devices), **nested group inheritance**, assignment filters (flagged as conditional).

## Requirements

| Item | Detail |
|---|---|
| PowerShell | Windows PowerShell 5.1 or PowerShell 7.x |
| Module | Microsoft.Graph.Authentication (the prerequisite check offers to install it) |
| Analysis scopes (delegated) | DeviceManagementConfiguration.Read.All, DeviceManagementManagedDevices.Read.All, Directory.Read.All |
| Extra scopes for demo | DeviceManagementConfiguration.ReadWrite.All, User.ReadWrite.All, Group.ReadWrite.All, Directory.AccessAsUser.All |

## Quick start

```powershell
Set-ExecutionPolicy -Scope Process Bypass
.\Invoke-IntunePolicyOptimizer_v1.6.ps1

# Specify tenant and sign-in method (DeviceCode recommended in ISE)
.\Invoke-IntunePolicyOptimizer_v1.6.ps1 -TenantId contoso.onmicrosoft.com -AuthMethod DeviceCode
```

Recommended flow: `[0] Prereq` → `[1] Connect` → `[2] Inventory` → `[6] Full analysis (A → B → C)` → review → optional `[7] Deploy unassigned`

## Menu

| Key | Function |
|---|---|
| [0] | Prerequisite check |
| [1] | Connect Microsoft Graph · choose sign-in method |
| [2] | Collect / refresh Intune policy inventory |
| [3] | Report A: duplicates / conflicts across all policies |
| [4] | Report B: effective duplicates for user / group / device targets |
| [5] | Report C: optimization blueprint |
| [6] | Full analysis (A → B optional → C) |
| [7] | Deploy proposed Settings Catalog policies (UNASSIGNED, review only) |
| [D] | Customer demo menu |
| [U] / [S] / [R] | UI verification paths / state & tracked objects / open reports folder |
| [C] | Cleanup menu |

## Report B target input — best practice

| Priority | Type | Recommended value |
|---|---|---|
| 1 | Device (device groups + primary user's groups) | Entra Object ID |
| 2 | User | UPN |
| 3 | Group (incl. inherited parent groups) | Object ID |
| 4 | Mixed | `device:PC-001; user:kim@contoso.com; group:Sales` |
| 5 | CSV | columns `Type,Value` |

Pick **one representative device/user per persona** rather than every device.

## Optimization algorithm (Report C)

1. **Retire** — unassigned / empty policies, and policies that are a subset of another policy whose scope covers them
2. **Resolve** — standardize conflicting settings on one value (most-used, tie → most recently modified); conflicts observed on real targets in Report B become **P1-Critical**
3. **Consolidate** — merge policies with the same type, platform, template and assignment scope
4. **Hoist** — remove settings from narrower-scope policies when a broader-scope (company-wide / parent group) policy sets the same value → "baseline + delta"
5. **Modernize** — rebuild legacy types as Settings Catalog

## Sample demo result (real demo tenant run)

| Metric | Result |
|---|---|
| Report A | 8 policies, 23 setting instances, 6 duplicate settings, 3 conflicting settings, 12 redundant instances |
| Report B | User3 (Sales+IT): 7 policies, 6 duplicates, 3 conflicts · IT group (inherits AllStaff): 5 policies, 4 duplicates, 2 conflicts |
| Report C | **Policies 8 → 5 (-37.5%)**, **setting instances 23 → 14 (-39.1%)**, 2 retire candidates, 3 P1 conflicts |

## Migration runbook

Backup → decide conflicts (P1 → P2) → `[7]` create proposed policies unassigned → pilot (assign proposed + exclude pilot from old) → monitor (0 Conflict/Error) → expand and retire old policies → re-measure with `[2]`→`[6]`

## Cleanup and security

- Demo users are created **sign-in blocked**; all demo objects use the `IPO-Demo-` prefix.
- `[C]` menu: delete tracked objects → residue scan (expect 0) → purge deleted users.
- If you ticked **"Consent on behalf of your organization"**, tenant-wide consent remains. Revoke at Entra admin center › Enterprise applications › Microsoft Graph Command Line Tools › Permissions.
- Work folder: `Documents\IntunePolicyOptimizer` (state.json, cache, reports, proposed, logs).

## Known notes

- In Windows PowerShell 5.1, wrapping a `List[object]` created with `New-Object` in `@()` throws "Argument types do not match" (PowerShell issue #27558). v1.6 creates every list with `[List[T]]::new()`.
- Equivalent settings in different engines (template vs Settings Catalog) use different keys and are not auto-matched; they are flagged as "Modernize".
- Recommended values are a starting point; final policy decisions belong to the customer's security and business owners.

## Version history

| Version | Change |
|---|---|
| v1.6 | Root-cause fix for the PS 5.1 List[object] bug |
| v1.5 | Report A loop hardening |
| v1.4 | Demo object tracking fix; adopt existing demo objects into state |
| v1.3 | Error line reporting, width-aware Korean tables, zero-policy guidance |
| v1.2 | Three sign-in methods (ISE-friendly device code) |
| v1.1 | Korean UI |
| v1.0 | Initial release |
