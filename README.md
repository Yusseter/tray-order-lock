# Tray Order Lock

A Windhawk mod for preserving Windows 11 notification-area icon order while still allowing user-controlled reordering.

![Tray Order Lock moving the Discord icon back to its place](docs/images/order-restore-demo.gif)

For the recording, the Discord entry in Windows' tray settings was deleted while Discord was closed, so Windows treated its icon as new and put it first. After the mod was enabled and Explorer restarted, the mod moved the icon back to its learned place.

## Status

Tray Order Lock 0.4.3 is the current standalone release.

Long-term real-world use of 0.2.0 exposed order drift in **Preserve order, allow manual changes** mode. The causes were identity changes that Windows records for the same icon: application updates, package re-registration, changed icon artwork and applications that register a new UID on every launch. Version 0.3.0 contains the fixes, and version 0.4.3 extends them to an application update while only a few of the learned icons are present.

The mod is waiting for review in [pull request #8760](https://github.com/ramensoftware/windhawk-mods/pull/8760) and is not in Windhawk's official mod catalog yet. Windhawk 2.0 beta 1 and newer lists it as an unreviewed mod when **Show external mods** is turned on in the settings.

## Features

Tray Order Lock provides two ordering modes:

### Lock all reordering

Preserves the original 0.1.0 behavior.

- Blocks notification-area icon move requests.
- Prevents manual tray reordering while the mode is active.
- Does not move icons back when an application or Windows recreates them in another place.
- Does not directly modify `UIOrderList`.

### Preserve order, allow manual changes

Allows the user to rearrange tray icons while protecting the resulting order from later application, Windows or Explorer-driven recreation.

- Learns successful manual tray moves.
- Stores a canonical logical order in Windhawk local storage, separately for each Windows user.
- Restores known icons to their canonical relative position when necessary.
- Preserves the canonical order across complete Explorer process restarts.
- Uses Windows' own notification-area move path for restoration.
- Does not directly write or reconstruct `UIOrderList`.
- Leaves the restored order in place when the mod is disabled, because Windows saves it as it does after a manual drag.

Logical icon identity uses:

- `IconGuid` when available.
- Otherwise, a version-normalized executable path plus UID.

When an update or relaunch gives the same icon a new identity, the icon keeps its learned position if the old and new identities can be matched without ambiguity. Ambiguous or unsupported identities are deliberately left untouched.

Restoring starts in two steps:

1. After the mode is selected, restart Explorer. Icons created before the mod was loaded are not tracked until then.
2. Drag one icon in the overflow area, then restart Explorer once more. The first manual move gives the mod a trusted order, and restores are active from the next Explorer start.

## New icon handling

In **Preserve order, allow manual changes** mode, genuinely new icons can use one of two policies:

- **Use Windows default position**
- **Place new icons at the end**

Windows-default placement is adopted into the canonical order without moving the icon when a safe relation can be determined.

## Requirements

- Windows 11
- 64-bit Explorer
- Windhawk

Runtime validation for version 0.4.3 was performed on Windows 11 26H2, build 26300.10253.

The mod relies on internal Windows taskbar symbols and interfaces, which can change in later Windows builds.

## Installation

Until the mod is in the official Windhawk catalog, install it from the external mods list in Windhawk 2.0 beta 1 or newer, or as a local mod:

1. Open the repository's latest GitHub Release.
2. Download `tray-order-lock.wh.cpp`.
3. Open Windhawk.
4. Create a new local mod.
5. Replace the local mod source with `tray-order-lock.wh.cpp`.
6. Select **Compile Mod**.
7. Enable the mod.
8. Choose the desired ordering behavior in Settings.

> [!NOTE]
> Windhawk keeps the data of a local mod and a catalog mod separately. When the mod is installed from the official catalog, it starts with a new learned order.

## Settings

### Ordering behavior

- **Lock all reordering**
- **Preserve order, allow manual changes**

### New icon placement

Used with Preserve order mode:

- **Use Windows default position**
- **Place new icons at the end**

### Write diagnostic log files

Off by default. See [Diagnostic logs](#diagnostic-logs).

## Diagnostic logs

When **Write diagnostic log files** is enabled, each Explorer start creates a log file in the `Logs` folder of the mod's Windhawk storage folder, for example `C:\ProgramData\Windhawk\Engine\ModsWritable\mod-storage\local@tray-order-lock\Logs` for a local mod. The oldest files are deleted when the folder exceeds 64 MB, and Windhawk removes the folder together with the mod. In a regular Windhawk install, the folder is shared by all Windows users of the PC.

> [!NOTE]
> The logs contain the executable paths and tooltips of tray icons. They stay on the local computer; review them before sharing them in an issue.

## Validation

Version 0.2.0 runtime testing confirmed:

- Manual moves can be learned and persisted.
- Known logical icons can be restored after recreation.
- Canonical ordering survives Explorer restarts.
- Automatic restore moves are not learned back as manual changes.
- Restore operations are suppressed safely during user-initiated moves.
- Both new-icon placement policies work.
- The final Lock all reordering regression still blocks move requests.
- Explorer remained stable during the final validated tests.

The order-drift fixes in version 0.3.0 were used daily for a week with diagnostic logging enabled; the logs showed no order drift.

See [`docs/research.md`](docs/research.md) for the investigation and technical validation history.

## Repository layout

```text
tray-order-lock.wh.cpp
README.md
AGENTS.md
LICENSE
docs/
├── images/
│   └── order-restore-demo.gif
├── releases/
│   └── vX.Y.Z.md
└── research.md
research/
├── analyzers/
│   ├── system-tray-index-analyzer.wh.cpp
│   ├── taskbar-symbol-enumerator.wh.cpp
│   ├── tray-add-path-analyzer.wh.cpp
│   └── tray-order-lock-analyzer.wh.cpp
└── experiments/
    ├── chatgpt-stable-tray-id-test.wh.cpp
    ├── nvidia-stable-tray-id-test.wh.cpp
    └── stable-tray-icons.wh.cpp
scripts/
├── copy-mod-to-clipboard.ps1
└── run-tests.ps1
tests/
└── *_test.py
```

The repository root intentionally contains only the actual Tray Order Lock Windhawk source. Analyzer and experimental mods are retained under `research/` for development history and reproducibility.

## Tests

The tests compile functions from `tray-order-lock.wh.cpp`, or the whole file, with simulated registry and taskbar state and run them. They need Python 3 and `g++` or `clang++` on `PATH`:

```powershell
pwsh scripts/run-tests.ps1
```

The tests do not cover the hooks into Explorer; those still need runtime validation in Windhawk.

## VS Code workflow

The repository files are the source of truth.

Press `Ctrl+Shift+B` while a `.wh.cpp` file is active to run the included **Copy active Windhawk mod to clipboard** task.

The task copies the complete active source file to the clipboard. Windhawk remains responsible for **Compile Mod**, mod enablement and runtime logging.

## Versioning

Production Tray Order Lock releases use normal semantic-version tags:

```text
vX.Y.Z
```

Research checkpoints keep tool-specific annotated tag names so that multiple analyzers can coexist in the same repository without ambiguity.
