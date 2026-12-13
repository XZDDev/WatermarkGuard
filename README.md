# Watermark Guard

<img src="Assets/WatermarkGuardIcon.png" alt="Watermark Guard icon" width="1003" />

Watermark Guard is a WinUI 3 utility for keeping the Windows Insider build watermark hidden while the current user's Explorer process is running. It resolves the watermark routine from the installed `shell32.dll` PDB and, when Microsoft has not published that symbol for the current build, validates a match from a nearby Insider PDB. It patches the live `explorer.exe` process and watches for Explorer restarts so it can apply the change again. The app can optionally start hidden in the notification area when you sign in.

![Watermark Guard running on Windows 11 Insider build 29716](Assets/WatermarkGuard-Screenshot.png)

Created by [@XZDDev](https://github.com/XZDDev) · [xzddev.uk](https://xzddev.uk)

## User setup

1. Download the latest `WatermarkGuard-Setup` installer from [GitHub Releases](https://github.com/XZDDev/WatermarkGuard/releases/latest).
2. Run the setup and follow its prompts. It selects the native x64 or ARM64 build for your Windows device.
3. Launch Watermark Guard. On first use, it needs internet access to retrieve the matching or nearby Microsoft PDB and, when needed, the reference `shell32.dll`; these are cached in `%LOCALAPPDATA%\WatermarkGuard\Symbols`.
4. Leave the app running in the notification area to monitor Explorer. Closing the window minimizes it there; choose **Exit** from the tray menu to stop it.
5. Turn on **Keep active across Explorer and Windows restarts** to run Watermark Guard at sign-in and reapply after Explorer restarts. Turn on **Start minimized to system tray** to hide its window when the app launches. Both settings apply only to your Windows account.

The app's **Apply now** button retries the current Explorer process. A nearby-build match is accepted only when multiple code anchors identify one candidate and the candidate is a function entry with the same size as the PDB reference. Explorer or Windows updates can change the internal routine.

## How Watermark Guard resolves and disables the watermark

Watermark Guard shares UWD2's core idea: find `CDesktopWatermark::s_DesktopBuildPaint` in `shell32.dll` and replace the routine's first instruction with a return instruction in the running Explorer process. UWD2 obtains the PDB identity through DbgHelp, downloads that exact PDB, and reads its public function symbol. It caches the resulting RVA for later runs. See the [UWD2 overview](https://github.com/machineonamission/uwd2), [symbol parser](https://github.com/machineonamission/uwd2/blob/master/src/parse_pdb.rs), and [injector](https://github.com/machineonamission/uwd2/blob/master/src/inject.rs).

Watermark Guard adds several steps around that shared core:

- **Targets the desktop's Explorer process.** It asks Windows for the shell desktop window and patches the process that owns it. This avoids selecting an unrelated `explorer.exe` that may only be hosting a File Explorer window.
- **Reads the installed DLL's PDB identity directly.** It extracts the CodeView GUID and age from the installed `shell32.dll`, downloads that exact Microsoft PDB, and looks for the exact painter function. The RVA must also be a function entry in the installed image's runtime-function table before it can be used.
- **Falls back to a nearby Insider PDB.** If the exact PDB is unavailable or lacks the symbol, Watermark Guard selects an earlier same-architecture Insider `shell32.dll` from WinbIndex, downloads its DLL and PDB, and uses the PDB's painter function as a reference. UWD2 has no nearby-build fallback, so it can stop working when Microsoft's symbol server has not published the current PDB.
- **Relocates and validates the reference function.** This fallback samples 24-byte code anchors through the reference function and votes for their locations in the installed DLL. It accepts only a strong, unambiguous match, then checks that the address is a function entry and that the installed function size exactly matches the reference. UWD2 uses the RVA from the exact PDB and does not relocate a function body from another build.
- **Supports x64 and ARM64.** Watermark Guard uses the architecture's return instruction and interprets the corresponding runtime-function table format when validating function entries and sizes. UWD2's README documents x86-family support and excludes ARM devices.
- **Protects the live code write.** Before changing Explorer memory, Watermark Guard makes the target page writable, writes the return instruction, flushes the instruction cache, then restores the original page protection. UWD2 writes the return instruction with `WriteProcessMemory` directly.
- **Tracks Explorer restarts.** Watermark Guard watches for the desktop Explorer process to restart and applies the change again. UWD2 asks users to add it to startup if they want it to run again after a restart.

The exact PDB and nearby reference files are cached under `%LOCALAPPDATA%\WatermarkGuard\Symbols`. If neither symbol route produces a validated function, Watermark Guard reports the failure and leaves Explorer memory unchanged.

## Contributor setup

### Requirements

- Windows 10 version 2004 (build 19041) or later.
- Visual Studio 2022 with the **WinUI application development** workload, or the .NET 10 SDK and Windows App SDK / WinUI 3 tooling.
- x64 or ARM64 target architecture. x86 is not supported.

### Build and run

1. Clone or download this repository.
2. Open `WatermarkGuard.slnx` in Visual Studio, restore NuGet packages, and select the x64 or ARM64 target.
3. Build and run the `WatermarkGuard` project.

The project targets `net10.0-windows10.0.19041.0`. It uses WinUI 3 and a native notification-area icon without Windows Forms or WPF. The project file points the application icon to `Assets/WatermarkGuard.ico`; the PNG version is used in the app and this README.

## Behavior and limitations

- This project is inspired by [Universal Watermark Disabler 2](https://github.com/machineonamission/uwd2). It relies on undocumented Windows internals, so compatibility depends on the Windows build.
- The Explorer watermark patch does not edit `shell32.dll` or activate Windows. The separate activation watermark has an opt-in beta workaround described below.
- An opt-in beta control can set the `svsvc` (Spot Verifier) service startup value to Disabled to test whether the separate activation watermark is suppressed. This does not activate Windows or unlock paid features. Disabling the service may affect Windows system protection or restore tasks; use the in-app restore action to return to the saved startup value. A restart is required, and Windows updates may reset the setting.
- The change is made to executable memory in the current user's `explorer.exe`. It does not install a service or request elevation. An incompatible Windows update could cause symbol resolution to fail or make Explorer unstable.
- The optional sign-in setting writes to the current user's `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` key. Disable it there in the app or remove the entry if you no longer want automatic startup.
- Internet access is required when symbols need to be fetched or refreshed. Cached PDBs and reference images are kept under `%LOCALAPPDATA%\WatermarkGuard\Symbols`.
- Current support intent is x64 and ARM64; x86 is not supported.
- Last tested on Windows 11 Pro Insider Preview build `29716.1001.rs_prerelease.261118-1702` (x64).

## Licensing and attribution

This project is licensed under the GNU Affero General Public License v3.0; see [`LICENSE`](LICENSE). It is inspired by [UWD2](https://github.com/machineonamission/uwd2), which is also licensed under AGPL-3.0. Keep the upstream attribution and applicable license terms with derivative distributions, and include the corresponding source when distributing a release.
