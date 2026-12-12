# Watermark Guard

![Watermark Guard icon](Assets/WatermarkGuardIcon.png)

Watermark Guard is a WinUI 3 utility for keeping the Windows Insider build watermark hidden while the current user's Explorer process is running. It resolves the watermark routine using matching `shell32.dll` public symbols, with architecture-specific unique-signature fallbacks when a new Insider PDB is not yet available. It patches the live `explorer.exe` process and watches for Explorer restarts so it can apply the change again. The app can optionally start hidden in the notification area when you sign in.

Created by [@XZDDev](https://github.com/XZDDev) · [xzddev.uk](https://xzddev.uk)

## User setup

1. Download the latest `WatermarkGuard-Setup` installer from [GitHub Releases](https://github.com/XZDDev/WatermarkGuard/releases/latest).
2. Run the setup and follow its prompts. It selects the native x64 or ARM64 build for your Windows device.
3. Launch Watermark Guard. On first use, it needs internet access to retrieve matching public symbols; symbols are cached in `%LOCALAPPDATA%\WatermarkGuard\Symbols`.
4. Leave the app running in the notification area to monitor Explorer. Closing the window minimizes it there; choose **Exit** from the tray menu to stop it.
5. Turn on **Keep active across Explorer and Windows restarts** if you want the app to start hidden at sign-in. This setting applies only to your Windows account.

The app's **Apply now** button retries the current Explorer process. If symbol lookup fails, the x64 and ARM64 builds try architecture-specific structural scans and proceed only when each scan finds one unique candidate. Explorer or Windows updates can change the internal routine.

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
- It does not edit `shell32.dll`, activate Windows, or remove the separate “Activate Windows” watermark.
- The change is made to executable memory in the current user's `explorer.exe`. It does not install a service or request elevation. An incompatible Windows update could cause symbol resolution to fail or make Explorer unstable.
- The optional sign-in setting writes to the current user's `HKCU\Software\Microsoft\Windows\CurrentVersion\Run` key. Disable it there in the app or remove the entry if you no longer want automatic startup.
- Internet access is required when symbols need to be fetched or refreshed. Cached PDBs are kept under `%LOCALAPPDATA%\WatermarkGuard\Symbols`.
- Current support intent is x64 and ARM64; x86 is not supported.

## Licensing and attribution

This project is licensed under the GNU Affero General Public License v3.0; see [`LICENSE`](LICENSE). It is inspired by [UWD2](https://github.com/machineonamission/uwd2), which is also licensed under AGPL-3.0. Keep the upstream attribution and applicable license terms with derivative distributions, and include the corresponding source when distributing a release.
