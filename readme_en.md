# ADB Helper

A Windows desktop utility built with Python + Tkinter that brings common ADB / Fastboot operations, device information, custom commands, screen mirroring, and on-device file management into a single window. It is intended for daily Android debugging and flashing tasks.

## Features

### Device management
- The dropdown at the top lists connected devices from both `adb devices` and `fastboot devices`, showing their state (`device`, `unauthorized`, `offline`, `fastboot`, etc.).
- The `刷新设备` (Refresh) button rescans devices and automatically selects the first usable ADB device.
- All device-dependent buttons are disabled when no usable ADB device is selected; Fastboot buttons are always available.

### Device information
Selecting a device shows detailed information on the left:
- Serial number and connection state
- Manufacturer, brand, model, device codename
- Android version, SDK version, build display ID
- CPU ABI, security patch
- Screen resolution, density, battery level

In Fastboot mode, or when a device is unauthorized/offline, only the corresponding state and a hint are shown.

### Properties
Below the device info there are two buttons, `查看属性` (Show properties) and `应用` (Apps):
- `查看属性` opens a system properties dialog listing all `getprop` entries (key and value). The search box at the top filters by key, case-insensitively: typing `fingerprint` shows only properties whose key contains `fingerprint`, and the match count is displayed on the right.
- `应用` opens an app list dialog showing the package names installed on the device, with a search box at the top for case-insensitive fuzzy matching by package name. Clicking an app opens a detail window with version, minSdk / targetSdk, system/third-party type, APK path, data directory, CPU ABI, install/update times, installer, signing schemes, and certificate details parsed from the APK itself (subject, issuer, serial, validity, public key, MD5 / SHA1 / SHA256 fingerprints). Clicking another app reuses the same detail window.

### ADB operations
- `reboot`: reboot the device
- `root`: restart adbd as root
- `remount`: remount system partitions
- `reboot bootloader`: reboot into bootloader
- `disable-verity`: disable dm-verity
- `push`: select a local file and push it to `/sdcard/` on the device
- `install`: select one APK and install it (`install -r`)
- `install-multiple`: select multiple APKs and install them (`install-multiple -r`)
- `进入深度睡眠模式` (Deep sleep): first simulates unplugging from power (`dumpsys battery unplug`), then turns the screen off (`KEYCODE_SLEEP`) and forces deep Doze (`cmd deviceidle force-idle deep`); press the device power button to wake
- `设置屏幕常亮` (Keep screen on): runs `svc power stayon true` (stay awake while plugged in) and `settings put system screen_off_timeout 2147483647` (maximum screen timeout on battery)
- `模拟断开充电电源` (Simulate unplug): runs `dumpsys battery unplug` so the device behaves as if running on battery (for deep sleep / power testing)
- `恢复真实电池` (Restore battery): runs `dumpsys battery reset` to restore the real battery and charging state

### Fastboot operations
Located below the ADB section. They run directly without selecting a device:
- `flashing unlock`: unlock the bootloader (asks for confirmation and reminds you to confirm on the device screen)
- `reboot`: reboot the device

### Custom commands
An input box with `执行` (Run) and `停止` (Stop) buttons is located below the ADB buttons:
- Enter the arguments after `adb`, e.g. `logcat -s lmjssjj` or `shell getprop ro.product.model`; the app adds the `adb -s <selected device>` prefix automatically.
- Quoted arguments are supported (e.g. `shell "echo hello world"`).
- Click `执行` or press Enter to run. If the previous custom command is still running, it is stopped first.
- Click `停止` to manually stop the currently running custom command (such as `logcat`).
- Output is streamed to the log panel in real time.

### Log panel
- Shows the full command line, command output, and exit code.
- Includes a `清空日志` (Clear) button; new output auto-scrolls to the bottom.
- Flood protection for high-volume output such as `logcat -s *:*`: pending logs are capped at 2000 entries (excess entries are dropped and summarized as "日志输出过快，已省略 N 行"), each UI poll processes a limited number of entries within a fixed time budget, and the log widget keeps at most about 3000 lines. This prevents the UI from freezing.

### Screen mirroring
Powered by the bundled [scrcpy](https://github.com/Genymobile/scrcpy) 5.2 for smooth video:
- Click `投屏` (Mirror) on the left to open a mirroring window titled with the device serial and resolution.
- The window preserves the phone's aspect ratio: shown 1:1 when it fits on screen, otherwise scaled down proportionally.
- Mouse and keyboard input control the phone directly (click, drag, scroll, right-click for Back, etc. — all native scrcpy features).
- Keeps the device screen on while mirroring (`--stay-awake` + `--keep-active`, restored when mirroring ends).
- Clicking `投屏` again brings the existing window to the foreground instead of launching another instance.
- Closing the main app automatically terminates the mirroring process.

### File manager
Click `文件管理` (Files) on the left to open a window starting at `/sdcard`:
- Lists name, size, and modification time, with directories first.
- Double-click a directory (or select it and press Enter) to enter it; use `上级` (Up), type a path and press Enter or click `转到` (Go) to jump, and `刷新` (Refresh) to reload.
- `导入文件` (Import): select multiple local files and push each one into the current device directory with `adb push`; the list refreshes automatically afterwards.
- `导出选中` (Export): select one or more files/folders, choose a local directory, and pull them with `adb pull`.
- Transfers run in background threads; the status bar shows progress and success/failure counts, while failure details go to the main log panel.

## Project structure

```
adb_helper/
├─ src/
│  └─ adb_helper.py       # Entire application source (single file)
├─ scrcpy/                # Bundled scrcpy 5.2 (scrcpy.exe, scrcpy-server, DLLs, adb.exe)
├─ dist/
│  └─ adb_helper.exe      # Packaged single-file executable
├─ adb_helper.spec        # PyInstaller build configuration
├─ readme_cn.md
└─ readme_en.md
```

## Requirements

- Windows 10 / 11 (the bundled scrcpy build is win64)
- Running from source: Python 3.12+ (standard-library Tkinter only, no third-party Python packages needed)
- Building the exe: PyInstaller 6.x (built with 6.6.0)
- The phone must have USB debugging enabled and be authorized; ADB operations require the device to be in `device` or `recovery` state

## Usage

### Run the exe directly
Double-click `dist/adb_helper.exe`. `adb` / `fastboot` are searched in this order:

1. The directory containing the exe (when running the packaged build)
2. The script directory and its parent directories
3. For each directory: `platform-tools/`, the directory itself, and its `scrcpy/` subdirectory (adb only)
4. System `PATH`

`scrcpy` is searched in: the exe/script directory and its parents, their `scrcpy/` subdirectories, then system `PATH`.

The bundled `scrcpy/` directory already includes `adb.exe`, so all ADB features work even if platform-tools is not installed separately (fastboot must still be provided in `PATH`, next to the program, or under `platform-tools/`).

### Run from source
```powershell
python src\adb_helper.py
```

### Rebuild the exe
```powershell
pyinstaller adb_helper.spec --noconfirm
```
The output is `dist/adb_helper.exe`. `adb_helper.spec` bundles the whole `scrcpy/` directory into the exe and produces a single-file windowed application without a console.

## Notes

- `fastboot flashing unlock` wipes device data. Use it with caution and watch for the confirmation prompt on the device screen.
- Custom commands take only the arguments after `adb`; do not include `adb` itself.
- Mouse actions in the mirroring window are sent to the device directly by scrcpy, so no extra ADB input commands are needed.
- Installing APKs over ADB requires "Install via USB" to be allowed on the device (disabled by default on some vendor ROMs).
