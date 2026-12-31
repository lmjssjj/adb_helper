# ADB Helper

一个基于 Python + Tkinter 的 Windows 桌面小工具，把常用的 ADB / Fastboot 操作、设备信息查看、自定义命令、手机投屏和设备文件管理集中到一个界面里，适合日常调试和刷机使用。

## 功能特性

### 设备管理
- 顶部下拉框列出当前已连接的设备，同时识别 `adb devices` 和 `fastboot devices`，显示设备状态（`device`、`unauthorized`、`offline`、`fastboot` 等）。
- `刷新设备` 按钮重新扫描设备；刷新后优先自动选中第一个可用的 ADB 设备。
- 未选中可用 ADB 设备时，所有依赖设备的按钮自动禁用；Fastboot 命令始终可用。

### 设备信息
选中设备后在左侧显示详细信息：
- 序列号、连接状态
- 厂商、品牌、型号、设备代号
- Android 版本、SDK 版本、版本号
- CPU ABI、安全补丁
- 分辨率、屏幕密度、电量

Fastboot 模式或设备未授权 / 离线时只显示对应状态和提示。

### 属性
设备信息下方有 `查看属性` 和 `应用` 两个按钮：
- `查看属性`：打开系统属性对话框，列出 `getprop` 的全部属性（key 与对应值）。顶部搜索框按 key 模糊搜索（不区分大小写），如输入 `fingerprint` 只显示 key 包含 `fingerprint` 的属性，右侧显示匹配数量。
- `应用`：打开应用列表对话框，列出手机上安装的应用包名，顶部搜索框可按包名模糊搜索（不区分大小写）。单击某个应用会弹出详情窗口，显示版本、minSdk / targetSdk、系统/第三方、APK 路径、数据目录、CPU ABI、安装/更新时间、安装来源、签名方案，以及从 APK 实际解析出的签名证书信息（主题、颁发者、序列号、有效期、公钥、MD5 / SHA1 / SHA256 指纹）。再次单击其他应用会复用同一个详情窗口。

### ADB 操作区
- `reboot`：重启设备
- `root`：以 root 权限重启 adbd
- `remount`：重新挂载系统分区
- `reboot bootloader`：重启到 bootloader
- `disable-verity`：关闭 dm-verity
- `push`：选择本地文件推送到设备 `/sdcard/`
- `install`：选择一个 APK 安装（`install -r`）
- `install-multiple`：选择多个 APK 安装（`install-multiple -r`）
- `进入深度睡眠模式`：先模拟断开充电电源（`dumpsys battery unplug`），再熄屏（`KEYCODE_SLEEP`）并强制执行深度 Doze（`cmd deviceidle force-idle deep`），按设备电源键可唤醒
- `设置屏幕常亮`：执行 `svc power stayon true`（插电时保持唤醒）和 `settings put system screen_off_timeout 2147483647`（电池供电时屏幕超时设为最大）
- `模拟断开充电电源`：执行 `dumpsys battery unplug`，让设备按电池供电状态运行（用于深度睡眠/功耗测试）
- `恢复真实电池`：执行 `dumpsys battery reset`，还原真实的电池与充电状态

### Fastboot 操作区
位于 ADB 区下方，无需选择设备，直接执行：
- `flashing unlock`：解锁引导程序（有确认弹窗，并提示在设备屏幕上确认）
- `reboot`：重启设备

### 自定义命令
ADB 区按钮下方提供输入框和 `执行` / `停止` 按钮：
- 直接输入 `adb` 后面的命令即可，例如 `logcat -s lmjssjj`、`shell getprop ro.product.model`，程序会自动加上 `adb -s <选中设备>` 前缀。
- 支持引号参数（如 `shell "echo hello world"`）。
- 点击 `执行` 或按回车执行；如果上一条自定义命令还在运行，会先停止它再执行新命令。
- 点击 `停止` 可手动结束当前正在运行的自定义命令（如 `logcat`）。
- 命令输出实时显示在下方日志区。

### 日志区
- 显示每条执行的完整命令、输出内容和退出码。
- 支持 `清空日志`，新日志自动滚动到底部。
- 针对 `logcat -s *:*` 这类海量输出做了限流保护：待处理日志上限 2000 条，超出部分被丢弃并汇总提示“日志输出过快，已省略 N 行”；每轮只处理有限条数和固定时间预算；日志区最多保留约 3000 行，避免界面卡死。

### 投屏
基于内置的 [scrcpy](https://github.com/Genymobile/scrcpy) 5.2 实现，画面流畅：
- 点击左侧 `投屏` 打开投屏窗口，标题显示设备序列号和分辨率。
- 窗口大小与手机屏幕等比：屏幕能放下时 1:1 显示，放不下时等比缩小。
- 支持鼠标和键盘直接操作手机（点击、拖动、滚轮滚动、右键返回等，均为 scrcpy 原生能力）。
- 投屏期间保持设备屏幕常亮（`--stay-awake` + `--keep-active`，退出投屏后恢复）。
- 重复点击 `投屏` 会把已有窗口置于前台，不会启动多个实例。
- 关闭主程序时会自动结束投屏进程。

### 文件管理
点击左侧 `文件管理` 打开弹窗，默认浏览设备 `/sdcard`：
- 列表显示名称、大小、修改时间，目录排在前面。
- 双击目录或选中后按回车进入；支持 `上级`、输入路径后回车或点击 `转到`、`刷新`。
- `导入文件`：多选本地文件，逐个通过 `adb push` 导入到设备当前目录，完成后自动刷新列表。
- `导出选中`：可多选文件或文件夹，选择本地目录后通过 `adb pull` 导出。
- 传输操作在后台线程执行，状态栏显示进度及成功 / 失败数量，失败详情写入主日志区。

## 项目结构

```
adb_helper/
├─ src/
│  └─ adb_helper.py       # 全部程序源码（单文件）
├─ scrcpy/                # 内置 scrcpy 5.2（含 scrcpy.exe、scrcpy-server、DLL 和 adb.exe）
├─ dist/
│  └─ adb_helper.exe      # 打包生成的单文件可执行程序
├─ adb_helper.spec        # PyInstaller 打包配置
├─ readme_cn.md
└─ readme_en.md
```

## 运行环境

- Windows 10 / 11（scrcpy 为 win64 版本）
- 运行源码：Python 3.12+（使用标准库 Tkinter，无需安装第三方 Python 包）
- 打包 exe：PyInstaller 6.x（开发时使用 6.6.0）
- 手机需开启 USB 调试并授权电脑；ADB 命令需要设备处于 `device` 或 `recovery` 状态

## 使用方式

### 直接运行 exe
双击 `dist/adb_helper.exe` 即可。`adb` / `fastboot` 的查找顺序（按目录依次查找）：

1. exe 所在目录（打包运行时）
2. 脚本所在目录及其上级目录
3. 每个目录下的 `platform-tools/`、目录本身、以及 `scrcpy/` 子目录（仅 adb）
4. 系统 `PATH`

`scrcpy` 按以下顺序查找：exe / 脚本所在目录及上级目录、其下的 `scrcpy/` 子目录、系统 `PATH`。

项目自带的 `scrcpy/` 目录中已经包含 `adb.exe`，因此即使电脑没有单独安装 platform-tools，也可以用项目内的 adb 运行所有 ADB 功能（fastboot 仍需自行提供并加入 `PATH`，或放到程序同级目录 / `platform-tools/` 下）。

### 从源码运行
```powershell
python src\adb_helper.py
```

### 重新打包 exe
```powershell
pyinstaller adb_helper.spec --noconfirm
```
生成文件位于 `dist/adb_helper.exe`。`adb_helper.spec` 会把整个 `scrcpy/` 目录一起打入 exe，输出为无控制台窗口的单文件程序。

## 注意事项

- `fastboot flashing unlock` 会清除设备数据，请谨慎操作，并注意设备屏幕上的确认提示。
- 自定义命令输入的是 `adb` 之后的参数部分，不要带 `adb` 本身。
- 投屏窗口中的鼠标操作由 scrcpy 直接转发给设备，因此不需要额外的 ADB 输入命令。
- 通过 ADB 安装 APK 需要在设备上允许“USB 安装”（部分厂商系统默认禁止）。
