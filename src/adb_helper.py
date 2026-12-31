"""ADB Helper - 简易 ADB / Fastboot 图形工具"""

import os
import queue
import re
import shlex
import shutil
import subprocess
import sys
import threading
import time
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, messagebox, ttk

CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0

MAX_PENDING_LOGS = 2000  # 队列中最多堆积的日志条数
MAX_POLL_LOGS = 100  # 每轮最多处理的日志条数
POLL_BUDGET_SEC = 0.03  # 每轮处理日志的时间上限
POLL_INTERVAL_MS = 30  # 轮询间隔
MAX_LOG_LINES = 3000  # 日志区最多保留的行数
TRIM_LOG_LINES = 2000  # 超出上限后裁剪到保留的行数

INFO_KEYS = [
    ("厂商", "ro.product.manufacturer"),
    ("品牌", "ro.product.brand"),
    ("型号", "ro.product.model"),
    ("设备代号", "ro.product.device"),
    ("Android 版本", "ro.build.version.release"),
    ("SDK 版本", "ro.build.version.sdk"),
    ("版本号", "ro.build.display.id"),
    ("CPU ABI", "ro.product.cpu.abi"),
    ("安全补丁", "ro.build.version.security_patch"),
]


def _search_bases():
    """脚本目录、上级目录；打包后加入 exe 所在目录"""
    here = Path(__file__).resolve().parent
    bases = [here, here.parent, here.parent.parent]
    if getattr(sys, "frozen", False):
        bases.insert(0, Path(sys.executable).resolve().parent)
    return bases


def find_tool(name):
    """在脚本目录、platform-tools、scrcpy 目录和 PATH 中查找 adb / fastboot"""
    exe = name + (".exe" if os.name == "nt" else "")
    for base in _search_bases():
        dirs = [base / "platform-tools", base]
        if name == "adb":
            dirs.append(base / "scrcpy")
        for d in dirs:
            candidate = d / exe
            if candidate.is_file():
                return str(candidate)
    return shutil.which(name)


def find_scrcpy():
    exe = "scrcpy.exe" if os.name == "nt" else "scrcpy"
    for base in _search_bases():
        for candidate in (base / exe, base / "scrcpy" / exe):
            if candidate.is_file():
                return str(candidate)
    return shutil.which("scrcpy")


def find_resource(name):
    """查找随程序分发的资源文件（如 ico.ico）"""
    for base in _search_bases():
        candidate = base / name
        if candidate.is_file():
            return str(candidate)
    return None


def run_capture(cmd, timeout=30):
    """执行命令并返回 (退出码, 输出文本)"""
    try:
        proc = subprocess.run(
            cmd,
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            text=True,
            encoding="utf-8",
            errors="replace",
            creationflags=CREATE_NO_WINDOW,
            timeout=timeout,
        )
        return proc.returncode, proc.stdout or ""
    except FileNotFoundError:
        return 1, f"未找到命令: {cmd[0]}"
    except subprocess.TimeoutExpired:
        return 1, "命令执行超时"


def parse_getprop(text):
    """解析 getprop 输出为字典"""
    props = {}
    for line in text.splitlines():
        m = re.match(r"^\[(.+?)\]: \[(.*)\]$", line.strip())
        if m:
            props[m.group(1)] = m.group(2)
    return props


def format_size(text):
    try:
        n = float(text)
    except ValueError:
        return text
    for unit in ("B", "KB", "MB", "GB"):
        if n < 1024:
            return f"{int(n)} {unit}" if unit == "B" else f"{n:.1f} {unit}"
        n /= 1024
    return f"{n:.1f} TB"


def get_screen_size(adb, serial):
    """读取设备屏幕分辨率，优先 Override size"""
    rc, out = run_capture([adb, "-s", serial, "shell", "wm size"], timeout=10)
    override = physical = None
    for line in out.splitlines():
        m = re.match(r"(Override|Physical)\s+size:\s*(\d+)x(\d+)", line.strip())
        if m:
            size = (int(m.group(2)), int(m.group(3)))
            if m.group(1) == "Override":
                override = size
            else:
                physical = size
    return override or physical


def parse_ls_output(text):
    """解析 adb shell ls -la 输出，目录在前按名称排序"""
    entries = []
    for line in text.splitlines():
        line = line.rstrip("\r\n")
        if not line or line.startswith("total ") or line.startswith("ls:"):
            continue
        parts = line.split(None, 7)
        if len(parts) < 8:
            continue
        mode, _links, _owner, _group, size, date, clock, name = parts
        is_dir = mode.startswith("d")
        if mode.startswith("l"):
            name = name.split(" -> ", 1)[0]
            is_dir = True  # 符号链接按目录处理，便于进入 /sdcard 等
        if name in (".", ".."):
            continue
        entries.append(
            {
                "name": name,
                "is_dir": is_dir,
                "size": "" if is_dir else format_size(size),
                "mtime": f"{date} {clock}",
            }
        )
    entries.sort(key=lambda e: (not e["is_dir"], e["name"].lower()))
    return entries


class AdbHelper(tk.Tk):
    def __init__(self):
        super().__init__()
        self.title("ADB Helper")
        self.geometry("1200x720")
        self.minsize(960, 560)

        self.queue = queue.Queue()
        self.device_map = {}  # 下拉显示文本 -> (serial, state, mode)
        self.device_var = tk.StringVar()
        self.adb_buttons = []
        self.custom_placeholder = "输入命令，如: logcat -s lmjssjj"
        self.custom_var = tk.StringVar()
        self._entry_fg = ttk.Style().lookup("TEntry", "foreground") or "black"
        self._custom_state = None
        self._custom_thread = None
        self._log_lock = threading.Lock()
        self._log_pending = 0
        self._dropped_logs = 0
        self._mirror_proc = None
        self._mirror_title = ""
        self._file_win = None
        self.icon_path = find_resource("ico.ico")
        if self.icon_path:
            try:
                self.iconbitmap(self.icon_path)
            except tk.TclError:
                self.icon_path = None

        self._build_ui()
        self.protocol("WM_DELETE_WINDOW", self._on_close_app)
        self.after(POLL_INTERVAL_MS, self._poll_queue)
        self.refresh_devices()

    # ---------- 界面 ----------
    def _build_ui(self):
        # 左列宽度由设备选择栏决定，多余空间全部给右侧
        self.columnconfigure(0, weight=0)
        self.columnconfigure(1, weight=1)
        self.rowconfigure(0, weight=1)

        left = ttk.Frame(self, padding=8)
        left.grid(row=0, column=0, sticky="nsew")

        right = ttk.Frame(self, padding=(0, 8, 8, 8))
        right.grid(row=0, column=1, sticky="nsew")
        right.columnconfigure(0, weight=1)
        right.rowconfigure(1, weight=1)

        # 左侧：设备选择
        dev_frame = ttk.LabelFrame(left, text="设备", padding=8)
        dev_frame.pack(fill="x")
        dev_frame.columnconfigure(0, weight=1)

        self.device_combo = ttk.Combobox(
            dev_frame, textvariable=self.device_var, state="readonly", width=24
        )
        self.device_combo.grid(row=0, column=0, sticky="ew")
        self.device_combo.bind("<<ComboboxSelected>>", self._on_device_change)

        ttk.Button(dev_frame, text="刷新设备", command=self.refresh_devices).grid(
            row=0, column=1, padx=(6, 0)
        )

        # 左侧：操作区（投屏 / 文件管理）
        left_ops = ttk.LabelFrame(left, text="操作", padding=8)
        left_ops.pack(fill="x", pady=(8, 0))
        left_ops.columnconfigure(0, weight=1)
        left_ops.columnconfigure(1, weight=1)

        mirror_btn = ttk.Button(
            left_ops, text="投屏", command=self._on_mirror, padding=(8, 6)
        )
        mirror_btn.grid(row=0, column=0, sticky="ew", padx=(0, 4))
        file_btn = ttk.Button(
            left_ops, text="文件管理", command=self._on_file_manager, padding=(8, 6)
        )
        file_btn.grid(row=0, column=1, sticky="ew", padx=(4, 0))
        for btn in (mirror_btn, file_btn):
            btn.configure(state="disabled")
            self.adb_buttons.append(btn)

        # 左侧：设备信息
        info_frame = ttk.LabelFrame(left, text="设备信息", padding=8)
        info_frame.pack(fill="both", expand=True, pady=(8, 0))
        info_frame.rowconfigure(0, weight=1)
        info_frame.columnconfigure(0, weight=1)

        self.info_text = tk.Text(
            info_frame,
            width=1,
            height=1,
            wrap="word",
            state="disabled",
            font=("Microsoft YaHei UI", 10),
            padx=8,
            pady=8,
            relief="flat",
            borderwidth=1,
        )
        self.info_text.grid(row=0, column=0, sticky="nsew")
        info_scroll = ttk.Scrollbar(
            info_frame, orient="vertical", command=self.info_text.yview
        )
        info_scroll.grid(row=0, column=1, sticky="ns")
        self.info_text.configure(yscrollcommand=info_scroll.set)

        # 右侧：操作栏，ADB 区在上，Fastboot 区在下
        ops_wrap = ttk.Frame(right)
        ops_wrap.grid(row=0, column=0, sticky="ew")
        ops_wrap.columnconfigure(0, weight=1)

        adb_frame = ttk.LabelFrame(ops_wrap, text="ADB", padding=8)
        adb_frame.grid(row=0, column=0, sticky="ew")
        fb_frame = ttk.LabelFrame(ops_wrap, text="Fastboot", padding=8)
        fb_frame.grid(row=1, column=0, sticky="ew", pady=(8, 0))

        adb_specs = [
            ("reboot", lambda: self._adb_action(("reboot",), refresh_after=3000)),
            ("root", lambda: self._adb_action(("root",), refresh_after=1500)),
            ("remount", lambda: self._adb_action(("remount",))),
            (
                "reboot bootloader",
                lambda: self._adb_action(("reboot", "bootloader"), refresh_after=3000),
            ),
            ("disable-verity", lambda: self._adb_action(("disable-verity",))),
            ("push", self._on_push),
            ("install", self._on_install),
            ("install-multiple", self._on_install_multiple),
        ]
        cols = 4
        for i in range(cols):
            adb_frame.columnconfigure(i, weight=1)
        for index, (text, command) in enumerate(adb_specs):
            btn = ttk.Button(adb_frame, text=text, command=command, padding=(8, 6))
            btn.grid(
                row=index // cols,
                column=index % cols,
                sticky="ew",
                padx=3,
                pady=3,
            )
            btn.configure(state="disabled")
            self.adb_buttons.append(btn)

        # 自定义命令输入框 + 执行 / 停止按钮
        self.custom_entry = ttk.Entry(adb_frame, textvariable=self.custom_var)
        self.custom_entry.grid(
            row=2, column=0, columnspan=2, sticky="ew", padx=3, pady=(8, 3)
        )
        self.custom_entry.bind("<Return>", self._on_custom_command)
        self.custom_entry.bind("<FocusIn>", self._on_entry_focus_in)
        self.custom_entry.bind("<FocusOut>", self._on_entry_focus_out)
        self._set_placeholder()

        run_btn = ttk.Button(
            adb_frame, text="执行", command=self._on_custom_command, padding=(8, 6)
        )
        run_btn.grid(row=2, column=2, sticky="ew", padx=3, pady=(8, 3))
        self.adb_buttons.append(run_btn)

        stop_btn = ttk.Button(
            adb_frame, text="停止", command=self._on_stop_custom, padding=(8, 6)
        )
        stop_btn.grid(row=2, column=3, sticky="ew", padx=3, pady=(8, 3))

        fb_specs = [
            ("flashing unlock", self._on_fastboot_unlock),
            (
                "reboot",
                lambda: self._fastboot_action(("reboot",), refresh_after=2000),
            ),
        ]
        fb_frame.columnconfigure(0, weight=1)
        fb_frame.columnconfigure(1, weight=1)
        for index, (text, command) in enumerate(fb_specs):
            btn = ttk.Button(fb_frame, text=text, command=command, padding=(8, 6))
            btn.grid(row=0, column=index, sticky="ew", padx=3, pady=3)

        # 右侧：日志
        log_frame = ttk.LabelFrame(right, text="日志", padding=8)
        log_frame.grid(row=1, column=0, sticky="nsew", pady=(8, 0))
        log_frame.rowconfigure(1, weight=1)
        log_frame.columnconfigure(0, weight=1)

        log_bar = ttk.Frame(log_frame)
        log_bar.grid(row=0, column=0, columnspan=2, sticky="ew", pady=(0, 4))
        ttk.Button(log_bar, text="清空日志", command=self.clear_log).pack(side="right")

        self.log_text = tk.Text(
            log_frame,
            width=1,
            height=1,
            wrap="word",
            state="disabled",
            font=("Consolas", 10),
            bg="#1e1e1e",
            fg="#d4d4d4",
            insertbackground="#d4d4d4",
            padx=8,
            pady=6,
            relief="flat",
        )
        self.log_text.grid(row=1, column=0, sticky="nsew")
        log_scroll = ttk.Scrollbar(
            log_frame, orient="vertical", command=self.log_text.yview
        )
        log_scroll.grid(row=1, column=1, sticky="ns")
        self.log_text.configure(yscrollcommand=log_scroll.set)

    # ---------- 日志与队列 ----------
    def log(self, text):
        # 日志洪水时丢弃新日志，防止队列无限增长卡死界面
        with self._log_lock:
            if self._log_pending >= MAX_PENDING_LOGS:
                self._dropped_logs += 1
                return
            self._log_pending += 1
        self.queue.put(("log", text))

    def _format_log(self, text):
        ts = time.strftime("%H:%M:%S")
        lines = str(text).splitlines() or [""]
        out = [f"[{ts}] {lines[0]}"]
        out.extend(f"{' ' * 10}{line}" for line in lines[1:])
        return "\n".join(out) + "\n"

    def _append_log_chunk(self, chunk):
        if not chunk:
            return
        self.log_text.configure(state="normal")
        self.log_text.insert("end", chunk)
        line_count = int(self.log_text.index("end-1c").split(".")[0])
        if line_count > MAX_LOG_LINES:
            self.log_text.delete("1.0", f"{line_count - TRIM_LOG_LINES + 1}.0")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def clear_log(self):
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.configure(state="disabled")

    def _set_info(self, text):
        self.info_text.configure(state="normal")
        self.info_text.delete("1.0", "end")
        self.info_text.insert("1.0", text)
        self.info_text.configure(state="disabled")

    def _poll_queue(self):
        start = time.monotonic()
        chunks = []
        handled_logs = 0
        try:
            # 限制每轮处理的日志数量和时间，避免日志量大时卡住主线程
            while handled_logs < MAX_POLL_LOGS and time.monotonic() - start < POLL_BUDGET_SEC:
                kind, payload = self.queue.get_nowait()
                if kind == "log":
                    handled_logs += 1
                    with self._log_lock:
                        self._log_pending = max(0, self._log_pending - 1)
                    chunks.append(self._format_log(payload))
                elif kind == "devices":
                    self._apply_devices(payload)
                elif kind == "detail":
                    disp, text = payload
                    if disp == self.device_var.get():
                        self._set_info(text)
                elif kind == "refresh":
                    self.after(payload, self.refresh_devices)
        except queue.Empty:
            pass

        with self._log_lock:
            dropped = self._dropped_logs
            self._dropped_logs = 0
        if dropped:
            chunks.append(self._format_log(f"--- 日志输出过快，已省略 {dropped} 行 ---"))
        if chunks:
            self._append_log_chunk("".join(chunks))

        self.after(POLL_INTERVAL_MS, self._poll_queue)

    # ---------- 设备管理 ----------
    def refresh_devices(self):
        threading.Thread(target=self._refresh_worker, daemon=True).start()

    def _refresh_worker(self):
        devices = []

        adb = find_tool("adb")
        if adb:
            rc, out = run_capture([adb, "devices"])
            for line in out.splitlines():
                parts = line.strip().split()
                if len(parts) >= 2 and parts[0] != "List" and not line.startswith("*"):
                    devices.append((parts[0], parts[1], "adb"))
        else:
            self.log("未找到 adb，请安装 platform-tools 并加入 PATH")

        fastboot = find_tool("fastboot")
        if fastboot:
            rc, out = run_capture([fastboot, "devices"])
            for line in out.splitlines():
                parts = line.strip().split()
                if len(parts) >= 2 and parts[1] == "fastboot":
                    devices.append((parts[0], "fastboot", "fastboot"))

        self.queue.put(("devices", devices))

    def _apply_devices(self, devices):
        current = self.device_var.get()
        self.device_map = {}
        values = []
        for serial, state, mode in devices:
            disp = f"{serial} ({state})"
            if disp in self.device_map:
                continue
            self.device_map[disp] = (serial, state, mode)
            values.append(disp)

        self.device_combo["values"] = values

        if current in values:
            self.device_var.set(current)
        elif values:
            # 优先选中第一个可用的 adb 设备
            pick = next(
                (v for v in values if self.device_map[v][2] == "adb" and self.device_map[v][1] == "device"),
                values[0],
            )
            self.device_var.set(pick)
        else:
            self.device_var.set("")

        self._on_device_change()

    def _on_device_change(self, event=None):
        disp = self.device_var.get()
        info = self.device_map.get(disp)
        can_adb = bool(
            info and info[2] == "adb" and info[1] in ("device", "recovery")
        )
        for btn in self.adb_buttons:
            btn.configure(state="normal" if can_adb else "disabled")

        if not info:
            self._set_info("未检测到设备\n\n请连接设备并开启 USB 调试")
            return

        self._set_info("正在获取设备信息...")
        threading.Thread(
            target=self._fetch_detail_worker, args=(disp, info), daemon=True
        ).start()

    def _fetch_detail_worker(self, disp, info):
        serial, state, mode = info

        if mode == "fastboot":
            text = "\n".join(
                [
                    f"序列号: {serial}",
                    "模式: fastboot",
                    "",
                    "Fastboot 模式下无法读取系统属性",
                    "可直接执行右侧 fastboot 命令",
                ]
            )
            self.queue.put(("detail", (disp, text)))
            return

        if state not in ("device", "recovery"):
            hint = {
                "unauthorized": "设备未授权，请在设备上允许 USB 调试",
                "offline": "设备离线，请重新连接设备或重启 adb 服务",
            }.get(state, f"设备当前状态为 {state}，请检查连接")
            text = f"序列号: {serial}\n状态: {state}\n\n{hint}"
            self.queue.put(("detail", (disp, text)))
            return

        adb = find_tool("adb")
        if not adb:
            self.queue.put(("detail", (disp, f"序列号: {serial}\n\n未找到 adb，请安装 platform-tools 并加入 PATH")))
            return

        lines = [f"序列号: {serial}", f"状态: {state}", ""]

        rc, out = run_capture([adb, "-s", serial, "shell", "getprop"])
        props = parse_getprop(out)
        if props:
            for label, key in INFO_KEYS:
                lines.append(f"{label}: {props.get(key, '-') or '-'}")
            lines.append("")

        rc, out = run_capture([adb, "-s", serial, "shell", "wm size; wm density"])
        if rc == 0 and out.strip():
            size, density = "-", "-"
            for line in out.splitlines():
                line = line.strip()
                if line.startswith("Physical size:"):
                    size = line.split(":", 1)[1].strip()
                elif line.startswith("Physical density:"):
                    density = line.split(":", 1)[1].strip()
            lines.append(f"分辨率: {size}")
            lines.append(f"屏幕密度: {density}")

        rc, out = run_capture([adb, "-s", serial, "shell", "dumpsys battery"])
        m = re.search(r"level:\s*(\d+)", out)
        if m:
            lines.append(f"电量: {m.group(1)}%")

        self.queue.put(("detail", (disp, "\n".join(lines))))

    def _selected_adb(self):
        info = self.device_map.get(self.device_var.get())
        if not info:
            return None
        serial, state, mode = info
        if mode == "adb" and state in ("device", "recovery"):
            return serial
        return None

    def _require_adb(self):
        if self._selected_adb():
            return True
        messagebox.showwarning("提示", "请先选择一个可用的 ADB 设备")
        return False

    # ---------- 命令执行 ----------
    def _stop_custom_command(self, message="停止上一个命令"):
        """停止上一个自定义命令"""
        state, thread = self._custom_state, self._custom_thread
        self._custom_state = None
        self._custom_thread = None
        if state is None:
            return
        state["stopped"] = True
        proc = state.get("proc")
        if proc is not None and proc.poll() is None:
            self.log(message)
            try:
                proc.terminate()
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
            except OSError:
                pass
        if thread is not None:
            thread.join(timeout=1)

    def _on_stop_custom(self):
        self._stop_custom_command("停止当前命令")

    def _stream_command(self, cmd, refresh_after=None, custom=False):
        if custom:
            self._stop_custom_command()
        state = {"proc": None, "stopped": False} if custom else None

        def worker():
            if state is not None and state["stopped"]:
                return
            self.log("$ " + subprocess.list2cmdline(cmd))
            try:
                proc = subprocess.Popen(
                    cmd,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.STDOUT,
                    text=True,
                    encoding="utf-8",
                    errors="replace",
                    creationflags=CREATE_NO_WINDOW,
                )
            except OSError as e:
                self.log(f"执行失败: {e}")
                return

            if state is not None:
                state["proc"] = proc
                if state["stopped"]:
                    try:
                        proc.terminate()
                    except OSError:
                        pass

            try:
                for line in proc.stdout:
                    line = line.rstrip("\r\n")
                    if line:
                        self.log("  " + line)
            finally:
                proc.stdout.close()
                rc = proc.wait()

            if state is not None and state["stopped"]:
                return
            self.log(f"命令结束 (退出码 {rc})")
            if refresh_after:
                self.queue.put(("refresh", refresh_after))

        thread = threading.Thread(target=worker, daemon=True)
        if custom:
            self._custom_state = state
            self._custom_thread = thread
        thread.start()

    def _adb_action(self, args, refresh_after=None, custom=False):
        serial = self._selected_adb()
        if not serial:
            messagebox.showwarning("提示", "请先选择一个可用的 ADB 设备")
            return
        adb = find_tool("adb")
        if not adb:
            messagebox.showerror("错误", "未找到 adb，请安装 platform-tools 并加入 PATH")
            return
        self._stream_command(
            [adb, "-s", serial, *args], refresh_after=refresh_after, custom=custom
        )

    def _fastboot_action(self, args, refresh_after=None):
        # fastboot 命令不需要选择设备，直接执行
        fastboot = find_tool("fastboot")
        if not fastboot:
            messagebox.showerror("错误", "未找到 fastboot，请安装 platform-tools 并加入 PATH")
            return
        self._stream_command([fastboot, *args], refresh_after=refresh_after)

    # ---------- 按钮事件 ----------
    def _on_push(self):
        if not self._require_adb():
            return
        path = filedialog.askopenfilename(title="选择要推送到 /sdcard/ 的文件")
        if path:
            self._adb_action(("push", path, "/sdcard/"))

    def _on_install(self):
        if not self._require_adb():
            return
        path = filedialog.askopenfilename(
            title="选择 APK 文件",
            filetypes=[("APK 文件", "*.apk"), ("所有文件", "*.*")],
        )
        if path:
            self._adb_action(("install", "-r", path))

    def _on_install_multiple(self):
        if not self._require_adb():
            return
        paths = filedialog.askopenfilenames(
            title="选择多个 APK 文件",
            filetypes=[("APK 文件", "*.apk"), ("所有文件", "*.*")],
        )
        if paths:
            self._adb_action(("install-multiple", "-r", *paths))

    def _set_placeholder(self):
        self.custom_var.set(self.custom_placeholder)
        self.custom_entry.configure(foreground="gray")

    def _on_entry_focus_in(self, event=None):
        if self.custom_var.get() == self.custom_placeholder:
            self.custom_var.set("")
            self.custom_entry.configure(foreground=self._entry_fg)

    def _on_entry_focus_out(self, event=None):
        if not self.custom_var.get().strip():
            self._set_placeholder()

    def _on_custom_command(self, event=None):
        raw = self.custom_var.get().strip()
        if not raw or raw == self.custom_placeholder:
            return
        try:
            args = shlex.split(raw, posix=True)
        except ValueError as e:
            messagebox.showwarning("提示", f"命令格式错误: {e}")
            return
        if not args or not self._require_adb():
            return
        self._adb_action(tuple(args), custom=True)

    def _on_fastboot_unlock(self):
        if not messagebox.askyesno(
            "确认", "fastboot flashing unlock 会清除设备数据并解锁引导程序，确定继续吗？"
        ):
            return
        self.log("提示: 请在设备屏幕上确认解锁操作")
        self._fastboot_action(("flashing", "unlock"), refresh_after=3000)

    # ---------- 投屏 / 文件管理 ----------
    def _on_mirror(self):
        if not self._require_adb():
            return
        if self._mirror_proc is not None and self._mirror_proc.poll() is None:
            self._focus_mirror_window()
            return
        scrcpy = find_scrcpy()
        if not scrcpy:
            messagebox.showerror(
                "错误",
                "未找到 scrcpy，请将 scrcpy 放到程序同级的 scrcpy 目录或加入 PATH",
            )
            return
        adb = find_tool("adb")
        serial = self._selected_adb()
        size = get_screen_size(adb, serial) if adb else None
        if not size:
            messagebox.showerror("错误", "无法获取设备屏幕分辨率，请确认设备已连接并解锁")
            return
        dev_w, dev_h = size

        # 屏幕能放下就 1:1，放不下则等比缩小
        screen_w, screen_h = self.winfo_screenwidth(), self.winfo_screenheight()
        scale = min(1.0, screen_w * 0.9 / dev_w, screen_h * 0.88 / dev_h)
        disp_w, disp_h = max(1, int(dev_w * scale)), max(1, int(dev_h * scale))
        x = max(0, (screen_w - disp_w) // 2)
        y = max(0, (screen_h - disp_h) // 2 - 20)

        title = f"投屏 - {serial} ({dev_w}x{dev_h})"
        if scale < 1.0:
            title = f"投屏 - {serial} ({dev_w}x{dev_h}，缩放为 {disp_w}x{disp_h})"
        self._mirror_title = title

        env = os.environ.copy()
        if adb:
            env["ADB"] = adb  # 与主程序使用同一个 adb，避免版本冲突
        cmd = [
            scrcpy,
            f"--serial={serial}",
            "--no-audio",
            "--stay-awake",  # 插电时保持唤醒
            "--keep-active",  # 模拟用户活动，防止自动息屏
            f"--window-title={title}",
            f"--window-width={disp_w}",
            f"--window-height={disp_h}",
            f"--window-x={x}",
            f"--window-y={y}",
        ]
        try:
            proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                text=True,
                encoding="utf-8",
                errors="replace",
                creationflags=CREATE_NO_WINDOW,
                env=env,
            )
        except OSError as e:
            messagebox.showerror("错误", f"启动投屏失败: {e}")
            return
        self._mirror_proc = proc
        threading.Thread(
            target=self._mirror_reader, args=(proc,), daemon=True
        ).start()

    def _mirror_reader(self, proc):
        try:
            for line in proc.stdout:
                line = line.rstrip("\r\n")
                if line:
                    self.log("  [scrcpy] " + line)
        finally:
            proc.stdout.close()
            rc = proc.wait()
        if self._mirror_proc is proc:
            self._mirror_proc = None
        self.log(f"投屏结束 (退出码 {rc})")

    def _focus_mirror_window(self):
        if os.name != "nt":
            return
        try:
            import ctypes

            hwnd = ctypes.windll.user32.FindWindowW(None, self._mirror_title)
            if hwnd:
                ctypes.windll.user32.ShowWindow(hwnd, 9)  # SW_RESTORE
                ctypes.windll.user32.SetForegroundWindow(hwnd)
        except Exception:
            pass

    def _on_close_app(self):
        if self._mirror_proc is not None and self._mirror_proc.poll() is None:
            try:
                self._mirror_proc.terminate()
            except OSError:
                pass
        state = self._custom_state
        if state and not state["stopped"]:
            state["stopped"] = True
            proc = state.get("proc")
            if proc is not None and proc.poll() is None:
                try:
                    proc.terminate()
                except OSError:
                    pass
        self.destroy()

    def _on_file_manager(self):
        if not self._require_adb():
            return
        if self._file_win is not None and self._file_win.winfo_exists():
            self._file_win.lift()
            self._file_win.focus_force()
            return
        adb = find_tool("adb")
        if not adb:
            messagebox.showerror("错误", "未找到 adb，请安装 platform-tools 并加入 PATH")
            return
        serial = self._selected_adb()
        self._file_win = FileManagerWindow(self, adb, serial)


class FileManagerWindow(tk.Toplevel):
    """设备文件管理窗口：浏览目录、导入（push）、导出（pull）"""

    def __init__(self, app, adb, serial):
        super().__init__(app)
        self.app = app
        self.adb = adb
        self.serial = serial
        self.running = True
        self.entries = []
        self.path = "/sdcard"
        self._listed_path = "/sdcard"
        self._req_id = 0
        self._busy = False
        self.queue = queue.Queue()

        self.title(f"文件管理 - {serial}")
        if self.app.icon_path:
            try:
                self.iconbitmap(self.app.icon_path)
            except tk.TclError:
                pass
        self.geometry("960x600")
        self.minsize(760, 480)
        self.protocol("WM_DELETE_WINDOW", self._close)

        top = ttk.Frame(self, padding=8)
        top.pack(fill="x")
        top.columnconfigure(1, weight=1)
        ttk.Button(top, text="上级", command=self._go_up, width=6).grid(
            row=0, column=0, padx=(0, 6)
        )
        self.path_var = tk.StringVar(value=self.path)
        self.path_entry = ttk.Entry(top, textvariable=self.path_var)
        self.path_entry.grid(row=0, column=1, sticky="ew")
        self.path_entry.bind("<Return>", self._on_path_enter)
        ttk.Button(top, text="转到", command=self._on_path_enter, width=6).grid(
            row=0, column=2, padx=6
        )
        ttk.Button(top, text="刷新", command=self.refresh, width=6).grid(
            row=0, column=3
        )

        bar = ttk.Frame(self, padding=(8, 0, 8, 8))
        bar.pack(fill="x")
        self.import_btn = ttk.Button(bar, text="导入文件", command=self._on_import)
        self.import_btn.pack(side="left")
        self.export_btn = ttk.Button(bar, text="导出选中", command=self._on_export)
        self.export_btn.pack(side="left", padx=(6, 0))
        self.status_var = tk.StringVar(value="加载中...")
        ttk.Label(bar, textvariable=self.status_var).pack(side="right")

        list_frame = ttk.Frame(self, padding=(8, 0, 8, 8))
        list_frame.pack(fill="both", expand=True)
        list_frame.rowconfigure(0, weight=1)
        list_frame.columnconfigure(0, weight=1)

        self.tree = ttk.Treeview(
            list_frame,
            columns=("size", "mtime"),
            show="tree headings",
            selectmode="extended",
        )
        self.tree.heading("#0", text="名称")
        self.tree.heading("size", text="大小")
        self.tree.heading("mtime", text="修改时间")
        self.tree.column("#0", width=430, stretch=True)
        self.tree.column("size", width=100, anchor="e", stretch=False)
        self.tree.column("mtime", width=160, anchor="center", stretch=False)
        self.tree.grid(row=0, column=0, sticky="nsew")
        scroll = ttk.Scrollbar(list_frame, orient="vertical", command=self.tree.yview)
        scroll.grid(row=0, column=1, sticky="ns")
        self.tree.configure(yscrollcommand=scroll.set)
        self.tree.bind("<Double-1>", self._on_double_click)
        self.tree.bind("<Return>", self._on_open_selected)

        self.after(50, self._poll)
        self.refresh()

    # ----- 目录浏览 -----
    def _poll(self):
        if not self.running:
            return
        try:
            while True:
                kind, payload = self.queue.get_nowait()
                if kind == "listing":
                    req_id, path, entries = payload
                    if req_id == self._req_id:
                        self.path = self._listed_path = path
                        self.path_var.set(path)
                        self.entries = entries
                        self._fill_tree()
                elif kind == "error":
                    if payload.startswith("LIST:"):
                        self.path = self._listed_path
                        self.path_var.set(self.path)
                        self.status_var.set(payload[5:])
                    else:
                        self.status_var.set(payload)
                elif kind == "message":
                    self.status_var.set(payload)
                elif kind == "busy":
                    self._set_busy(payload)
                elif kind == "refresh":
                    self.refresh()
        except queue.Empty:
            pass
        self.after(50, self._poll)

    def _fill_tree(self):
        self.tree.delete(*self.tree.get_children())
        for index, e in enumerate(self.entries):
            name = e["name"] + ("/" if e["is_dir"] else "")
            self.tree.insert(
                "", "end", iid=str(index), text=name, values=(e["size"], e["mtime"])
            )
        self.status_var.set(f"{len(self.entries)} 项")

    def refresh(self):
        self._req_id += 1
        req_id = self._req_id
        path = self.path
        self.status_var.set("加载中...")
        threading.Thread(
            target=self._list_worker, args=(req_id, path), daemon=True
        ).start()

    def _list_worker(self, req_id, path):
        dir_arg = path.rstrip("/") + "/"
        rc, out = run_capture(
            [self.adb, "-s", self.serial, "shell", f"ls -la {shlex.quote(dir_arg)}"],
            timeout=20,
        )
        if rc != 0:
            msg = out.strip().splitlines()[-1] if out.strip() else f"退出码 {rc}"
            self.queue.put(("error", "LIST:读取目录失败: " + msg))
            return
        self.queue.put(("listing", (req_id, path, parse_ls_output(out))))

    def _join(self, name):
        if self.path == "/":
            return "/" + name
        return self.path.rstrip("/") + "/" + name

    def _navigate(self, path):
        path = path.strip()
        if not path:
            return
        path = "/" + path.strip("/") if path.strip("/") else "/"
        self.path = path
        self.path_var.set(path)
        self.refresh()

    def _go_up(self):
        if self.path == "/":
            return
        self._navigate(self.path.rsplit("/", 1)[0] or "/")

    def _on_path_enter(self, event=None):
        self._navigate(self.path_var.get())

    def _on_double_click(self, event):
        item = self.tree.identify_row(event.y)
        if not item:
            return
        index = int(item)
        if index < len(self.entries) and self.entries[index]["is_dir"]:
            self._navigate(self._join(self.entries[index]["name"]))

    def _on_open_selected(self, event=None):
        sel = self.tree.selection()
        if not sel:
            return
        index = int(sel[0])
        if index < len(self.entries) and self.entries[index]["is_dir"]:
            self._navigate(self._join(self.entries[index]["name"]))

    # ----- 导入 / 导出 -----
    def _set_busy(self, busy):
        self._busy = busy
        state = "disabled" if busy else "normal"
        self.import_btn.configure(state=state)
        self.export_btn.configure(state=state)

    def _on_import(self):
        if self._busy:
            return
        paths = filedialog.askopenfilenames(
            parent=self, title="选择要导入到设备当前目录的文件"
        )
        if not paths:
            return
        remote_dir = self.path.rstrip("/") + "/"
        self._start_transfer("push", list(paths), remote_dir)

    def _on_export(self):
        if self._busy:
            return
        selected = self.tree.selection()
        if not selected:
            messagebox.showinfo("提示", "请先选中要导出的文件或文件夹", parent=self)
            return
        targets = [
            self.entries[int(i)] for i in selected if int(i) < len(self.entries)
        ]
        if not targets:
            return
        local_dir = filedialog.askdirectory(parent=self, title="选择导出到本地目录")
        if not local_dir:
            return
        remotes = [self._join(t["name"]) for t in targets]
        self._start_transfer("pull", remotes, local_dir)

    def _start_transfer(self, mode, sources, dest):
        self._set_busy(True)
        threading.Thread(
            target=self._transfer_worker, args=(mode, sources, dest), daemon=True
        ).start()

    def _transfer_worker(self, mode, sources, dest):
        action = "导入" if mode == "push" else "导出"
        total = len(sources)
        ok = 0
        failed = []
        for i, src in enumerate(sources, 1):
            name = src.replace("\\", "/").rsplit("/", 1)[-1]
            self.queue.put(("message", f"{action}中 ({i}/{total}): {name}"))
            rc, out = run_capture(
                [self.adb, "-s", self.serial, mode, src, dest], timeout=3600
            )
            if rc == 0:
                ok += 1
            else:
                failed.append(name)
                self.app.log(f"{action}失败: {src} -> {dest}\n{out.strip()}")
        text = f"{action}完成: 成功 {ok}, 失败 {len(failed)}"
        if failed:
            text += f" ({', '.join(failed)})"
        self.queue.put(("message", text))
        self.queue.put(("busy", False))
        if mode == "push":
            self.queue.put(("refresh", None))

    def _close(self):
        self.running = False
        if self.app._file_win is self:
            self.app._file_win = None
        self.destroy()


if __name__ == "__main__":
    AdbHelper().mainloop()
