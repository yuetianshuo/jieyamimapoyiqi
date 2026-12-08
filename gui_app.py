#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""压缩包密码查找器（图形界面）

双击 exe 启动界面；内部通过同一 exe 的 --engine 模式调用破解引擎。
任务结束后窗口保持打开，可以反复运行。
"""

from __future__ import annotations

import codecs
import os
import queue
import re
import subprocess
import sys
import threading
import tkinter as tk
from tkinter import filedialog, messagebox, ttk
from tkinter.scrolledtext import ScrolledText

APP_TITLE = "压缩包密码查找器"
CREATE_NO_WINDOW = 0x08000000 if os.name == "nt" else 0

CHARSET_OPTIONS = [
    ("纯数字 0-9", "digits"),
    ("小写字母 a-z", "lower"),
    ("大写字母 A-Z", "upper"),
    ("小写字母 + 数字", "alnum"),
    ("大小写字母 + 数字", "all"),
    ("自定义字符集", "custom"),
]
CHARSET_SIZES = {
    "digits": "0123456789",
    "lower": "abcdefghijklmnopqrstuvwxyz",
    "upper": "ABCDEFGHIJKLMNOPQRSTUVWXYZ",
    "alnum": "abcdefghijklmnopqrstuvwxyz0123456789",
    "all": "abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789",
}

PROGRESS_RE = re.compile(r"^(.*?):\s*([\d,]+)/([\d,]+)\s*\(\s*([\d.]+)%\)")


def _engine_command(archive, options):
    """打包后调用自身 --engine；源码运行时直接调用引擎脚本。"""
    if getattr(sys, "frozen", False):
        base = [sys.executable, "--engine"]
    else:
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "archive_password_finder.py")
        base = [sys.executable, script]
    return base + [archive] + options


class App:
    def __init__(self, root):
        self.root = root
        self.root.title(APP_TITLE)
        self.root.minsize(720, 480)

        self.queue = queue.Queue()
        self.proc = None
        self.reader = None
        self.running = False
        self.stop_requested = False
        self.closing = False
        self.inputs = []

        self.archive_var = tk.StringVar()
        self.wordlist_var = tk.StringVar()
        self.common_var = tk.BooleanVar(value=True)
        self.brute_var = tk.BooleanVar(value=False)
        self.charset_var = tk.StringVar(value=CHARSET_OPTIONS[0][0])
        self.custom_var = tk.StringVar()
        self.min_var = tk.StringVar(value="4")
        self.max_var = tk.StringVar(value="6")
        self.jobs_var = tk.StringVar(value=str(os.cpu_count() or 4))
        self.seven_var = tk.StringVar()
        self.status_var = tk.StringVar(value="就绪：请选择压缩包")

        self._build_ui()
        self._center_window()
        self._toggle_brute()
        self.root.protocol("WM_DELETE_WINDOW", self._on_close)
        self.root.after(100, self._poll_queue)

    # ------------------------------------------------------------------ UI
    def _build_ui(self):
        try:
            style = ttk.Style()
            if "vista" in style.theme_names():
                style.theme_use("vista")
        except tk.TclError:
            pass
        self.root.option_add("*Font", ("Microsoft YaHei UI", 9))

        main = ttk.Frame(self.root, padding=10)
        main.pack(fill="both", expand=True)

        target = ttk.LabelFrame(main, text="目标", padding=8)
        target.pack(fill="x")
        target.columnconfigure(1, weight=1)

        ttk.Label(target, text="压缩包：").grid(row=0, column=0, sticky="w", pady=3)
        self.archive_entry = ttk.Entry(target, textvariable=self.archive_var)
        self.archive_entry.grid(row=0, column=1, sticky="ew", padx=6)
        self.browse_archive_btn = ttk.Button(target, text="浏览...", command=self._browse_archive)
        self.browse_archive_btn.grid(row=0, column=2)

        ttk.Label(target, text="字典：").grid(row=1, column=0, sticky="w", pady=3)
        self.wordlist_entry = ttk.Entry(target, textvariable=self.wordlist_var)
        self.wordlist_entry.grid(row=1, column=1, sticky="ew", padx=6)
        self.browse_wordlist_btn = ttk.Button(target, text="浏览...", command=self._browse_wordlist)
        self.browse_wordlist_btn.grid(row=1, column=2)

        options = ttk.LabelFrame(main, text="破解选项", padding=8)
        options.pack(fill="x", pady=(8, 0))
        options.columnconfigure(1, weight=1)

        self.common_check = ttk.Checkbutton(
            options, text="先尝试内置常用密码与文件名变体", variable=self.common_var
        )
        self.common_check.grid(row=0, column=0, columnspan=4, sticky="w", pady=2)

        self.brute_check = ttk.Checkbutton(
            options, text="暴力枚举", variable=self.brute_var, command=self._toggle_brute
        )
        self.brute_check.grid(row=1, column=0, sticky="w", pady=4)

        self.charset_combo = ttk.Combobox(
            options,
            textvariable=self.charset_var,
            state="disabled",
            width=20,
            values=[label for label, _ in CHARSET_OPTIONS],
        )
        self.charset_combo.grid(row=1, column=1, sticky="w", padx=(6, 12))
        self.charset_combo.bind("<<ComboboxSelected>>", lambda _event: self._toggle_brute())

        length_frame = ttk.Frame(options)
        length_frame.grid(row=1, column=2, sticky="w")
        ttk.Label(length_frame, text="长度 ").pack(side="left")
        self.min_spin = ttk.Spinbox(length_frame, from_=1, to=12, width=4, textvariable=self.min_var)
        self.min_spin.pack(side="left")
        ttk.Label(length_frame, text=" - ").pack(side="left")
        self.max_spin = ttk.Spinbox(length_frame, from_=1, to=12, width=4, textvariable=self.max_var)
        self.max_spin.pack(side="left")

        ttk.Label(options, text="并行进程：").grid(row=1, column=3, sticky="e", padx=(12, 0))
        self.jobs_spin = ttk.Spinbox(options, from_=1, to=64, width=5, textvariable=self.jobs_var)
        self.jobs_spin.grid(row=1, column=4, sticky="w", padx=(4, 0))

        ttk.Label(options, text="自定义字符集：").grid(row=2, column=0, sticky="w", pady=3)
        self.custom_entry = ttk.Entry(options, textvariable=self.custom_var)
        self.custom_entry.grid(row=2, column=1, columnspan=4, sticky="ew", padx=(6, 0), pady=3)

        ttk.Label(options, text="7-Zip 路径（RAR/7z 可选）：").grid(row=3, column=0, sticky="w", pady=3)
        self.seven_entry = ttk.Entry(options, textvariable=self.seven_var)
        self.seven_entry.grid(row=3, column=1, columnspan=3, sticky="ew", padx=(6, 6), pady=3)
        self.browse_seven_btn = ttk.Button(options, text="浏览...", command=self._browse_7z)
        self.browse_seven_btn.grid(row=3, column=4, sticky="e")

        actions = ttk.Frame(main)
        actions.pack(fill="x", pady=(10, 4))
        self.start_button = ttk.Button(actions, text="开始", command=self._start)
        self.start_button.pack(side="left")
        self.stop_button = ttk.Button(actions, text="停止", command=self._stop, state="disabled")
        self.stop_button.pack(side="left", padx=(8, 0))
        self.progress = ttk.Progressbar(actions, mode="determinate", maximum=100)
        self.progress.pack(side="left", fill="x", expand=True, padx=(14, 10))
        self.clear_button = ttk.Button(actions, text="清空日志", command=self._clear_log)
        self.clear_button.pack(side="right")

        log_frame = ttk.LabelFrame(main, text="日志（运行结束后窗口保持打开，可再次开始）", padding=6)
        log_frame.pack(fill="both", expand=True, pady=(6, 0))
        self.log_text = tk.Text(
            log_frame,
            wrap="word",
            height=16,
            state="disabled",
            font=("Consolas", 9),
            background="#fbfbfb",
            relief="solid",
            borderwidth=1,
        )
        scroll = ttk.Scrollbar(log_frame, orient="vertical", command=self.log_text.yview)
        self.log_text.configure(yscrollcommand=scroll.set)
        scroll.pack(side="right", fill="y")
        self.log_text.pack(side="left", fill="both", expand=True)
        for tag, color in (
            ("info", "#1a5fb4"),
            ("success", "#0a7a35"),
            ("warning", "#b35c00"),
            ("error", "#b00020"),
        ):
            self.log_text.tag_configure(tag, foreground=color)

        status_bar = ttk.Frame(main)
        status_bar.pack(fill="x", pady=(6, 0))
        ttk.Label(status_bar, textvariable=self.status_var, anchor="w").pack(
            side="left", fill="x", expand=True
        )

        self.inputs = [
            self.archive_entry,
            self.browse_archive_btn,
            self.wordlist_entry,
            self.browse_wordlist_btn,
            self.common_check,
            self.brute_check,
            self.jobs_spin,
            self.seven_entry,
            self.browse_seven_btn,
        ]

    def _center_window(self):
        self.root.update_idletasks()
        screen_w = self.root.winfo_screenwidth()
        screen_h = self.root.winfo_screenheight()
        width = min(900, max(720, screen_w - 60))
        height = min(700, max(480, screen_h - 100))
        x = max(0, (screen_w - width) // 2)
        y = max(0, (screen_h - height) // 2 - 10)
        self.root.geometry(f"{width}x{height}+{x}+{y}")

    # -------------------------------------------------------------- widgets
    def _browse_archive(self):
        path = filedialog.askopenfilename(
            title="选择压缩包",
            filetypes=[("压缩包", ("*.zip", "*.rar", "*.7z")), ("所有文件", "*.*")],
        )
        if path:
            self.archive_var.set(path)

    def _browse_wordlist(self):
        path = filedialog.askopenfilename(
            title="选择密码字典",
            filetypes=[("文本文件", ("*.txt", "*.dic", "*.lst")), ("所有文件", "*.*")],
        )
        if path:
            self.wordlist_var.set(path)

    def _browse_7z(self):
        path = filedialog.askopenfilename(
            title="选择 7z.exe",
            filetypes=[("7z.exe", "7z.exe"), ("可执行文件", "*.exe"), ("所有文件", "*.*")],
        )
        if path:
            self.seven_var.set(path)

    def _selected_charset(self):
        display = self.charset_var.get()
        for label, value in CHARSET_OPTIONS:
            if label == display:
                return value
        return "digits"

    def _toggle_brute(self):
        active = self.brute_var.get() and not self.running
        self.charset_combo.configure(state="readonly" if active else "disabled")
        self.min_spin.configure(state="normal" if active else "disabled")
        self.max_spin.configure(state="normal" if active else "disabled")
        custom_active = active and self._selected_charset() == "custom"
        self.custom_entry.configure(state="normal" if custom_active else "disabled")

    def _set_busy(self, busy):
        state = "disabled" if busy else "normal"
        for widget in self.inputs:
            widget.configure(state=state)
        self.start_button.configure(state=state)
        self.stop_button.configure(state="normal" if busy else "disabled")
        self._toggle_brute()

    # ------------------------------------------------------------- log utils
    def _append_log(self, text, tag=None):
        self.log_text.configure(state="normal")
        if tag:
            self.log_text.insert("end", text + "\n", tag)
        else:
            self.log_text.insert("end", text + "\n")
        self.log_text.see("end")
        self.log_text.configure(state="disabled")

    def _clear_log(self):
        self.log_text.configure(state="normal")
        self.log_text.delete("1.0", "end")
        self.log_text.configure(state="disabled")

    # ------------------------------------------------------------- validation
    def _collect_options(self):
        archive = self.archive_var.get().strip().strip('"').strip("'")
        if not archive or not os.path.isfile(archive):
            messagebox.showerror(APP_TITLE, "请选择有效的压缩包文件。")
            return None

        wordlist = self.wordlist_var.get().strip().strip('"').strip("'")
        if wordlist and not os.path.isfile(wordlist):
            messagebox.showerror(APP_TITLE, "字典文件不存在。")
            return None

        try:
            jobs = int(self.jobs_var.get())
            min_len = int(self.min_var.get())
            max_len = int(self.max_var.get())
        except ValueError:
            messagebox.showerror(APP_TITLE, "并行进程和长度必须是整数。")
            return None

        if not 1 <= jobs <= 64:
            messagebox.showerror(APP_TITLE, "并行进程需在 1-64 之间。")
            return None
        if not 1 <= min_len <= max_len <= 12:
            messagebox.showerror(APP_TITLE, "长度范围需满足 1 ≤ 最小长度 ≤ 最大长度 ≤ 12。")
            return None

        brute = self.brute_var.get()
        selected = self._selected_charset()
        charset = ""
        if brute:
            if selected == "custom":
                charset = "".join(dict.fromkeys(self.custom_var.get().strip()))
                if not charset:
                    messagebox.showerror(APP_TITLE, "自定义字符集不能为空。")
                    return None
            else:
                charset = CHARSET_SIZES[selected]

        if not self.common_var.get() and not wordlist and not brute:
            messagebox.showerror(APP_TITLE, "至少启用一种方式：内置密码、字典或暴力枚举。")
            return None

        if brute:
            total = sum(len(charset) ** length for length in range(min_len, max_len + 1))
            if total > 2_000_000:
                if not messagebox.askyesno(
                    APP_TITLE,
                    f"暴力枚举共有 {total:,} 个组合，可能耗时较长。\n是否继续？",
                ):
                    return None

        options = []
        if wordlist:
            options.extend(["-w", wordlist])
        if not self.common_var.get():
            options.append("--no-common")
        if brute:
            if selected == "custom":
                options.extend(["--chars", charset, "--min", str(min_len), "--max", str(max_len)])
            else:
                options.extend(["--brute", selected, "--min", str(min_len), "--max", str(max_len)])
            options.append("-y")
        options.extend(["-j", str(jobs)])

        seven = self.seven_var.get().strip().strip('"').strip("'")
        if seven:
            if not os.path.isfile(seven):
                messagebox.showerror(APP_TITLE, "7-Zip 路径不存在。")
                return None
            options.extend(["--sevenzip", seven])

        return archive, options

    # ----------------------------------------------------------------- run
    def _start(self):
        if self.running:
            return
        collected = self._collect_options()
        if not collected:
            return
        archive, options = collected
        cmd = _engine_command(archive, options)

        self._clear_log()
        self._append_log("===== 开始运行 =====", "info")
        self.running = True
        self.stop_requested = False
        self._set_busy(True)
        self.progress.configure(value=0)
        self.status_var.set("正在启动引擎...")

        env = os.environ.copy()
        env["PYTHONUNBUFFERED"] = "1"
        try:
            self.proc = subprocess.Popen(
                cmd,
                stdout=subprocess.PIPE,
                stderr=subprocess.STDOUT,
                stdin=subprocess.DEVNULL,
                creationflags=CREATE_NO_WINDOW,
                env=env,
            )
        except OSError as exc:
            self.running = False
            self._set_busy(False)
            self.status_var.set("启动失败")
            messagebox.showerror(APP_TITLE, f"启动引擎失败：{exc}")
            return

        self.reader = threading.Thread(target=self._read_output, args=(self.proc,), daemon=True)
        self.reader.start()

    def _read_output(self, proc):
        decoder = codecs.getincrementaldecoder("utf-8")("replace")
        pending = ""
        assert proc.stdout is not None
        while True:
            try:
                chunk = os.read(proc.stdout.fileno(), 4096)
            except (OSError, ValueError):
                break
            if not chunk:
                break
            pending += decoder.decode(chunk)
            parts = re.split(r"[\r\n]", pending)
            pending = parts.pop()
            for line in parts:
                line = line.strip()
                if line:
                    self.queue.put(("line", line))
        tail = decoder.decode(b"", True) + pending
        if tail.strip():
            self.queue.put(("line", tail.strip()))
        try:
            code = proc.wait()
        except Exception:
            code = -1
        self.queue.put(("done", code))

    def _poll_queue(self):
        if self.closing:
            return
        try:
            while True:
                kind, payload = self.queue.get_nowait()
                if kind == "line":
                    self._handle_line(payload)
                else:
                    self._on_done(payload)
        except queue.Empty:
            pass
        if not self.closing:
            self.root.after(100, self._poll_queue)

    def _handle_line(self, line):
        match = PROGRESS_RE.match(line)
        if match:
            label, done, total, percent = match.groups()
            try:
                self.progress.configure(value=min(100.0, float(percent)))
            except ValueError:
                pass
            self.status_var.set(f"{label}：{done}/{total}（{percent}%）")
            return

        tag = None
        if line.startswith("[+]"):
            tag = "success"
        elif line.startswith("[-]"):
            tag = "warning"
        elif line.startswith("[!]"):
            tag = "error"
        elif line.startswith(("[*]", "[i]")):
            tag = "info"
        self._append_log(line, tag)
        if line.startswith("[+]"):
            self.status_var.set("已找到密码")

    def _on_done(self, code):
        self.running = False
        self.proc = None
        self._set_busy(False)
        stopped = self.stop_requested
        self.stop_requested = False

        if stopped or code == 130:
            self.status_var.set("已停止")
            self._append_log("===== 已停止，窗口保持打开 =====", "warning")
        elif code == 0:
            self.progress.configure(value=100)
            self.status_var.set("已完成：找到密码")
            self._append_log("===== 完成，窗口保持打开，可再次开始 =====", "success")
        elif code == 1:
            self.status_var.set("已结束：未找到密码或无需破解")
            self._append_log("===== 结束，窗口保持打开，可更换字典后重试 =====", "warning")
        else:
            self.status_var.set(f"运行失败（退出码 {code}）")
            self._append_log(f"===== 运行失败（退出码 {code}），窗口保持打开 =====", "error")

    def _stop(self):
        if not self.running or self.proc is None:
            return
        self.stop_requested = True
        self.stop_button.configure(state="disabled")
        self.status_var.set("正在停止...")
        if os.name == "nt":
            try:
                subprocess.run(
                    ["taskkill", "/F", "/T", "/PID", str(self.proc.pid)],
                    stdout=subprocess.DEVNULL,
                    stderr=subprocess.DEVNULL,
                    creationflags=CREATE_NO_WINDOW,
                )
            except OSError:
                try:
                    self.proc.kill()
                except OSError:
                    pass
        else:
            try:
                self.proc.kill()
            except OSError:
                pass

    def _on_close(self):
        if self.running:
            if not messagebox.askyesno(APP_TITLE, "正在运行，是否停止并退出？"):
                return
            self._stop()
        self.closing = True
        self.root.destroy()


def main():
    if len(sys.argv) > 1 and sys.argv[1] == "--engine":
        del sys.argv[1]
        import archive_password_finder as engine
        return engine.main(sys.argv[1:])

    root = tk.Tk()
    app = App(root)
    if len(sys.argv) > 1 and not sys.argv[1].startswith("-"):
        app.archive_var.set(sys.argv[1].strip('"').strip("'"))
    root.mainloop()
    return 0


if __name__ == "__main__":
    import multiprocessing as mp

    mp.freeze_support()
    raise SystemExit(main())
