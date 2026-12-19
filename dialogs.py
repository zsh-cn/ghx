from __future__ import annotations
import contextlib
import os
import subprocess
import threading
import tkinter as tk
from tkinter import messagebox, ttk
import config
import logfile
import settings as settings_mod
import syscfg
from certs import CertService
def _restore_parent(app) -> None:
    if app._tray_hidden:
        app._restore_window()
def open_projects(app) -> None:
    _restore_parent(app)
    projects = app.projects
    dialog = app._dialog("加速项目", 720, 480)
    body = ttk.Frame(dialog, padding=(14, 12))
    body.pack(fill="both", expand=True)
    ttk.Label(
        body,
        text="这里决定加速哪些域名。改动会写进 projects.json，下次启动加速时生效。",
        foreground=app._palette["muted"],
        wraplength=660,
    ).pack(anchor="w")
    area = ttk.Frame(body)
    area.pack(fill="both", expand=True, pady=(8, 0))
    columns = ("name", "port", "policy", "state")
    table = ttk.Treeview(area, columns=columns, show="headings", height=14)
    headings = {
        "name": "分组 / 域名",
        "port": "端口",
        "policy": "连接策略",
        "state": "状态",
    }
    widths = {"name": 300, "port": 60, "policy": 210, "state": 80}
    for column in columns:
        table.heading(column, text=headings[column])
        table.column(column, width=widths[column], anchor="w")
    scrollbar = ttk.Scrollbar(area, orient="vertical", command=table.yview)
    scrollbar.pack(side="right", fill="y")
    table.pack(side="left", fill="both", expand=True)
    table.configure(yscrollcommand=scrollbar.set)
    footer = ttk.Frame(body)
    footer.pack(fill="x", pady=(10, 0))
    hint = ttk.Label(footer, text="", foreground=app._palette["muted"])
    hint.pack(side="left")
    def policy_text(item) -> str:
        parts: list[str] = []
        sni = item.sni
        if sni is False:
            parts.append("不带 SNI")
        elif isinstance(sni, str) and sni not in ("@domain", ""):
            parts.append(f"SNI {sni}")
        if item.ignore_cert:
            parts.append("放行证书不符")
        if item.forward:
            parts.append(f"转发 {item.forward}")
        if item.ip:
            parts.append(f"固定 {item.ip}")
        return "，".join(parts) or "默认"
    def render() -> None:
        selected = table.selection()
        for node in table.get_children():
            table.delete(node)
        for group in projects.groups:
            enabled = len(group.enabled_items())
            parent = table.insert(
                "",
                "end",
                iid=f"g:{group.name}",
                open=True,
                values=(
                    group.name,
                    "",
                    f"{enabled}/{len(group.items)} 项启用",
                    "",
                ),
            )
            for item in group.items:
                table.insert(
                    parent,
                    "end",
                    iid=f"i:{item.name}",
                    values=(
                        item.name,
                        item.port,
                        policy_text(item),
                        "启用" if item.enabled else "停用",
                    ),
                )
        for node in selected:
            if table.exists(node):
                table.selection_add(node)
        stats = projects.stats()
        hint.configure(
            text=(
                f"{stats['items']} 个域名项，已启用 {stats['enabled']} 项，"
                f"写入 hosts 的域名 {stats['hosts']} 个"
            )
        )
    def target_item():
        selection = table.selection()
        if not selection:
            return None
        node = selection[0]
        if not node.startswith("i:"):
            return None
        return projects.find(node[2:])
    def toggle(enabled: bool | None = None) -> None:
        item = target_item()
        if item is None:
            return
        projects.set_enabled(item.name, (not item.enabled) if enabled is None else enabled)
        render()
    table.bind("<Double-1>", lambda _event: toggle())
    table.bind("<space>", lambda _event: toggle())
    buttons = ttk.Frame(footer)
    buttons.pack(side="right")
    ttk.Button(buttons, text="全部启用", command=lambda: (projects.set_all_enabled(True), render())).pack(
        side="left", padx=(0, 6)
    )
    ttk.Button(buttons, text="全部停用", command=lambda: (projects.set_all_enabled(False), render())).pack(
        side="left", padx=(0, 6)
    )
    ttk.Button(buttons, text="启用/停用", command=lambda: toggle()).pack(
        side="left", padx=(0, 6)
    )
    ttk.Button(buttons, text="关闭", command=dialog.destroy).pack(side="left")
    render()
    app._place_dialog(dialog, 720, 480)
def open_tools(app) -> None:
    _restore_parent(app)
    dialog = app._dialog("证书与 Hosts 工具", 460, 400)
    body = ttk.Frame(dialog, padding=(16, 14))
    body.pack(fill="both", expand=True)
    ttk.Label(
        body,
        text="证书安装/移除只针对本工具自己签发的根证书（CN=GHX），不影响系统里其它证书。",
        foreground=app._palette["muted"],
        wraplength=400,
        justify="left",
    ).pack(anchor="w")
    grid = ttk.Frame(body)
    grid.pack(fill="both", expand=True, pady=(12, 0))
    hint_var = tk.StringVar(value="")
    hint = ttk.Label(
        body, textvariable=hint_var, foreground=app._palette["muted"], wraplength=400
    )
    hint.pack(anchor="w", pady=(10, 0))
    def new_certs() -> CertService:
        return CertService(app.projects.domain_set())
    def run_task(title: str, fn, finish_message) -> None:
        hint_var.set(f"{title}…")
        def worker() -> None:
            error = ""
            ok = False
            try:
                ok = bool(fn())
            except Exception as exc:
                error = str(exc)
            dialog.after(
                0, lambda: finish_task(ok, error, title, finish_message)
            )
        def finish_task(ok: bool, error: str, title: str, message) -> None:
            if callable(message):
                text = message(ok)
            else:
                text = message if ok else f"{title}失败"
            if error:
                text = f"{text}（{error}）"
            hint_var.set(text)
            logfile.info(f"{title}：{'完成' if ok else '失败'} {error}", category="Tools")
        threading.Thread(target=worker, daemon=True, name="ghx-tools").start()
    def install_cert() -> None:
        def job() -> bool:
            certs = new_certs()
            certs.ensure_ca()
            return certs.install_trust()
        run_task(
            "安装证书",
            job,
            lambda ok: (
                "证书已安装到受信任的根证书颁发机构。"
                if ok
                else "安装失败：certutil 不可用或被系统策略拦下"
            ),
        )
    def remove_cert() -> None:
        if not messagebox.askyesno(
            "移除证书",
            "移除后，hosts / DNS 拦截模式下浏览器访问 GitHub 会报证书警告。\n继续移除？",
            parent=dialog,
        ):
            return
        def job() -> bool:
            return new_certs().remove_trust()
        run_task(
            "移除证书",
            job,
            lambda ok: (
                "证书已从受信任根移除。"
                if ok
                else "没找到要移除的证书（可能本来就未安装）"
            ),
        )
    def view_cert() -> None:
        if not config.CA_CERT_FILE.is_file():
            hint_var.set("证书尚未生成：启动一次加速就会自动签发并安装。")
            return
        try:
            os.startfile(str(config.CA_CERT_FILE))
            hint_var.set("已用系统证书查看器打开 ghx.crt。")
        except OSError as exc:
            hint_var.set(f"打不开证书文件：{exc}")
    def open_cert_folder() -> None:
        config.CA_DIR.mkdir(parents=True, exist_ok=True)
        os.startfile(str(config.CA_DIR))
    def edit_hosts() -> None:
        if not syscfg.supported() or not syscfg.HOSTS_PATH.is_file():
            hint_var.set("找不到 hosts 文件，此功能只在 Windows 上可用。")
            return
        with contextlib.suppress(OSError):
            subprocess.Popen(
                ["notepad.exe", str(syscfg.HOSTS_PATH)],
                creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0),
            )
            hint_var.set(
                "已在记事本打开 hosts；由本工具写入的记录在「# ghx」标记块里。"
            )
    def reset_hosts() -> None:
        if not messagebox.askyesno(
            "重置 Hosts 文件",
            "会移除本工具写入的全部 hosts 记录并刷新 DNS 缓存，其余内容原样保留。\n继续？",
            parent=dialog,
        ):
            return
        def job() -> bool:
            ok = syscfg.restore_hosts()
            syscfg.flush_dns()
            syscfg.notify_change()
            return ok
        run_task(
            "重置 Hosts",
            job,
            lambda ok: (
                "hosts 已恢复原样，DNS 缓存已刷新。"
                if ok
                else "hosts 里没有本工具的记录，或没有写入权限"
            ),
        )
    def open_hosts_folder() -> None:
        if not syscfg.supported():
            hint_var.set("此功能只在 Windows 上可用。")
            return
        os.startfile(str(syscfg.HOSTS_PATH.parent))
    def open_log_folder() -> None:
        os.startfile(str(config.HOME_DIR))
    entries = (
        ("安装证书", install_cert),
        ("移除证书", remove_cert),
        ("查看证书信息", view_cert),
        ("打开证书文件夹", open_cert_folder),
        ("编辑 Hosts 文件", edit_hosts),
        ("重置 Hosts 文件", reset_hosts),
        ("打开 Hosts 文件夹", open_hosts_folder),
        ("打开日志文件夹", open_log_folder),
    )
    for index, (text, command) in enumerate(entries):
        ttk.Button(grid, text=text, width=16, command=command).grid(
            row=index // 2, column=(index % 2) * 2, sticky="we",
            padx=(0, 10), pady=(0, 10),
        )
    grid.columnconfigure(0, weight=1)
    grid.columnconfigure(2, weight=1)
    app._place_dialog(dialog, 460, 0)
def open_settings(app) -> None:
    _restore_parent(app)
    dialog = app._dialog("加速设置", 560, 660)
    outer = ttk.Frame(dialog, padding=16)
    outer.pack(fill="both", expand=True)
    buttons = ttk.Frame(outer)
    buttons.pack(side="bottom", fill="x", pady=(12, 0))
    wrap = ttk.Frame(outer)
    wrap.pack(side="top", fill="both", expand=True)
    wrap.columnconfigure(0, weight=1)
    wrap.rowconfigure(0, weight=1)
    canvas = tk.Canvas(wrap, highlightthickness=0, bg=app._palette["bg"])
    scroll = ttk.Scrollbar(wrap, orient="vertical", command=canvas.yview)
    canvas.configure(yscrollcommand=scroll.set)
    canvas.grid(row=0, column=0, sticky="nsew")
    scroll.grid(row=0, column=1, sticky="ns")
    body = ttk.Frame(canvas)
    window = canvas.create_window((0, 0), window=body, anchor="nw")
    def _sync_scroll(_event=None) -> None:
        width = max(1, canvas.winfo_width())
        canvas.itemconfigure(window, width=width)
        canvas.configure(scrollregion=canvas.bbox("all"))
        if canvas.yview() == (0.0, 1.0):
            with contextlib.suppress(tk.TclError):
                scroll.grid_remove()
        else:
            with contextlib.suppress(tk.TclError):
                scroll.grid()
    body.bind("<Configure>", _sync_scroll)
    canvas.bind("<Configure>", _sync_scroll)
    def _on_wheel(event) -> None:
        canvas.yview_scroll(-1 if event.delta > 0 else 1, "units")
    canvas.bind_all("<MouseWheel>", _on_wheel)
    def _on_destroy(event) -> None:
        if event.widget is dialog:
            with contextlib.suppress(tk.TclError):
                canvas.unbind_all("<MouseWheel>")
    dialog.bind("<Destroy>", _on_destroy)
    mode_labels = [label for _value, label in settings_mod.MODE_CHOICES]
    label_to_mode = {label: value for value, label in settings_mod.MODE_CHOICES}
    mode_var = tk.StringVar(
        value=settings_mod.MODE_LABELS.get(app.settings.mode, mode_labels[0])
    )
    dns_text = tk.Text(
        body, height=5, width=46, wrap="none",
        bg=app._palette["field"], fg=app._palette["fg"],
        insertbackground=app._palette["fg"],
        highlightbackground=app._palette["border"], relief="solid", borderwidth=1,
    )
    dns_text.insert("1.0", "\n".join(app.settings.dns_servers))
    values = {
        "connect_timeout": tk.StringVar(value=f"{app.settings.connect_timeout:g}"),
        "speed_timeout": tk.StringVar(value=f"{app.settings.speed_timeout:g}"),
        "max_candidates": tk.StringVar(value=str(app.settings.max_candidates)),
        "measure_concurrency": tk.StringVar(value=str(app.settings.measure_concurrency)),
        "refresh_interval": tk.StringVar(value=f"{app.settings.refresh_interval:g}"),
        "retry_attempts": tk.StringVar(value=str(app.settings.retry_attempts)),
        "retry_budget": tk.StringVar(value=f"{app.settings.retry_budget:g}"),
        "buffer_response_kb": tk.StringVar(value=str(app.settings.buffer_response_kb)),
        "failure_cooldown": tk.StringVar(value=f"{app.settings.failure_cooldown:g}"),
        "socket_buffer_kb": tk.StringVar(value=str(app.settings.socket_buffer_kb)),
        "response_timeout": tk.StringVar(value=f"{app.settings.response_timeout:g}"),
        "pool_max_requests": tk.StringVar(value=str(app.settings.pool_max_requests)),
        "pool_max_age": tk.StringVar(value=f"{app.settings.pool_max_age:g}"),
        "proxy_port": tk.StringVar(value=str(app.settings.proxy_port)),
    }
    listen_var = tk.StringVar(
        value="0.0.0.0（局域网共享）" if app.settings.proxy_host == "0.0.0.0" else "127.0.0.1（仅本机）"
    )
    hedge_var = tk.BooleanVar(value=app.settings.hedge)
    hedge_resp_var = tk.BooleanVar(value=app.settings.hedge_response)
    retry_non_idem_var = tk.BooleanVar(value=app.settings.retry_non_idempotent)
    fallback_var = tk.BooleanVar(value=app.settings.dns_fallback)
    dns_check_var = tk.BooleanVar(value=app.settings.dns_check)
    pool_var = tk.BooleanVar(value=app.settings.pool)
    ssh_var = tk.BooleanVar(value=app.settings.ssh_fallback)
    tls_var = tk.BooleanVar(value=app.settings.tls_probe)
    ipv6_var = tk.StringVar(
        value=settings_mod.IPV6_LABELS.get(app.settings.ipv6, "自动（解析到 IPv6 就参与优选）")
    )
    proxy_var = tk.StringVar(value=app.settings.upstream_proxy)
    log_var = tk.StringVar(value=app.settings.log_level)
    row = 0
    ttk.Label(body, text="加速模式").grid(
        row=row, column=0, sticky="w", pady=(8, 2), padx=(0, 12)
    )
    ttk.Combobox(
        body, textvariable=mode_var, values=mode_labels, state="readonly", width=30
    ).grid(row=row, column=1, columnspan=5, sticky="w", pady=(8, 2))
    row += 1
    ttk.Label(body, text="DNS 服务器").grid(
        row=row, column=0, sticky="nw", pady=(8, 2), padx=(0, 12)
    )
    dns_text.grid(row=row, column=1, columnspan=5, sticky="we", pady=(8, 2))
    row += 1
    ttk.Label(
        body, text="每行一个：DoH 地址（https://…）、明文 DNS（如 223.5.5.5）或 system",
        foreground=app._palette["muted"], wraplength=420,
    ).grid(row=row, column=1, columnspan=5, sticky="w")
    row += 1
    ttk.Label(body, text="代理监听地址").grid(
        row=row, column=0, sticky="w", pady=(8, 2), padx=(0, 12)
    )
    ttk.Combobox(
        body, textvariable=listen_var,
        values=["127.0.0.1（仅本机）", "0.0.0.0（局域网共享）"],
        state="readonly", width=26,
    ).grid(row=row, column=1, columnspan=5, sticky="w", pady=(8, 2))
    row += 1
    ttk.Label(
        body,
        text="只影响正向代理端口；选局域网共享会允许其它设备把本机当代理，PAC 仍指向 127.0.0.1，仅供本机使用。",
        foreground=app._palette["muted"], wraplength=420,
    ).grid(row=row, column=1, columnspan=5, sticky="w")
    row += 1
    ttk.Label(body, text="代理端口").grid(
        row=row, column=0, sticky="w", pady=(8, 2), padx=(0, 12)
    )
    ttk.Entry(body, textvariable=values["proxy_port"], width=10).grid(
        row=row, column=1, sticky="w", pady=(8, 2)
    )
    ttk.Label(
        body, text="0 = 自动", foreground=app._palette["muted"]
    ).grid(row=row, column=2, columnspan=4, sticky="w", padx=(6, 0), pady=(8, 2))
    row += 1
    numbers = (
        ("connect_timeout", "连接超时", "秒"),
        ("speed_timeout", "测速超时", "秒"),
        ("max_candidates", "候选地址上限", "个"),
        ("measure_concurrency", "测速并发", "路"),
        ("refresh_interval", "自动刷新间隔", "秒"),
        ("retry_attempts", "失败重试次数", "次"),
        ("retry_budget", "重试时间预算（0=不限）", "秒"),
        ("buffer_response_kb", "小响应缓冲上限（0=关闭）", "KB"),
        ("failure_cooldown", "失败冷却", "秒"),
        ("response_timeout", "首字节超时", "秒"),
        ("socket_buffer_kb", "套接字缓冲（0=系统自动）", "KB"),
        ("pool_max_requests", "连接复用上限", "请求"),
        ("pool_max_age", "连接最长存活", "秒"),
    )
    for index, (key, text, unit) in enumerate(numbers):
        line = row + index // 2
        column = (index % 2) * 3
        ttk.Label(body, text=text).grid(
            row=line, column=column, sticky="w", pady=(8, 2), padx=(0, 8)
        )
        ttk.Entry(body, textvariable=values[key], width=10).grid(
            row=line, column=column + 1, sticky="w", pady=(8, 2)
        )
        ttk.Label(
            body, text=unit, foreground=app._palette["muted"]
        ).grid(row=line, column=column + 2, sticky="w", padx=(6, 16), pady=(8, 2))
    row += (len(numbers) + 1) // 2
    ttk.Label(body, text="IPv6").grid(
        row=row, column=0, sticky="w", pady=(8, 2), padx=(0, 12)
    )
    ttk.Combobox(
        body, textvariable=ipv6_var, values=[label for _v, label in settings_mod.IPV6_CHOICES],
        state="readonly", width=30,
    ).grid(row=row, column=1, columnspan=5, sticky="w", pady=(8, 2))
    row += 1
    ttk.Label(body, text="二级代理").grid(
        row=row, column=0, sticky="w", pady=(8, 2), padx=(0, 12)
    )
    ttk.Entry(body, textvariable=proxy_var, width=44).grid(
        row=row, column=1, columnspan=5, sticky="w", pady=(8, 2)
    )
    row += 1
    ttk.Label(
        body,
        text="留空表示直连。填了之后流量先交给它，本工具不再自行解析地址与测速。",
        foreground=app._palette["muted"], wraplength=420,
    ).grid(row=row, column=1, columnspan=5, sticky="w")
    row += 1
    ttk.Label(body, text="日志级别").grid(
        row=row, column=0, sticky="w", pady=(8, 2), padx=(0, 12)
    )
    ttk.Combobox(
        body, textvariable=log_var, values=settings_mod.LOG_CHOICES,
        state="readonly", width=12,
    ).grid(row=row, column=1, columnspan=2, sticky="w", pady=(8, 2))
    row += 1
    ttk.Checkbutton(body, text="双路并发优选（更快绕过坏线路）", variable=hedge_var).grid(
        row=row, column=0, columnspan=6, sticky="w", pady=(10, 2)
    )
    row += 1
    ttk.Checkbutton(body, text="全部 DNS 来源失败时回退系统解析", variable=fallback_var).grid(
        row=row, column=0, columnspan=6, sticky="w", pady=(2, 2)
    )
    row += 1
    ttk.Checkbutton(body, text="启动后检查 DNS 可用性（不阻塞启动）", variable=dns_check_var).grid(
        row=row, column=0, columnspan=6, sticky="w", pady=(2, 2)
    )
    row += 1
    ttk.Checkbutton(body, text="复用上游长连接（省掉重复握手）", variable=pool_var).grid(
        row=row, column=0, columnspan=6, sticky="w", pady=(2, 2)
    )
    row += 1
    ttk.Checkbutton(body, text="SSH 连不上 22 时改走 ssh.github.com:443", variable=ssh_var).grid(
        row=row, column=0, columnspan=6, sticky="w", pady=(2, 2)
    )
    row += 1
    ttk.Checkbutton(body, text="测速时真实握手并核对证书", variable=tls_var).grid(
        row=row, column=0, columnspan=6, sticky="w", pady=(2, 2)
    )
    row += 1
    ttk.Checkbutton(
        body,
        text="响应较慢时双路上游竞速（仅幂等请求，会增加上游流量）",
        variable=hedge_resp_var,
    ).grid(row=row, column=0, columnspan=6, sticky="w", pady=(2, 2))
    row += 1
    ttk.Checkbutton(
        body,
        text="允许重试非幂等请求（POST 等，可能重复提交）",
        variable=retry_non_idem_var,
    ).grid(row=row, column=0, columnspan=6, sticky="w", pady=(2, 2))
    row += 1
    auto_var = tk.BooleanVar(value=app.settings.auto_accelerate)
    ttk.Checkbutton(
        body, text="启动程序时自动开始加速", variable=auto_var
    ).grid(row=row, column=0, columnspan=6, sticky="w", pady=(2, 2))
    row += 1
    http_upgrade_var = tk.BooleanVar(value=app.settings.http_to_https)
    ttk.Checkbutton(
        body,
        text="明文 HTTP 强制走 HTTPS 上游（需本机接住 80 端口）",
        variable=http_upgrade_var,
    ).grid(row=row, column=0, columnspan=6, sticky="w", pady=(2, 2))
    row += 1
    def read_float(key: str, name: str, low: float, high: float) -> float:
        text = values[key].get().strip()
        try:
            number = float(text)
        except ValueError as exc:
            raise ValueError(f"{name}需要填写数字") from exc
        if not low <= number <= high:
            raise ValueError(f"{name}需要在 {low:g} 到 {high:g} 之间")
        return number
    def read_int(key: str, name: str, low: int, high: int) -> int:
        text = values[key].get().strip()
        try:
            number = int(text)
        except ValueError as exc:
            raise ValueError(f"{name}需要填写整数") from exc
        if not low <= number <= high:
            raise ValueError(f"{name}需要在 {low} 到 {high} 之间")
        return number
    def save() -> None:
        try:
            servers = [
                line.strip()
                for line in dns_text.get("1.0", "end").splitlines()
                if line.strip()
            ]
            payload = {
                "mode": label_to_mode.get(mode_var.get(), settings_mod.MODE_AUTO),
                "dns_servers": servers,
                "dns_fallback": fallback_var.get(),
                "dns_check": dns_check_var.get(),
                "max_candidates": read_int("max_candidates", "候选地址上限", 2, 16),
                "measure_concurrency": read_int("measure_concurrency", "测速并发", 1, 16),
                "connect_timeout": read_float("connect_timeout", "连接超时", 2, 30),
                "speed_timeout": read_float("speed_timeout", "测速超时", 1, 15),
                "refresh_interval": read_float("refresh_interval", "自动刷新间隔", 10, 600),
                "retry_attempts": read_int("retry_attempts", "失败重试次数", 1, 5),
                "retry_non_idempotent": retry_non_idem_var.get(),
                "retry_budget": read_float("retry_budget", "重试时间预算", 0, 120),
                "hedge_response": hedge_resp_var.get(),
                "buffer_response_kb": read_int(
                    "buffer_response_kb", "小响应缓冲上限", 0, 1024
                ),
                "hedge": hedge_var.get(),
                "failure_cooldown": read_float("failure_cooldown", "失败冷却", 5, 300),
                "response_timeout": read_float("response_timeout", "首字节超时", 3, 120),
                "socket_buffer_kb": read_int("socket_buffer_kb", "套接字缓冲", 0, 1024),
                "pool": pool_var.get(),
                "ssh_fallback": ssh_var.get(),
                "tls_probe": tls_var.get(),
                "ipv6": next(
                    (value for value, label in settings_mod.IPV6_CHOICES if label == ipv6_var.get()),
                    "auto",
                ),
                "upstream_proxy": proxy_var.get().strip(),
                "pool_max_requests": read_int("pool_max_requests", "连接复用上限", 0, 10000),
                "pool_max_age": read_float("pool_max_age", "连接最长存活", 10, 3600),
                "auto_accelerate": auto_var.get(),
                "proxy_host": "0.0.0.0" if listen_var.get().startswith("0.0.0.0") else "127.0.0.1",
                "proxy_port": read_int("proxy_port", "代理端口", 0, 65535),
                "http_to_https": http_upgrade_var.get(),
                "log_level": log_var.get(),
                "tray_hint_shown": app.settings.tray_hint_shown,
            }
        except ValueError as exc:
            messagebox.showwarning("设置有误", str(exc), parent=dialog)
            return
        old_mode = app.settings.mode
        candidate = settings_mod.from_mapping(payload)
        if not settings_mod.save(candidate):
            messagebox.showwarning(
                "保存失败", "写不进 settings.json，请检查程序目录权限。", parent=dialog
            )
            return
        old = app.settings
        app.settings = candidate
        dialog.destroy()
        app._save_settings()
        logfile.info("加速设置已保存", category="Settings")
        app._after_mode_change(old_mode)
        if old.proxy_host != candidate.proxy_host or old.proxy_port != candidate.proxy_port:
            app._show_notice(
                "info", "加速设置已保存", "代理监听地址与端口在下次启动加速时生效。"
            )
        elif old_mode == app.settings.mode:
            app._show_notice("info", "加速设置已保存", "多数选项即时生效。")
    ttk.Button(buttons, text="保存", command=save).pack(side="right")
    ttk.Button(buttons, text="取消", command=dialog.destroy).pack(
        side="right", padx=(8, 0)
    )
    dialog.update_idletasks()
    canvas.configure(height=min(body.winfo_reqheight(), int(420 * app._ui_scale)))
    _sync_scroll()
    app._place_dialog(
        dialog, 600, 480, max_height=dialog.winfo_screenheight() - 160
    )
def open_status(app) -> None:
    _restore_parent(app)
    dialog = app._dialog("运行状态", 660, 380)
    body = ttk.Frame(dialog, padding=(14, 12))
    body.pack(fill="both", expand=True)
    columns = ("host", "best", "port", "family", "latency", "candidates", "state")
    area = ttk.Frame(body)
    area.pack(fill="both", expand=True)
    table = ttk.Treeview(area, columns=columns, show="headings", height=10)
    headings = {
        "host": "域名",
        "best": "当前线路",
        "port": "端口",
        "family": "协议",
        "latency": "时延",
        "candidates": "候选",
        "state": "状态",
    }
    widths = {
        "host": 200,
        "best": 128,
        "port": 52,
        "family": 56,
        "latency": 66,
        "candidates": 44,
        "state": 52,
    }
    for column in columns:
        table.heading(column, text=headings[column])
        table.column(column, width=widths[column], anchor="w")
    scrollbar = ttk.Scrollbar(area, orient="vertical", command=table.yview)
    scrollbar.pack(side="right", fill="y")
    table.pack(side="left", fill="both", expand=True)
    table.configure(yscrollcommand=scrollbar.set)
    footer = ttk.Frame(body)
    footer.pack(fill="x", pady=(10, 0))
    hint = ttk.Label(footer, text="", foreground=app._palette["muted"])
    hint.pack(side="left")
    def refresh() -> None:
        for item in table.get_children():
            table.delete(item)
        engine = app.engine
        rows = engine.status_rows() if engine is not None and engine.is_alive() else None
        if rows is None:
            hint.configure(text="加速未运行：启动后这里会列出各域名当前选中的线路。")
            return
        for item in rows:
            table.insert(
                "",
                "end",
                values=(
                    item["host"],
                    item["best"],
                    item.get("port", 443),
                    item.get("family", "IPv4"),
                    item["latency"],
                    item["candidates"],
                    item["state"],
                ),
            )
        hint.configure(text=f"共 {len(rows)} 个域名；时延为最近一次连接实测。")
    ttk.Button(footer, text="刷新", command=refresh).pack(side="right")
    ttk.Button(footer, text="关闭", command=dialog.destroy).pack(
        side="right", padx=(0, 8)
    )
    refresh()
    app._place_dialog(dialog, 660, 380)
