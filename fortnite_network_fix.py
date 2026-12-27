from __future__ import annotations
import json, os, re, socket, ssl, subprocess, threading, time, urllib.request
from datetime import datetime
from concurrent.futures import ThreadPoolExecutor, as_completed
import tkinter as tk
from tkinter import ttk, messagebox, filedialog

APP = "Fortnite Network Fix"
VERSION = "0.2.3"
REGIONS = [
    ("NA-East · Virginia", "ping-va.ds.on.epicgames.com"),
    ("NA-East · Ohio", "ping-oh.ds.on.epicgames.com"),
    ("NA-Central · Iowa", "ping-ia.ds.on.epicgames.com"),
    ("NA-Central · Texas", "ping-tx.ds.on.epicgames.com"),
    ("North America · Mexico", "ping-mx.ds.on.epicgames.com"),
    ("NA-West · Oregon", "ping-or.ds.on.epicgames.com"),
    ("NA-West · N. California", "ping-ncal.ds.on.epicgames.com"),
    ("Europe · UK", "ping-gb.ds.on.epicgames.com"),
    ("Europe · France", "ping-fr.ds.on.epicgames.com"),
    ("Europe · Germany", "ping-de.ds.on.epicgames.com"),
    ("Brazil · São Paulo", "ping-sao.ds.on.epicgames.com"),
    ("Asia · Tokyo", "ping-tok.ds.on.epicgames.com"),
    ("Oceania · Sydney", "ping-syd.ds.on.epicgames.com"),
    ("Middle East · Bahrain", "ping-bah.ds.on.epicgames.com"),
    ("Middle East · Mumbai", "ping-mum.ds.on.epicgames.com"),
    ("Middle East · Israel", "ping-il.ds.on.epicgames.com"),
]
STATUS_URL = "https://status.epicgames.com/api/v2/status.json"
METHODS = [
    ("WireGuard", "VPN tunnel", "Requires an installed client and configured server; benchmark only."),
    ("Cloudflare WARP", "VPN / MASQUE", "Detectable when installed; compare only after manually connecting."),
    ("OpenVPN", "VPN tunnel", "Requires a configured profile; UDP/TCP performance varies."),
    ("IKEv2 / IPsec", "VPN tunnel", "Usually configured in Windows or a VPN client."),
    ("Windows VPN", "VPN tunnel", "Existing Windows VPN connection can be tested."),
    ("Cloudflare DNS / DoH", "Encrypted DNS", "Can help DNS privacy/resolution; does not tunnel game UDP."),
    ("DNS over TLS / QUIC", "Encrypted DNS", "Requires a compatible resolver/client; not a game traffic tunnel."),
    ("SOCKS5 UDP", "Proxy", "Only works when the client and remote proxy support UDP relay."),
    ("Shadowsocks / Xray / sing-box", "Proxy / tunnel", "Requires user-configured client and endpoint."),
    ("Clash / Mihomo", "Proxy manager", "Requires an active profile; system/proxy mode may differ."),
    ("Hysteria2 / TUIC", "UDP tunnel", "Requires a remote server and compatible client."),
    ("ExitLag / WTFast / Mudfish / GearUP", "Game routing", "Third-party services; compare measured in-game results."),
    ("IPv4 / IPv6", "IP transport", "Connectivity and route quality are checked separately."),
    ("MTU / PMTU", "Path diagnostics", "Diagnostic only; no automatic MTU changes."),
    ("QoS / Bufferbloat", "Queue diagnostics", "Needs a dedicated load test; no router changes are made."),
    ("DPI filtering", "Network diagnosis", "The app can identify symptoms, not prove DPI filtering from ping alone."),
]
def fetch_json(url, timeout=7):
    req = urllib.request.Request(url, headers={"User-Agent": f"{APP}/{VERSION}"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.loads(r.read(300000).decode("utf-8", "replace"))

from network_diag import ping_host, tcp_probe


def adapter_info():
    if os.name != "nt":
        return []
    cmd = ["powershell", "-NoProfile", "-Command",
           "Get-NetAdapter -ErrorAction SilentlyContinue | Select-Object Name,InterfaceDescription,Status | ConvertTo-Json -Compress"]
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, timeout=8,
                           creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        data = json.loads(p.stdout or "[]")
        return data if isinstance(data, list) else ([data] if data else [])
    except Exception:
        return []

def process_names():
    if os.name != "nt":
        return []
    try:
        p = subprocess.run(["tasklist", "/FO", "CSV", "/NH"], capture_output=True,
            text=True, timeout=8, creationflags=getattr(subprocess, "CREATE_NO_WINDOW", 0))
        return [line.split(",")[0].strip('"').lower() for line in p.stdout.splitlines() if line]
    except Exception:
        return []

def method_status(adapters, processes):
    text = " ".join(str(a.get("Name", "")) + " " + str(a.get("InterfaceDescription", "")) for a in adapters).lower()
    procs = " ".join(processes)
    checks = [
        ("WireGuard", ("wireguard", "wintun", "wireguard tunnel"), ("wireguard.exe",)),
        ("Cloudflare WARP", ("cloudflare", "warp"), ("warp-svc.exe", "cloudflarewarp.exe")),
        ("OpenVPN", ("tap-windows", "ovpn"), ("openvpn.exe",)),
        ("IKEv2 / IPsec", ("ipsec", "ikev2"), ()),
        ("Windows VPN", ("wan miniport (sstp)", "wan miniport (ikev2)", "wan miniport (l2tp)"), ()),
        ("Clash / Mihomo / sing-box", ("mihomo", "clash", "sing-box", "tun"), ("mihomo.exe", "clash.exe", "sing-box.exe")),
        ("Hysteria2 / TUIC", (), ("hysteria.exe", "tuic.exe")),
        ("Third-party game route", (), ("exitlag.exe", "wtfast.exe", "mudfish.exe", "gearupbooster.exe")),
    ]
    result = []
    for name, adapter_keys, proc_keys in checks:
        found_a = any(k in text for k in adapter_keys)
        found_p = any(k in procs for k in proc_keys)
        result.append((name, "Обнаружен" if found_a or found_p else "Не обнаружен"))
    return result

class App:
    def __init__(self, root):
        self.root = root
        root.title(f"{APP}  v{VERSION}")
        root.geometry("940x690")
        root.minsize(820, 600)
        root.configure(bg="#f4f6f8")
        self.results = []
        self.summary = {}
        self.busy = False
        self._build()
        self.log("Приложение запущено. Начинается автоматическая проверка.")
        self.scan()

    def _build(self):
        style = ttk.Style()
        try: style.theme_use("vista")
        except Exception: pass
        style.configure("Treeview", rowheight=27, font=("Segoe UI", 9))
        style.configure("Treeview.Heading", font=("Segoe UI Semibold", 9))
        head = tk.Frame(self.root, bg="#ffffff", padx=22, pady=18)
        head.pack(fill="x")
        tk.Label(head, text=APP, bg="#fff", fg="#161b22", font=("Segoe UI Semibold", 21)).pack(anchor="w")
        tk.Label(head, text="Диагностика соединения • сравнение регионов • анализ активных сетевых клиентов",
                 bg="#fff", fg="#667085", font=("Segoe UI", 9)).pack(anchor="w", pady=(4, 0))
        bar = tk.Frame(self.root, bg="#f4f6f8", padx=18, pady=12)
        bar.pack(fill="x")
        self.scan_btn = ttk.Button(bar, text="Проверить всё", command=self.scan)
        self.scan_btn.pack(side="left")
        ttk.Button(bar, text="Полная проверка (50 пакетов)", command=self.scan_regions).pack(side="left", padx=8)
        ttk.Button(bar, text="Проверить методы", command=self.scan_methods).pack(side="left")
        ttk.Button(bar, text="Сохранить отчёт", command=self.save_report).pack(side="right")
        self.status = tk.StringVar(value="Ожидание проверки…")
        ttk.Label(self.root, textvariable=self.status, padding=(20, 4)).pack(anchor="w")
        body = ttk.Frame(self.root, padding=(18, 8))
        body.pack(fill="both", expand=True)
        self.tabs = ttk.Notebook(body)
        self.tabs.pack(fill="both", expand=True)
        page = ttk.Frame(self.tabs, padding=12); self.tabs.add(page, text="Обзор и регионы")
        self.tree = ttk.Treeview(page, columns=("dns", "ping", "jitter", "loss", "state"), show="tree headings")
        self.tree.heading("#0", text="Игровой регион / узел")
        for c, title in (("dns","DNS"),("ping","Средний ping"),("jitter","Разброс"),("loss","Потери"),("state","Результат")):
            self.tree.heading(c, text=title)
        self.tree.column("#0", width=225)
        self.tree.column("dns", width=65, anchor="center")
        self.tree.column("ping", width=100, anchor="center")
        self.tree.column("jitter", width=85, anchor="center")
        self.tree.column("loss", width=75, anchor="center")
        self.tree.column("state", width=300)
        self.tree.pack(fill="both", expand=True)
        self.leader = tk.StringVar(value="Лучший регион: ещё не определён")
        ttk.Label(page, textvariable=self.leader, font=("Segoe UI Semibold", 10)).pack(anchor="w", pady=(10, 2))
        note = ttk.Label(page, text="Важно: ICMP ping — ориентир, он не равен задержке игрового UDP-трафика Fortnite.",
                         foreground="#7a4b00", wraplength=830)
        note.pack(anchor="w", pady=(3, 0))
        page2 = ttk.Frame(self.tabs, padding=12); self.tabs.add(page2, text="Методы и клиенты")
        self.methods = ttk.Treeview(page2, columns=("state",), show="tree headings")
        self.methods.heading("#0", text="Метод / технология"); self.methods.heading("state", text="Обнаружение на ПК")
        self.methods.column("#0", width=300); self.methods.column("state", width=220)
        self.methods.pack(fill="both", expand=True)
        tk.Label(page2, text="Список описывает совместимые подходы. Программа не устанавливает VPN, не подбирает чужие серверы и не меняет маршруты автоматически.",
                 bg="#f4f6f8", fg="#667085", wraplength=820, justify="left").pack(anchor="w", pady=10)
        page3 = ttk.Frame(self.tabs, padding=12); self.tabs.add(page3, text="Журнал")
        self.output = tk.Text(page3, wrap="word", height=20, font=("Consolas", 9), bg="#fff", fg="#24292f")
        self.output.pack(fill="both", expand=True)
        self.root.protocol("WM_DELETE_WINDOW", self.root.destroy)

    def log(self, msg):
        line = f"[{datetime.now():%H:%M:%S}] {msg}"
        if hasattr(self, "output"):
            self.output.insert("end", line + "\n"); self.output.see("end")

    def set_busy(self, value, text):
        self.busy = value
        self.root.after(0, lambda: (self.scan_btn.configure(state="disabled" if value else "normal"),
                                    self.status.set(text)))

    def scan(self):
        if self.busy: return
        self.set_busy(True, "Проверка DNS, HTTPS, статуса Epic и игровых регионов…")
        threading.Thread(target=self._scan_all, daemon=True).start()

    def _scan_all(self):
        summary = {}
        try:
            try:
                socket.getaddrinfo("www.epicgames.com", 443)
                summary["dns"] = "OK"
            except OSError as e: summary["dns"] = f"Ошибка: {e}"
            try:
                req = urllib.request.Request("https://www.epicgames.com/", headers={"User-Agent": APP})
                with urllib.request.urlopen(req, timeout=8) as r: summary["https"] = f"HTTP {r.status}"
            except Exception as e: summary["https"] = f"Ошибка: {e}"
            try:
                data = fetch_json(STATUS_URL)
                summary["epic"] = data.get("status", {}).get("description", "Статус получен")
            except Exception as e: summary["epic"] = f"Недоступен: {e}"
            summary["tcp_epic"] = tcp_probe("www.epicgames.com", 443)
            summary["tcp_status"] = tcp_probe("status.epicgames.com", 443)
            self.summary = summary
            self.root.after(0, lambda: self.log(
                f"DNS: {summary['dns']} | HTTPS: {summary['https']} | "
                f"Epic: {summary['epic']} | TCP Epic: {summary['tcp_epic']['note']} | "
                f"TCP Status: {summary['tcp_status']['note']}"
            ))
            self._scan_regions_worker()
            self._scan_methods_worker()
            self.root.after(0, lambda: self.status.set("Проверка завершена. Сравните результаты и проверьте ping в матче."))
        finally:
            self.root.after(0, lambda: self.set_busy(False, self.status.get()))

    def scan_regions(self):
        if self.busy: return
        self.set_busy(True, "Проверка игровых регионов…")
        threading.Thread(target=self._scan_regions_only, daemon=True).start()

    def _scan_regions_only(self):
        try: self._scan_regions_worker(count=50)
        finally: self.root.after(0, lambda: self.set_busy(False, "Полная проверка регионов завершена."))

    def _scan_regions_worker(self, count=10):
        # Run endpoint checks concurrently to avoid long serial waits.
        indexed = list(enumerate(REGIONS))
        results_by_index = {}
        with ThreadPoolExecutor(max_workers=min(16, len(indexed) or 1)) as pool:
            futures = {
                pool.submit(ping_host, host, count, 1000): (index, label, host)
                for index, (label, host) in indexed
            }
            for future in as_completed(futures):
                index, label, host = futures[future]
                try:
                    data = future.result()
                except Exception as exc:
                    data = {
                        "dns_ok": False, "addresses": [], "dns_note": str(exc),
                        "avg": None, "min": None, "max": None, "jitter": None,
                        "loss": None, "sent": count, "received": 0,
                        "note": "Ошибка проверки; потери неизвестны",
                    }
                row = {"label": label, "host": host, **data}
                results_by_index[index] = row

                def add(r=row):
                    dns_text = "OK" if r.get("dns_ok") else "Ошибка"
                    ping_text = f"{r['avg']} ms" if r.get("avg") is not None else "—"
                    jitter_text = f"{r['jitter']} ms" if r.get("jitter") is not None else "—"
                    loss_text = f"{r['loss']:.1f}%" if r.get("loss") is not None else "неизв."
                    vals = (dns_text, ping_text, jitter_text, loss_text, r["note"])
                    for item in self.tree.get_children():
                        if self.tree.item(item, "text") == r["label"]:
                            self.tree.delete(item)
                    self.tree.insert("", "end", text=r["label"], values=vals)
                self.root.after(0, add)

        self.results = [results_by_index[i] for i in sorted(results_by_index)]
        # Unknown loss is never silently converted to 0% or 100%.
        valid = [
            r for r in self.results
            if r.get("dns_ok") and r.get("avg") is not None and r.get("loss") is not None
        ]
        if valid:
            valid.sort(key=lambda r: r["avg"] + (r.get("jitter") or 0) * 0.35 + r["loss"] * 2)
            winner = valid[0]
            msg = (
                f"Предварительный лидер по ICMP: {winner['label']} · "
                f"{winner['avg']} ms · потери {winner['loss']:.1f}%"
            )
            msg += " (сверьте с ping в реальном матче)"
        elif any(r.get("avg") is not None for r in self.results):
            msg = "Ответы есть, но статистика потерь не распознана; рейтинг не строится."
        else:
            msg = (
                "Надёжных ICMP-замеров нет. Проверьте DNS отдельно; отсутствие ICMP-ответа "
                "не доказывает блокировку Fortnite."
            )
        self.root.after(0, lambda: (self.leader.set(msg), self.log(msg)))

    def scan_methods(self):
        if self.busy: return
        self.set_busy(True, "Определение установленных сетевых клиентов…")
        threading.Thread(target=self._scan_methods_only, daemon=True).start()

    def _scan_methods_only(self):
        try: self._scan_methods_worker()
        finally: self.root.after(0, lambda: self.set_busy(False, "Проверка методов завершена."))

    def _scan_methods_worker(self):
        detected = method_status(adapter_info(), process_names())
        def show():
            self.methods.delete(*self.methods.get_children())
            for name, state in detected: self.methods.insert("", "end", text=name, values=(state,))
            self.log("Обнаружение сетевых клиентов завершено.")
        self.root.after(0, show)

    def save_report(self):
        path = filedialog.asksaveasfilename(defaultextension=".txt", initialfile="Fortnite_Network_Report.txt",
            filetypes=[("Text report", "*.txt")])
        if not path: return
        with open(path, "w", encoding="utf-8") as f:
            f.write(f"{APP} v{VERSION}\nДата: {datetime.now().isoformat(timespec='seconds')}\n\n")
            f.write("Общие проверки:\n")
            for key in ("dns", "https", "epic"):
                f.write(f"{key}: {self.summary.get(key, 'не запускалась')}\n")
            for key in ("tcp_epic", "tcp_status"):
                result = self.summary.get(key)
                f.write(f"{key}: {result.get('note') if result else 'не запускалась'}\n")
            f.write("\nРегионы (DNS + ICMP):\n")
            for r in self.results:
                loss = f"{r['loss']:.1f}%" if r.get("loss") is not None else "неизвестно"
                dns = "OK" if r.get("dns_ok") else f"FAIL ({r.get('dns_note', '')})"
                addresses = ", ".join(r.get("addresses", []))
                f.write(
                    f"{r['label']} | {r['host']} | DNS={dns} | IP={addresses} | "
                    f"ping={r.get('avg')} | jitter={r.get('jitter')} | "
                    f"loss={loss} | sent={r.get('sent')} | received={r.get('received')} | "
                    f"{r.get('note')}\n"
                )
            f.write("\nПримечание: ICMP не равен игровому UDP ping. Для игрового ping и packet loss включите Net Debug Stats в Fortnite и проверьте реальные матчи.\n")
        messagebox.showinfo(APP, f"Отчёт сохранён:\n{path}")

if __name__ == "__main__":
    root = tk.Tk()
    App(root)
    root.mainloop()
