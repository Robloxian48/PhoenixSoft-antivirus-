import os, queue, string, subprocess, sys, tempfile, threading, time, tkinter as tk
from tkinter import ttk, filedialog, messagebox, simpledialog
import scanner as s
import protect
import activation

if not activation.activated():
    r = tk.Tk(); r.withdraw()
    messagebox.showerror("PhoenixSoft", "Not activated. Run PhoenixSoft Setup first.")
    sys.exit(1)

HOME = os.path.expanduser("~")
WATCHED = [os.path.join(HOME, d) for d in ("Downloads", "Desktop")]
STARTUP = os.path.join(os.environ.get("APPDATA", HOME), r"Microsoft\Windows\Start Menu\Programs\Startup")
sigs, q, stop = s.load_signatures(), queue.Queue(), threading.Event()
excluded = s.load_json("excluded.json", [])

root = tk.Tk()
root.title("PhoenixSoft Antivirus")
root.geometry("850x520")
status = tk.StringVar(value=f"Ready. {len(sigs)} signatures")
tabs = ttk.Notebook(root); tabs.pack(fill="both", expand=True)
tk.Label(root, textvariable=status, anchor="w").pack(fill="x", padx=8)

def tab(title, buttons, columns):
    frame = ttk.Frame(tabs); tabs.add(frame, text=title)
    bar = ttk.Frame(frame); bar.pack(fill="x", pady=5)
    for i, (text, cmd) in enumerate(buttons):
        ttk.Button(bar, text=text, command=cmd).grid(row=i // 5, column=i % 5, sticky="ew", padx=2, pady=2)
    tree = ttk.Treeview(frame, columns=columns, show="headings")
    for c in columns:
        tree.heading(c, text=c)
    tree.pack(fill="both", expand=True)
    return tree

def log(text):
    q.put(("log", time.strftime("%Y-%m-%d %H:%M:%S"), text))

def inspect(path):
    try:
        threat = s.check(path, sigs)
    except OSError:
        return False
    if threat:
        q.put(("threat", threat, path))
        log(f"{threat}: {path}")
    return True

def scan(targets):
    if busy.is_set():
        return
    busy.set(); stop.clear(); results.delete(*results.get_children())
    def work():
        count = failed = 0
        for target in targets:
            for path in s.files(target, excluded):
                if stop.is_set():
                    break
                failed += not inspect(path)
                count += 1
                if count % 20 == 0:
                    q.put(("status", f"Scanned {count} files..."))
        word = "Stopped" if stop.is_set() else "Finished"
        log(f"{word}: {count} files checked, {failed} unreadable")
        q.put(("status", f"{word}: {count} files, {failed} unreadable"))
        busy.clear()
    threading.Thread(target=work, daemon=True).start()

def quick():
    scan(WATCHED + [STARTUP, tempfile.gettempdir()])

def full():
    scan([d + ":\\" for d in string.ascii_uppercase if os.path.exists(d + ":\\")])

def pick_folder():
    p = filedialog.askdirectory()
    if p: scan([p])

def pick_file():
    p = filedialog.askopenfilename()
    if p: scan([p])

def lock():
    for item in results.selection():
        threat, path = results.item(item, "values")
        try:
            s.quarantine(path, threat); results.delete(item); log(f"Quarantined {path}")
        except OSError as e:
            messagebox.showerror("Failed", str(e))
    refresh()

def refresh():
    vault.delete(*vault.get_children())
    for locked, (path, threat) in s.load_json("index.json", {}).items():
        vault.insert("", "end", iid=locked, values=(threat, path))

def release(restore):
    for item in vault.selection():
        if messagebox.askyesno("Confirm", "Restore this file?" if restore else "Delete permanently?"):
            try:
                s.release(item, restore)
            except OSError as e:
                messagebox.showerror("Failed", str(e))
    refresh()

def update():
    key = s.load_json("key.json", "") or simpledialog.askstring("Update", "MalwareBazaar Auth-Key (free):")
    if not key: return
    status.set("Updating signatures...")
    def work():
        try:
            new = s.update_signatures(key.strip())
            s.save_json("key.json", key.strip())
            sigs.update(s.load_signatures())
            q.put(("status", f"Added {new} signatures. Total {len(sigs)}"))
        except Exception as e:
            q.put(("status", f"Update failed: {e}"))
    threading.Thread(target=work, daemon=True).start()

def watch():
    known = {}
    first = True
    while True:
        if live.is_set():
            for folder in WATCHED:
                for path in s.files(folder, excluded):
                    try:
                        st = os.stat(path)
                    except OSError:
                        continue
                    stamp = (st.st_mtime_ns, st.st_size)
                    if known.get(path) != stamp:
                        if first or inspect(path):
                            known[path] = stamp
            first = False
        else:
            known.clear(); first = True
        time.sleep(5)

def toggle():
    if live.is_set(): live.clear()
    else: live.set()
    status.set("Live watch ON (Downloads, Desktop)" if live.is_set() else "Live watch OFF")

def exclude():
    p = filedialog.askdirectory()
    if p:
        excluded.append(p); s.save_json("excluded.json", excluded); status.set(f"Excluded {p}")

def clear_excluded():
    excluded.clear(); s.save_json("excluded.json", excluded); status.set("Exclusions cleared")

def schedule():
    exe = f'"{sys.executable}"' if getattr(sys, "frozen", False) else f'"{sys.executable}" "{os.path.abspath(__file__)}"'
    r = subprocess.run(["schtasks", "/Create", "/F", "/RL", "HIGHEST", "/SC", "DAILY", "/ST", "13:00",
                        "/TN", "PhoenixSoftScan", "/TR", exe + " --quick"], capture_output=True)
    status.set("Daily quick scan set for 13:00" if r.returncode == 0 else "Could not schedule")

def startup_items():
    startup.delete(*startup.get_children())
    import winreg
    for hive, label in ((winreg.HKEY_CURRENT_USER, "User"), (winreg.HKEY_LOCAL_MACHINE, "Machine")):
        try:
            with winreg.OpenKey(hive, r"Software\Microsoft\Windows\CurrentVersion\Run") as k:
                for i in range(winreg.QueryInfoKey(k)[1]):
                    name, value, _ = winreg.EnumValue(k, i)
                    startup.insert("", "end", values=(f"{label}: {name}", value))
        except OSError:
            pass

results = tab("Scan", [("Quick scan", quick), ("Full scan", full), ("Scan folder / USB", pick_folder),
    ("Scan file", pick_file), ("Stop", stop.set), ("Quarantine selected", lock), ("Live watch on/off", toggle),
    ("Update signatures", update), ("Daily scan", schedule), ("Exclude folder", exclude),
    ("Clear exclusions", clear_excluded)], ("Threat", "File"))
vault = tab("Quarantine", [("Restore", lambda: release(True)), ("Delete", lambda: release(False))], ("Threat", "Original path"))
startup = tab("Startup programs", [("Refresh", startup_items)], ("Name", "Command"))
history = tab("History", [], ("Time", "Event"))
busy, live = threading.Event(), threading.Event()

shield = threading.Event()

def protection():
    if shield.is_set():
        shield.clear(); live.clear(); log("Real-time protection OFF")
    else:
        try:
            protect.place_canaries()
        except OSError as e:
            log(f"Canary files failed: {e}")
        shield.set(); live.set(); log("Real-time protection ON")

def ransom_watch():
    if shield.is_set():
        bad = protect.tripped()
        if bad:
            shield.clear()
            log("Ransomware warning: " + ", ".join(bad))
            root.deiconify(); root.bell()
            messagebox.showwarning("Possible ransomware", "A canary file was changed or deleted. "
                "Disconnect from the internet and run a scan. Turn protection on again afterwards.")
    root.after(2000, ransom_watch)

def attempt(action, done):
    try:
        action(); log(done)
    except (OSError, ValueError) as e:
        messagebox.showerror("Failed", str(e))

def block_site():
    d = simpledialog.askstring("Block website", "Domain:")
    if d: attempt(lambda: protect.block_site(d), f"Blocked {d}")

def block_program():
    p = filedialog.askopenfilename()
    if p: attempt(lambda: protect.block_program(p), f"Firewall blocked {p}")

def scan_email():
    p = filedialog.askopenfilename(filetypes=[("Email", "*.eml")])
    if not p: return
    try:
        found = protect.scan_email(p, sigs)
    except OSError as e:
        return messagebox.showerror("Failed", str(e))
    for name, threat in found:
        log(f"Email attachment {name}: {threat}")
    messagebox.showinfo("Email scan", "\n".join(f"{n}: {t}" for n, t in found) or "No known threats in attachments")

tab("Protection", [("Real-time protection on/off", protection), ("Scan email (.eml)", scan_email),
    ("Block website", block_site), ("Unblock all", lambda: attempt(protect.unblock_all, "Unblocked all")),
    ("Firewall on", lambda: attempt(protect.firewall_on, "Firewall on")),
    ("Block program", block_program)], ("Feature",))

def background(action, done):
    status.set("Working...")
    def work():
        try:
            action(); log(done); q.put(("status", done))
        except OSError as e:
            log(f"Failed: {e}"); q.put(("status", "Failed. See History"))
    threading.Thread(target=work, daemon=True).start()

def harden():
    if messagebox.askyesno("Maximum protection", "Turn on Windows Defender's strongest settings? "
                           "Some trusted programs may get blocked. You can undo this."):
        background(lambda: protect.harden(sys.executable), "Maximum protection ON")

def offline():
    if messagebox.askyesno("Offline scan", "This restarts the PC now. Is your work saved?"):
        background(protect.offline_scan, "Offline scan starting")

tab("Defender shield", [("Maximum protection", harden),
    ("Undo", lambda: background(protect.undo_harden, "Maximum protection OFF")),
    ("Defender full scan", lambda: background(protect.defender_full_scan, "Defender full scan finished")),
    ("Offline boot scan", offline)], ("Feature",))

def poll():
    while not q.empty():
        kind, a, *b = q.get()
        if kind == "threat":
            results.insert("", "end", values=(a, b[0]))
            if live.is_set(): root.deiconify(); root.bell()
        elif kind == "status":
            status.set(a)
        else:
            history.insert("", 0, values=(a, b[0]))
            os.makedirs(s.DATA, exist_ok=True)
            with open(os.path.join(s.DATA, "history.log"), "a", encoding="utf-8") as f:
                f.write(f"{a} {b[0]}\n")
    root.after(100, poll)

refresh()
ransom_watch()
threading.Thread(target=protect.watch_processes, args=(shield, sigs, log), daemon=True).start()
threading.Thread(target=watch, daemon=True).start()
if "--quick" in sys.argv:
    quick()
poll()
root.mainloop()
