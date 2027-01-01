import os, shutil, subprocess, sys, tkinter as tk
from tkinter import messagebox
import activation

TARGET = os.path.join(os.environ.get("ProgramFiles", r"C:\Program Files"), "PhoenixSoft")

def shortcuts(exe):
    script = ("$s=New-Object -ComObject WScript.Shell;"
              "foreach($d in 'CommonDesktopDirectory','CommonPrograms'){"
              "$l=$s.CreateShortcut((Join-Path ([Environment]::GetFolderPath($d)) 'PhoenixSoft.lnk'));"
              f"$l.TargetPath='{exe}';$l.Save()}}")
    subprocess.run(["powershell", "-NoProfile", "-Command", script], check=True,
                   creationflags=subprocess.CREATE_NO_WINDOW)

def install():
    key = entry.get()
    if not activation.valid(key):
        return messagebox.showerror("Activation", "Invalid activation key")
    try:
        os.makedirs(TARGET, exist_ok=True)
        exe = os.path.join(TARGET, "PhoenixSoft.exe")
        shutil.copy2(os.path.join(sys._MEIPASS, "PhoenixSoft.exe"), exe)
        activation.save(key)
        shortcuts(exe)
    except (OSError, subprocess.CalledProcessError) as e:
        return messagebox.showerror("Setup failed", f"{e}\nClose PhoenixSoft and try again.")
    messagebox.showinfo("Setup", "PhoenixSoft is installed. Open it from the desktop.")
    root.destroy()

root = tk.Tk()
root.title("PhoenixSoft Setup")
root.geometry("420x170")
tk.Label(root, text="Enter your activation key").pack(pady=12)
entry = tk.Entry(root, width=32, font=("Consolas", 12)); entry.pack()
tk.Button(root, text="Activate and install", command=install).pack(pady=15)
root.mainloop()
