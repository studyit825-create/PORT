import socket
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
from concurrent.futures import ThreadPoolExecutor
import queue
import time

# Extended common ports mapping for fallback service lookup
COMMON_FALLBACK = {
    20: "FTP-Data",
    21: "FTP",
    22: "SSH",
    23: "Telnet",
    25: "SMTP",
    53: "DNS",
    80: "HTTP",
    110: "POP3",
    115: "SFTP",
    135: "RPC",
    139: "NetBIOS",
    143: "IMAP",
    443: "HTTPS",
    445: "SMB",
    1433: "MSSQL",
    1521: "Oracle",
    3306: "MySQL",
    3389: "RDP",
    5432: "PostgreSQL",
    5900: "VNC",
    8080: "HTTP-Alt",
    8443: "HTTPS-Alt"
}

# Theme Colors (Professional Cyber Slate & Cyan Aesthetic)
BG_DARK = "#0b0f19"       # Deep slate/navy background
BG_CARD = "#161b26"       # Slate card/frame background
BG_ENTRY = "#1f2635"      # Darker slate input background
BORDER_COLOR = "#2a354f"  # Border highlighting
ACCENT_CYAN = "#0ea5e9"   # Electric Cyan primary accent
TEXT_LIGHT = "#f1f5f9"    # Off-white light text
TEXT_MUTED = "#94a3b8"    # Muted gray-blue text

# Alternating Row Colors for Results
BG_ROW_EVEN = "#161b26"
BG_ROW_ODD = "#1d2433"

# Status Indicators
COLOR_OPEN = "#10b981"     # Emerald Green for open/active
COLOR_CLOSED = "#ef4444"   # Soft Red for closed/inactive
COLOR_FILTERED = "#f59e0b" # Amber for filtered/firewalled

class PortScannerGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("CyberToolkit - Port Scanner")
        self.root.geometry("980x700")
        self.root.configure(bg=BG_DARK)
        self.root.minsize(950, 650)

        # Scanner State
        self.queue = queue.Queue()
        self.stop_flag = False
        self.total_ports = 0
        self.scanned_ports = 0
        self.open_ports_count = 0
        self.start_time = 0
        self.scan_results = []
        self.executor = None

        self.setup_style()
        self.create_widgets()

    # ---------------- STYLE ----------------
    def setup_style(self):
        style = ttk.Style()
        style.theme_use("clam")

        # TFrame styling
        style.configure("TFrame", background=BG_DARK)
        
        # Treeview styling (Dark Mode Table)
        style.configure("Treeview",
                        background=BG_CARD,
                        foreground=TEXT_LIGHT,
                        fieldbackground=BG_CARD,
                        rowheight=28,
                        borderwidth=0,
                        font=("Segoe UI", 10))
        
        style.map("Treeview",
                  background=[("selected", ACCENT_CYAN)],
                  foreground=[("selected", "#ffffff")])
        
        # Treeview Headings (Cyan on Dark Slate)
        style.configure("Treeview.Heading",
                        background="#080b11",
                        foreground=ACCENT_CYAN,
                        font=("Segoe UI", 10, "bold"),
                        borderwidth=0)
        
        style.map("Treeview.Heading",
                  background=[("active", ACCENT_CYAN)],
                  foreground=[("active", "#ffffff")])

        # Progressbar styling
        style.configure("Horizontal.TProgressbar",
                        troughcolor=BG_CARD,
                        background=ACCENT_CYAN,
                        bordercolor=BG_DARK,
                        lightcolor=ACCENT_CYAN,
                        darkcolor=ACCENT_CYAN)

        # Scrollbar styling
        style.configure("Vertical.TScrollbar",
                        troughcolor=BG_CARD,
                        background="#1e293b",
                        bordercolor=BG_CARD,
                        arrowcolor=ACCENT_CYAN)

    # ---------------- GUI ----------------
    def create_widgets(self):
        # Header Top Bar
        header = tk.Frame(self.root, bg="#080b11", height=70)
        header.pack(fill="x", side="top")
        header.pack_propagate(False)

        title_lbl = tk.Label(header, 
                             text="⚡ CYBERTOOLKIT", 
                             font=("Segoe UI", 18, "bold"), 
                             bg="#080b11", 
                             fg=ACCENT_CYAN)
        title_lbl.pack(side="left", padx=(25, 5), pady=18)
        
        sep_lbl = tk.Label(header, 
                           text="|", 
                           font=("Segoe UI", 18), 
                           bg="#080b11", 
                           fg=BORDER_COLOR)
        sep_lbl.pack(side="left", pady=18)
        
        sub_lbl = tk.Label(header, 
                           text="PORT SCANNER", 
                           font=("Segoe UI", 14, "bold"), 
                           bg="#080b11", 
                           fg=TEXT_LIGHT)
        sub_lbl.pack(side="left", padx=5, pady=21)

        # Cyan bottom border for header
        border_line = tk.Frame(self.root, bg=ACCENT_CYAN, height=2)
        border_line.pack(fill="x", side="top")

        # Main Body Frame
        main_frame = tk.Frame(self.root, bg=BG_DARK)
        main_frame.pack(fill="both", expand=True)

        # Configuration Panel Card (with 1px border simulation)
        config_border = tk.Frame(main_frame, bg=BORDER_COLOR)
        config_border.pack(fill="x", padx=20, pady=(20, 10))

        config_frame = tk.Frame(config_border, bg=BG_CARD)
        config_frame.pack(fill="x", padx=1, pady=1)

        # Labels & Entry Fields Grid
        tk.Label(config_frame, text="Target IP / Host:", bg=BG_CARD, fg=TEXT_LIGHT, font=("Segoe UI", 10, "bold")).grid(row=0, column=0, sticky="w", padx=(15, 5), pady=15)
        self.target_entry = tk.Entry(config_frame, bg=BG_ENTRY, fg=TEXT_LIGHT, insertbackground=TEXT_LIGHT, relief="flat", highlightbackground=BORDER_COLOR, highlightcolor=ACCENT_CYAN, highlightthickness=1, font=("Segoe UI", 10), width=22)
        self.target_entry.grid(row=0, column=1, padx=5, pady=15, ipady=3)
        self.target_entry.insert(0, "127.0.0.1")

        tk.Label(config_frame, text="Start Port:", bg=BG_CARD, fg=TEXT_LIGHT, font=("Segoe UI", 10, "bold")).grid(row=0, column=2, sticky="w", padx=10, pady=15)
        self.start_entry = tk.Entry(config_frame, bg=BG_ENTRY, fg=TEXT_LIGHT, insertbackground=TEXT_LIGHT, relief="flat", highlightbackground=BORDER_COLOR, highlightcolor=ACCENT_CYAN, highlightthickness=1, font=("Segoe UI", 10), width=8)
        self.start_entry.grid(row=0, column=3, padx=5, pady=15, ipady=3)
        self.start_entry.insert(0, "1")

        tk.Label(config_frame, text="End Port:", bg=BG_CARD, fg=TEXT_LIGHT, font=("Segoe UI", 10, "bold")).grid(row=0, column=4, sticky="w", padx=10, pady=15)
        self.end_entry = tk.Entry(config_frame, bg=BG_ENTRY, fg=TEXT_LIGHT, insertbackground=TEXT_LIGHT, relief="flat", highlightbackground=BORDER_COLOR, highlightcolor=ACCENT_CYAN, highlightthickness=1, font=("Segoe UI", 10), width=8)
        self.end_entry.grid(row=0, column=5, padx=5, pady=15, ipady=3)
        self.end_entry.insert(0, "1024")

        # Open Ports Only Filter Checkbox
        self.show_open_only_var = tk.BooleanVar(value=False)
        self.show_open_only_cb = tk.Checkbutton(
            config_frame,
            text="Open Only",
            variable=self.show_open_only_var,
            command=self.toggle_filter,
            bg=BG_CARD,
            fg=TEXT_LIGHT,
            selectcolor=BG_ENTRY,
            activebackground=BG_CARD,
            activeforeground=TEXT_LIGHT,
            font=("Segoe UI", 10, "bold"),
            bd=0,
            cursor="hand2"
        )
        self.show_open_only_cb.grid(row=0, column=6, padx=15, pady=15)

        # Control Buttons
        self.start_btn = tk.Button(
            config_frame,
            text="Start Scan",
            command=self.start_scan,
            bg=ACCENT_CYAN,
            fg="#ffffff",
            activebackground="#0284c7",
            activeforeground="#ffffff",
            font=("Segoe UI", 10, "bold"),
            relief="flat",
            bd=0,
            cursor="hand2",
            padx=15,
            pady=4
        )
        self.start_btn.grid(row=0, column=7, padx=(10, 5), pady=15)

        self.stop_btn = tk.Button(
            config_frame,
            text="Stop",
            command=self.stop_scan,
            bg="#1e293b",
            fg=TEXT_LIGHT,
            activebackground=COLOR_CLOSED,
            activeforeground="#ffffff",
            font=("Segoe UI", 10, "bold"),
            relief="flat",
            bd=0,
            cursor="hand2",
            padx=15,
            pady=4,
            state="disabled"
        )
        self.stop_btn.grid(row=0, column=8, padx=5, pady=15)

        self.export_btn = tk.Button(
            config_frame,
            text="Export",
            command=self.export_results,
            bg="#1e293b",
            fg=TEXT_LIGHT,
            activebackground="#334155",
            activeforeground="#ffffff",
            font=("Segoe UI", 10, "bold"),
            relief="flat",
            bd=0,
            cursor="hand2",
            padx=15,
            pady=4,
            state="disabled"
        )
        self.export_btn.grid(row=0, column=9, padx=(5, 15), pady=15)

        # Grid configuration for responsiveness within the card
        config_frame.grid_columnconfigure(1, weight=1)

        # Status and Statistics Frame
        status_frame = tk.Frame(main_frame, bg=BG_DARK)
        status_frame.pack(fill="x", padx=20, pady=(5, 5))
        
        self.status_label = tk.Label(status_frame,
                                     text="Status: Idle",
                                     bg=BG_DARK,
                                     fg=TEXT_MUTED,
                                     font=("Segoe UI", 10, "bold"))
        self.status_label.pack(side="left")
        
        self.stats_label = tk.Label(status_frame,
                                    text="Open: 0  |  Scanned: 0/0  |  Speed: 0 ports/s  |  Time: 0s",
                                    bg=BG_DARK,
                                    fg=TEXT_MUTED,
                                    font=("Segoe UI", 10))
        self.stats_label.pack(side="right")

        # Progressbar
        self.progress = ttk.Progressbar(main_frame, style="Horizontal.TProgressbar", mode="determinate")
        self.progress.pack(fill="x", padx=20, pady=(0, 15))

        # Results Table Frame (with 1px border simulation)
        result_border = tk.Frame(main_frame, bg=BORDER_COLOR)
        result_border.pack(fill="both", expand=True, padx=20, pady=(0, 20))

        result_frame = tk.Frame(result_border, bg=BG_CARD)
        result_frame.pack(fill="both", expand=True, padx=1, pady=1)

        columns = ("Port", "Service Name", "Status")
        self.tree = ttk.Treeview(result_frame, columns=columns, show="headings", selectmode="browse")
        
        # Column Headings & Configuration
        self.tree.heading("Port", text="PORT", anchor="w")
        self.tree.heading("Service Name", text="SERVICE NAME", anchor="w")
        self.tree.heading("Status", text="STATUS", anchor="w")
        
        self.tree.column("Port", width=120, minwidth=100, stretch=False)
        self.tree.column("Service Name", width=500, minwidth=200, stretch=True)
        self.tree.column("Status", width=180, minwidth=120, stretch=False)

        # Row styling for alternating colors & status tagging
        self.tree.tag_configure("open_even", foreground=COLOR_OPEN, background=BG_ROW_EVEN, font=("Segoe UI", 10, "bold"))
        self.tree.tag_configure("open_odd", foreground=COLOR_OPEN, background=BG_ROW_ODD, font=("Segoe UI", 10, "bold"))
        
        self.tree.tag_configure("closed_even", foreground=COLOR_CLOSED, background=BG_ROW_EVEN)
        self.tree.tag_configure("closed_odd", foreground=COLOR_CLOSED, background=BG_ROW_ODD)
        
        self.tree.tag_configure("filtered_even", foreground=COLOR_FILTERED, background=BG_ROW_EVEN)
        self.tree.tag_configure("filtered_odd", foreground=COLOR_FILTERED, background=BG_ROW_ODD)

        # Scrollbar
        scrollbar = ttk.Scrollbar(result_frame, orient="vertical", command=self.tree.yview)
        self.tree.configure(yscrollcommand=scrollbar.set)

        self.tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        # Bind Double-Click to Copy Selection Details
        self.tree.bind("<Double-1>", self.copy_selection)

        # Footer Status / Credits Bar
        footer = tk.Frame(self.root, bg="#080b11", height=30)
        footer.pack(fill="x", side="bottom")
        footer.pack_propagate(False)
        
        footer_border = tk.Frame(footer, bg=BORDER_COLOR, height=1)
        footer_border.pack(fill="x", side="top")
        
        credit_lbl = tk.Label(footer, 
                              text="Developed by Yasir", 
                              font=("Segoe UI", 9, "bold"), 
                              bg="#080b11", 
                              fg=ACCENT_CYAN)
        credit_lbl.pack(side="right", padx=20, pady=5)
        
        info_lbl = tk.Label(footer, 
                            text="Secured Connection Toolkit  |  v1.2", 
                            font=("Segoe UI", 9), 
                            bg="#080b11", 
                            fg=TEXT_MUTED)
        info_lbl.pack(side="left", padx=20, pady=5)

    # ---------------- SERVICE NAME LOOKUP ----------------
    def get_service_name(self, port):
        try:
            return socket.getservbyport(port)
        except:
            return COMMON_FALLBACK.get(port, "Unknown")

    # ---------------- SCANNER LOGIC ----------------
    def scan_port(self, ip, port):
        if self.stop_flag:
            return

        status = "Closed"
        service = self.get_service_name(port)

        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.settimeout(0.4)
            result = sock.connect_ex((ip, port))

            if result == 0:
                status = "Open"
            sock.close()
        except:
            status = "Filtered"

        if not self.stop_flag:
            self.queue.put(("result", (port, service.upper(), status)))
            self.queue.put(("progress", None))

    def start_scan(self):
        target = self.target_entry.get().strip()

        if not target:
            messagebox.showerror("Error", "Please enter a Target IP or Hostname.")
            return

        # Disable fields early to show UI feedback
        self.status_label.config(text="Status: Resolving host...", fg=ACCENT_CYAN)
        self.root.update_idletasks()

        try:
            ip = socket.gethostbyname(target)
        except Exception as e:
            messagebox.showerror("Error", f"Could not resolve host '{target}'.\nError: {e}")
            self.status_label.config(text="Status: Resolution Error", fg=COLOR_CLOSED)
            return

        try:
            start_port = int(self.start_entry.get())
            end_port = int(self.end_entry.get())
        except ValueError:
            messagebox.showerror("Error", "Start and End ports must be integers.")
            self.status_label.config(text="Status: Invalid ports", fg=COLOR_CLOSED)
            return

        if start_port < 1 or start_port > 65535 or end_port < 1 or end_port > 65535:
            messagebox.showerror("Error", "Ports must be in the range 1 - 65535.")
            self.status_label.config(text="Status: Port out of range", fg=COLOR_CLOSED)
            return

        if start_port > end_port:
            messagebox.showerror("Error", "Start Port cannot be greater than End Port.")
            self.status_label.config(text="Status: Invalid range", fg=COLOR_CLOSED)
            return

        # Reset states
        self.tree.delete(*self.tree.get_children())
        self.scan_results = []
        self.stop_flag = False
        self.scanned_ports = 0
        self.open_ports_count = 0
        self.total_ports = end_port - start_port + 1

        self.progress["value"] = 0
        self.progress["maximum"] = self.total_ports
        self.start_time = time.time()

        # Update button configurations
        self.start_btn.config(state="disabled", bg="#1e293b")
        self.stop_btn.config(state="normal", bg=COLOR_CLOSED)
        self.export_btn.config(state="disabled", bg="#1e293b")
        
        self.target_entry.config(state="disabled")
        self.start_entry.config(state="disabled")
        self.end_entry.config(state="disabled")

        self.status_label.config(text="Status: Scanning...", fg=ACCENT_CYAN)

        # Clear any remaining items in queue
        while not self.queue.empty():
            try:
                self.queue.get_nowait()
            except queue.Empty:
                break

        # Start scanning threads
        self.executor = ThreadPoolExecutor(max_workers=150)
        for port in range(start_port, end_port + 1):
            self.executor.submit(self.scan_port, ip, port)

        self.root.after(50, self.update_results)

    def update_results(self):
        if self.stop_flag:
            return

        processed = 0
        # Batch process up to 50 items per cycle to prevent UI lag
        while not self.queue.empty() and processed < 50:
            try:
                item_type, data = self.queue.get_nowait()
                processed += 1
            except queue.Empty:
                break

            if item_type == "progress":
                self.scanned_ports += 1
                self.progress["value"] = self.scanned_ports
            elif item_type == "result":
                port, service, status = data
                self.scan_results.append((port, service, status))
                if status == "Open":
                    self.open_ports_count += 1
                
                show_open_only = self.show_open_only_var.get()
                if not show_open_only or status == "Open":
                    count = len(self.tree.get_children())
                    suffix = "_even" if count % 2 == 0 else "_odd"
                    self.tree.insert("", "end", values=(port, service, status), tags=(status.lower() + suffix,))

        self.update_stats()

        if self.scanned_ports >= self.total_ports:
            self.complete_scan("Scan Complete")
            return

        # Poll queue again in 50ms
        self.root.after(50, self.update_results)

    def update_stats(self):
        elapsed = time.time() - self.start_time if self.scanned_ports > 0 else 0
        speed = self.scanned_ports / elapsed if elapsed > 0 else 0
        
        stats_text = f"Open Ports: {self.open_ports_count}  |  Scanned: {self.scanned_ports}/{self.total_ports}"
        if elapsed > 0:
            stats_text += f"  |  Speed: {speed:.1f} ports/s  |  Time: {elapsed:.1f}s"
        else:
            stats_text += "  |  Speed: 0 ports/s  |  Time: 0s"
            
        self.stats_label.config(text=stats_text)

    def toggle_filter(self):
        # Refresh the tree view with current scan results based on filter
        self.tree.delete(*self.tree.get_children())
        show_open_only = self.show_open_only_var.get()
        
        for port, service, status in self.scan_results:
            if not show_open_only or status == "Open":
                count = len(self.tree.get_children())
                suffix = "_even" if count % 2 == 0 else "_odd"
                self.tree.insert("", "end", values=(port, service, status), tags=(status.lower() + suffix,))

    def stop_scan(self):
        if not self.stop_flag:
            self.complete_scan("Stopped")

    def complete_scan(self, reason="Scan Complete"):
        self.stop_flag = True
        if hasattr(self, 'executor') and self.executor:
            self.executor.shutdown(wait=False)
        
        # Reset buttons state
        self.start_btn.config(state="normal", bg=ACCENT_CYAN)
        self.stop_btn.config(state="disabled", bg="#1e293b")
        
        if len(self.scan_results) > 0:
            self.export_btn.config(state="normal", bg="#334155")
        else:
            self.export_btn.config(state="disabled", bg="#1e293b")

        self.target_entry.config(state="normal")
        self.start_entry.config(state="normal")
        self.end_entry.config(state="normal")

        if reason == "Scan Complete":
            self.status_label.config(text="Status: Finished", fg=COLOR_OPEN)
        elif reason == "Stopped":
            self.status_label.config(text="Status: Stopped", fg=COLOR_CLOSED)

    def copy_selection(self, event):
        selected_item = self.tree.selection()
        if not selected_item:
            return
        
        item_values = self.tree.item(selected_item[0], "values")
        if item_values:
            port, service, status = item_values
            clipboard_text = f"Port: {port} | Service: {service} | Status: {status}"
            self.root.clipboard_clear()
            self.root.clipboard_append(clipboard_text)
            
            # Flash status to show details copied
            original_status = self.status_label.cget("text")
            original_fg = self.status_label.cget("fg")
            self.status_label.config(text="Copied to clipboard!", fg=ACCENT_CYAN)
            self.root.after(1500, lambda: self.status_label.config(text=original_status, fg=original_fg))

    def export_results(self):
        if not self.scan_results:
            messagebox.showinfo("Export", "No results to export.")
            return

        file_path = filedialog.asksaveasfilename(
            defaultextension=".txt",
            filetypes=[("Text files", "*.txt"), ("CSV files", "*.csv"), ("All files", "*.*")],
            title="Export Scan Results"
        )
        
        if not file_path:
            return

        try:
            is_csv = file_path.endswith(".csv")
            with open(file_path, "w", encoding="utf-8") as f:
                if is_csv:
                    f.write("Port,Service,Status\n")
                    for port, service, status in self.scan_results:
                        f.write(f"{port},{service},{status}\n")
                else:
                    f.write("="*50 + "\n")
                    f.write(f" CYBERTOOLKIT PORT SCANNER RESULTS\n")
                    f.write(f" Target: {self.target_entry.get().strip()}\n")
                    f.write(f" Generated: {time.strftime('%Y-%m-%d %H:%M:%S')}\n")
                    f.write(f" Developed by: Yasir\n")
                    f.write("="*50 + "\n\n")
                    f.write(f"{'PORT':<10}{'SERVICE':<25}{'STATUS':<15}\n")
                    f.write("-"*50 + "\n")
                    for port, service, status in self.scan_results:
                        f.write(f"{port:<10}{service:<25}{status:<15}\n")
            
            messagebox.showinfo("Success", f"Results exported successfully to:\n{file_path}")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to export results:\n{e}")

if __name__ == "__main__":
    root = tk.Tk()
    app = PortScannerGUI(root)
    root.mainloop()