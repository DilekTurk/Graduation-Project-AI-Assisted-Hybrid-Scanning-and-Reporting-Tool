import os
import tempfile
import threading
import tkinter as tk
from tkinter import ttk, messagebox, filedialog
import ipaddress
import itertools

from core.scan_service import run_scan
from database.db_manager import get_all_reports, delete_report, export_report_pdf
from pathlib import Path
from PIL import Image, ImageTk


BG = "#0f172a"
CARD = "#111827"
TEXT = "#e5e7eb"
MUTED = "#9ca3af"
ACCENT = "#38bdf8"
DANGER = "#ef4444"
SUCCESS = "#22c55e"


class VulnerabilityScannerApp:
    def __init__(self, root: tk.Tk):
        self.root = root
        self.root.title("AI-Assisted Hybrid Vulnerability Scanner")
        self.root.geometry("1050x650")
        self.root.configure(bg=BG)
        self.assets_dir = Path(__file__).parent / "assets"
        self.logo_path = self.assets_dir / "logo.png"
        self.icon_path = self.assets_dir / "favicon.png"

        logo = Image.open(self.logo_path).convert("RGBA")
        icon = Image.open(self.icon_path).convert("RGBA")

        home_logo = logo.resize(
            (150, 150),
            Image.Resampling.LANCZOS
        )

        icon_logo = icon.resize(
            (32, 32),
            Image.Resampling.LANCZOS
        )

        self.home_logo = ImageTk.PhotoImage(home_logo)
        self.icon_logo = ImageTk.PhotoImage(icon_logo)

        self.root.iconphoto(False, self.icon_logo)

        self.selected_report_id = None
        self.scan_jobs = []
        self.current_job = None
        self.scan_running = False
        self.job_counter = itertools.count(1)
        self.selected_queue_job_id = None

        self.setup_style()
        self.create_home_screen()

    def setup_style(self):
        style = ttk.Style()
        style.theme_use("clam")

        style.configure(
            "Treeview",
            background="#020617",
            foreground=TEXT,
            fieldbackground="#020617",
            rowheight=28,
            borderwidth=0
        )

        style.configure(
            "Treeview.Heading",
            background="#1e293b",
            foreground=TEXT,
            font=("Segoe UI", 10, "bold")
        )

        style.map(
            "Treeview",
            background=[("selected", "#0369a1")]
        )

    def clear_window(self):
        for widget in self.root.winfo_children():
            widget.destroy()

    def create_button(self, parent, text, command, color=ACCENT):
        button = tk.Button(
            parent,
            text=text,
            command=command,
            bg=color,
            fg="#020617",
            activebackground=color,
            activeforeground="#020617",
            font=("Segoe UI", 14, "bold"),
            relief="flat",
            padx=20,
            pady=10,
            cursor="hand2"
        )
        return button
    

    def create_home_screen(self):
        self.clear_window()

        frame = tk.Frame(self.root, bg=BG)
        frame.pack(expand=True)

        main_logo = tk.Label(
            frame,
            image=self.home_logo,
            bg=BG
        )
        main_logo.pack(pady=(0, 15))

        title = tk.Label(
            frame,
            text="AI-Assisted Hybrid Vulnerability Scanner",
            bg=BG,
            fg=TEXT,
            font=("Segoe UI", 28, "bold")
        )
        title.pack(pady=(0, 15))

        subtitle = tk.Label(
            frame,
            text="Welcome\nSelect an operation",
            bg=BG,
            fg=MUTED,
            font=("Segoe UI", 18)
        )
        subtitle.pack(pady=(0, 35))

        self.create_button(
            frame,
            "New Vulnerability Scan",
            self.create_new_scan_screen
        ).pack(fill="x", pady=8)

        self.create_button(
            frame,
            "Vulnerability Reports Center",
            self.create_saved_reports_screen
        ).pack(fill="x", pady=8)

    def create_new_scan_screen(self):
        self.clear_window()

        container = tk.Frame(self.root, bg=BG)
        container.pack(fill="both", expand=True, padx=40, pady=35)

        header = tk.Label(
            container,
            text="New Vulnerability Scan",
            bg=BG,
            fg=TEXT,
            font=("Segoe UI", 24, "bold")
        )
        header.pack(anchor="w")

        sub = tk.Label(
            container,
            text="Enter a target IP address and select scan type.",
            bg=BG,
            fg=MUTED,
            font=("Segoe UI", 11)
        )
        sub.pack(anchor="w", pady=(5, 25))

        card = tk.Frame(container, bg=CARD)
        card.pack(fill="x", pady=10)

        tk.Label(
            card,
            text="Target IP Address",
            bg=CARD,
            fg=TEXT,
            font=("Segoe UI", 11, "bold")
        ).pack(anchor="w", padx=20, pady=(20, 5))

        self.target_entry = tk.Entry(
            card,
            font=("Segoe UI", 12),
            bg="#020617",
            fg=TEXT,
            insertbackground=TEXT,
            relief="flat"
        )
        self.target_entry.pack(fill="x", padx=20, ipady=8)

        tk.Label(
            card,
            text="Scan Type",
            bg=CARD,
            fg=TEXT,
            font=("Segoe UI", 11, "bold")
        ).pack(anchor="w", padx=20, pady=(20, 5))

        self.scan_type_var = tk.StringVar(value="full")

        radio_frame = tk.Frame(card, bg=CARD)
        radio_frame.pack(anchor="w", padx=20, pady=(0, 20))

        for text, value in [
            ("Network Scan", "network"),
            ("Web Scan", "web"),
            ("Full Scan", "full")
        ]:
            tk.Radiobutton(
                radio_frame,
                text=text,
                variable=self.scan_type_var,
                value=value,
                bg=CARD,
                fg=TEXT,
                selectcolor="#020617",
                activebackground=CARD,
                activeforeground=TEXT,
                font=("Segoe UI", 10)
            ).pack(side="left", padx=(0, 25))

        button_frame = tk.Frame(container, bg=BG)
        button_frame.pack(fill="x", pady=20)

        self.create_button(
            button_frame,
            "Start Scan",
            self.start_scan
        ).pack(side="left")

        self.create_button(
            button_frame,
            "Back",
            self.create_home_screen,
            color="#64748b"
        ).pack(side="left", padx=10)

        self.status_label = tk.Label(
            container,
            text="Status: Waiting",
            bg=BG,
            fg=MUTED,
            font=("Segoe UI", 11)
        )
        self.status_label.pack(anchor="w", pady=(20, 5))

        self.result_label = tk.Label(
            container,
            text="",
            bg=BG,
            fg=SUCCESS,
            font=("Segoe UI", 16, "bold")
        )
        self.result_label.pack(anchor="w", pady=10)
        queue_title = tk.Label(
            container,
            text="Scan Queue",
            bg=BG,
            fg=TEXT,
            font=("Segoe UI", 14, "bold")
        )
        queue_title.pack(anchor="w", pady=(25, 8))

        queue_columns = ("job_id", "target", "scan_type", "status")

        self.queue_table = ttk.Treeview(
            container,
            columns=queue_columns,
            show="headings",
            height=7
        )

        self.queue_table.heading("job_id", text="Queue ID")
        self.queue_table.heading("target", text="Target IP")
        self.queue_table.heading("scan_type", text="Scan Type")
        self.queue_table.heading("status", text="Status")

        self.queue_table.column("job_id", width=90, anchor="center")
        self.queue_table.column("target", width=180, anchor="center")
        self.queue_table.column("scan_type", width=120, anchor="center")
        self.queue_table.column("status", width=140, anchor="center")

        self.queue_table.pack(fill="x", pady=(0, 10))
        self.queue_table.bind("<<TreeviewSelect>>", self.on_queue_select)

        self.create_button(
            container,
            "Cancel Selected Scan",
            self.cancel_selected_scan,
            color=DANGER
        ).pack(anchor="w", pady=(5, 0))

        self.refresh_queue_table()

    def is_valid_ip(self, target: str) -> bool:
        try:
            ipaddress.ip_address(target)
            return True
        except ValueError:
            return False

    def update_status(self, message: str):
        self.root.after(0, lambda: self.safe_set_status(message))

    def start_scan(self):
        target = self.target_entry.get().strip()
        scan_type = self.scan_type_var.get()

        if not self.is_valid_ip(target):
            messagebox.showerror(
                "Invalid IP",
                "Please enter a valid IPv4 or IPv6 address."
            )
            return

        job = {
            "job_id": next(self.job_counter),
            "target": target,
            "scan_type": scan_type,
            "status": "Queued",
            "risk": "",
            "report_id": "",
            "cancel_requested": False,
            "process": None
        }

        self.scan_jobs.append(job)
        self.refresh_queue_table()

        self.status_label.config(text="Status: Scan added to queue.")
        self.result_label.config(text="")

        self.start_next_scan_if_available()

    def store_job_process(self, job: dict, process):
        job["process"] = process

    def refresh_queue_table(self):
        if not hasattr(self, "queue_table"):
            return

        try:
            if not self.queue_table.winfo_exists():
                return
        except:
            return

        for item in self.queue_table.get_children():
            self.queue_table.delete(item)

        for job in self.scan_jobs:
            self.queue_table.insert(
                "",
                "end",
                values=(
                    job["job_id"],
                    job["target"],
                    job["scan_type"],
                    job["status"]
                )
            )


    def on_queue_select(self, event):
        selected = self.queue_table.selection()

        if not selected:
            self.selected_queue_job_id = None
            return

        values = self.queue_table.item(selected[0], "values")
        self.selected_queue_job_id = int(values[0])


    def cancel_selected_scan(self):

        if self.selected_queue_job_id is None:
            messagebox.showwarning(
                "No Selection",
                "Please select a scan first."
            )
            return

        for job in self.scan_jobs:

            if job["job_id"] != self.selected_queue_job_id:
                continue

            if job["status"] == "Queued":

                job["status"] = "Cancelled"

                self.refresh_queue_table()

                messagebox.showinfo(
                    "Cancelled",
                    "Queued scan cancelled successfully."
                )

                return

            if job["status"] == "Running":

                confirm = messagebox.askyesno(
                    "Cancel Running Scan",
                    "Are you sure you want to cancel the running scan?"
                )

                if not confirm:
                    return

                job["cancel_requested"] = True

                process = job.get("process")

                try:

                    if process and process.poll() is None:
                        process.kill()

                except:
                    pass

                messagebox.showinfo(
                    "Cancelled",
                    "Running scan cancelled successfully."
                )

                return

            messagebox.showinfo(
                "Cannot Cancel",
                "This scan is already completed."
            )

            return
    
    def safe_set_status(self, message: str):
        try:
            if hasattr(self, "status_label") and self.status_label.winfo_exists():
                self.status_label.config(text=f"Status: {message}")
        except:
            pass

    def start_next_scan_if_available(self):
        if self.scan_running:
            return

        next_job = None

        for job in self.scan_jobs:
            if job["status"] == "Queued":
                next_job = job
                break

        if next_job is None:
            return

        self.scan_running = True
        self.current_job = next_job
        next_job["status"] = "Running"
        self.refresh_queue_table()

        self.safe_set_status(f"Running scan #{next_job['job_id']}...")

        thread = threading.Thread(
            target=self.run_scan_job_thread,
            args=(next_job,),
            daemon=True
        )
        thread.start()


    def run_scan_job_thread(self, job: dict):
        try:
            result = run_scan(
                target=job["target"],
                scan_type=job["scan_type"],
                status_callback=self.update_status,
                cancel_check=lambda: job["cancel_requested"],
                process_callback=lambda p: self.store_job_process(job, p)
            )

            if job["cancel_requested"]:
                job["status"] = "Cancelled"
                self.root.after(
                    0,
                    lambda j=job: self.cancel_scan_job(j)
                )
                return

            risk = result.get("risk", "unknown").upper()
            report_id = result.get("report_id")

            job["status"] = "Completed"
            job["risk"] = risk
            job["report_id"] = report_id

            self.root.after(
                0,
                lambda j=job: self.finish_scan_job(j)
            )

        except Exception as error:
            if job["cancel_requested"] or job["status"] == "Cancelled":
                job["status"] = "Cancelled"
                self.root.after(
                    0,
                    lambda j=job: self.cancel_scan_job(j)
                )
                return

            job["status"] = "Failed"
            self.root.after(
                0,
                lambda j=job, e=error: self.fail_scan_job(j, e)
            )
    
    def cancel_scan_job(self, job: dict):
        self.scan_running = False
        self.current_job = None

        job["status"] = "Cancelled"
        job["process"] = None

        self.refresh_queue_table()

        self.safe_set_status(f"Scan #{job['job_id']} cancelled.")

        self.start_next_scan_if_available()


    def finish_scan_job(self, job: dict):
        self.scan_running = False
        self.current_job = None

        self.refresh_queue_table()

        self.show_scan_success(
            job["risk"],
            job["report_id"]
        )

        self.start_next_scan_if_available()


    def fail_scan_job(self, job: dict, error: Exception):
        self.scan_running = False
        self.current_job = None

        self.refresh_queue_table()

        messagebox.showerror(
            "Scan Error",
            f"Scan #{job['job_id']} failed:\n{error}"
        )

        self.start_next_scan_if_available()

    def show_scan_success(self, risk: str, report_id: int):
        try:
            if (
                hasattr(self, "status_label")
                and self.status_label.winfo_exists()
            ):
                
                self.safe_set_status("Analysis completed.")

            if (
                hasattr(self, "result_label")
                and self.result_label.winfo_exists()
            ):
                self.result_label.config(
                    text=(
                        f"Final Risk Level: {risk}\n"
                        f"Report saved to database with ID: {report_id}"
                    )
                )
        except:
            pass

    def create_saved_reports_screen(self):
        self.clear_window()

        container = tk.Frame(self.root, bg=BG)
        container.pack(fill="both", expand=True, padx=30, pady=25)

        header = tk.Label(
            container,
            text="Saved Reports",
            bg=BG,
            fg=TEXT,
            font=("Segoe UI", 24, "bold")
        )
        header.pack(anchor="w")

        sub = tk.Label(
            container,
            text="Select a report to open, export, or delete.",
            bg=BG,
            fg=MUTED,
            font=("Segoe UI", 11)
        )
        sub.pack(anchor="w", pady=(5, 15))

        columns = (
            "id",
            "target_ip",
            "scan_type",
            "date",
            "risk",
            "findings",
            "critical",
            "high",
            "medium",
            "low"
        )

        self.report_table = ttk.Treeview(
            container,
            columns=columns,
            show="headings",
            height=15,
            selectmode="extended"
        )

        headings = {
            "id": "ID",
            "target_ip": "Target IP",
            "scan_type": "Type",
            "date": "Date",
            "risk": "Risk",
            "findings": "Findings",
            "critical": "Critical",
            "high": "High",
            "medium": "Medium",
            "low": "Low"
        }

        widths = {
            "id": 50,
            "target_ip": 130,
            "scan_type": 90,
            "date": 160,
            "risk": 100,
            "findings": 80,
            "critical": 80,
            "high": 70,
            "medium": 80,
            "low": 70
        }

        for col in columns:
            self.report_table.heading(col, text=headings[col])
            self.report_table.column(col, width=widths[col], anchor="center")

        self.report_table.pack(fill="both", expand=True, pady=15)
        self.report_table.bind("<<TreeviewSelect>>", self.on_report_select)

        button_frame = tk.Frame(container, bg=BG)
        button_frame.pack(fill="x", pady=10)

        self.open_button = self.create_button(
            button_frame,
            "Open Report",
            self.open_selected_report,
            color=SUCCESS
        )
        self.open_button.pack(side="left", padx=(0, 10))

        self.export_button = self.create_button(
            button_frame,
            "Export Report",
            self.export_selected_report
        )
        self.export_button.pack(side="left", padx=(0, 10))

        self.delete_button = self.create_button(
            button_frame,
            "Delete Report",
            self.delete_selected_report,
            color=DANGER
        )
        self.delete_button.pack(side="left", padx=(0, 10))

        self.create_button(
            button_frame,
            "Back",
            self.create_home_screen,
            color="#64748b"
        ).pack(side="right")

        self.load_reports()

    def load_reports(self):
        for item in self.report_table.get_children():
            self.report_table.delete(item)

        reports = get_all_reports()

        for report in reports:
            self.report_table.insert("", "end", values=report)

    def on_report_select(self, event):
        selected = self.report_table.selection()

        if not selected:
            self.selected_report_id = None
            return

        values = self.report_table.item(selected[0], "values")
        self.selected_report_id = int(values[0])

    def export_selected_report(self):
        selected_items = self.report_table.selection()

        if not selected_items:
            self.selected_report_id = None
            messagebox.showwarning(
                "No Selection",
                "Please select a report first."
            )
            return

        if len(selected_items) > 1:
            messagebox.showwarning(
                "Multiple Selection",
                "Please select only one report to export."
            )
            return

        values = self.report_table.item(selected_items[0], "values")
        report_id = int(values[0])

        output_path = filedialog.asksaveasfilename(
            title="Export PDF Report",
            defaultextension=".pdf",
            filetypes=[("PDF files", "*.pdf")],
            initialfile="vulnerability_report.pdf"
        )

        if not output_path:
            return

        exported = export_report_pdf(report_id, output_path)

        if exported:
            messagebox.showinfo("Success", "Report exported successfully.")
        else:
            messagebox.showerror("Error", "Report could not be found.")

    def open_selected_report(self):
        selected_items = self.report_table.selection()

        if not selected_items:
            self.selected_report_id = None
            messagebox.showwarning(
                "No Selection",
                "Please select a report first."
            )
            return

        if len(selected_items) > 1:
            messagebox.showwarning(
                "Multiple Selection",
                "Please select only one report to open."
            )
            return

        values = self.report_table.item(selected_items[0], "values")
        report_id = int(values[0])

        temp_path = os.path.join(
            tempfile.gettempdir(),
            f"vulnerability_report_{report_id}.pdf"
        )

        exported = export_report_pdf(report_id, temp_path)

        if not exported:
            messagebox.showerror("Error", "Report could not be opened.")
            return

        os.startfile(temp_path)
    

    def delete_selected_report(self):
        selected_items = self.report_table.selection()

        if not selected_items:
            messagebox.showwarning(
                "No Selection",
                "Please select one or more reports first."
            )
            return

        report_ids = []

        for item in selected_items:
            values = self.report_table.item(item, "values")
            report_ids.append(int(values[0]))

        confirm = messagebox.askyesno(
            "Delete Reports",
            f"Are you sure you want to delete {len(report_ids)} selected report(s)?"
        )

        if not confirm:
            return

        deleted_count = 0

        for report_id in report_ids:
            deleted = delete_report(report_id)

            if deleted:
                deleted_count += 1

        messagebox.showinfo(
            "Deleted",
            f"{deleted_count} report(s) deleted successfully."
        )

        self.selected_report_id = None
        self.load_reports()


if __name__ == "__main__":
    root = tk.Tk()
    app = VulnerabilityScannerApp(root)
    root.mainloop()