import tkinter as tk
from tkinter import filedialog, messagebox
import re
from collections import defaultdict
import csv
from fpdf import FPDF
import matplotlib.pyplot as plt

class SecurityLogAnalyzerGUI:
    def __init__(self, root):
        self.root = root
        self.root.title("Security Log Analyzer")
        self.root.geometry("700x500")

        # Data structures
        self.failed_attempts = defaultdict(int)
        self.error_counts = defaultdict(int)
        self.alerts = []
        self.threshold = 3
        self.log_file = None

        # GUI Elements
        tk.Label(root, text="Security Log Analyzer", font=("Arial", 16)).pack(pady=10)

        tk.Button(root, text="Upload Log File", command=self.upload_file).pack(pady=5)
        tk.Button(root, text="Analyze Logs", command=self.analyze_logs).pack(pady=5)
        tk.Button(root, text="Show Report", command=self.show_report).pack(pady=5)
        tk.Button(root, text="Export to CSV", command=self.export_csv).pack(pady=5)
        tk.Button(root, text="Export to PDF", command=self.export_pdf).pack(pady=5)
        tk.Button(root, text="Show Graphs", command=self.show_graphs).pack(pady=5)

        self.text_area = tk.Text(root, wrap="word", height=15, width=80)
        self.text_area.pack(pady=10)

    def upload_file(self):
        self.log_file = filedialog.askopenfilename(
            title="Select Log File",
            filetypes=[("Log files", "*.log"), ("Text files", "*.txt")]
        )
        if self.log_file:
            messagebox.showinfo("File Selected", f"Log file selected: {self.log_file}")

    def analyze_logs(self):
        if not self.log_file:
            messagebox.showerror("Error", "No log file selected!")
            return

        self.failed_attempts.clear()
        self.error_counts.clear()
        self.alerts.clear()

        try:
            with open(self.log_file, "r") as file:
                for line in file:
                    self.detect_failed_login(line)
                    self.detect_errors(line)
            messagebox.showinfo("Analysis Complete", "Log analysis finished successfully.")
        except Exception as e:
            messagebox.showerror("Error", f"Failed to read log file: {e}")

    def detect_failed_login(self, line):
        if "failed login" in line.lower():   # case-insensitive check
            ip_match = re.search(r"(\d+\.\d+\.\d+\.\d+)", line)
            if ip_match:
                ip = ip_match.group(1)
                self.failed_attempts[ip] += 1
                if self.failed_attempts[ip] >= self.threshold:
                    alert = f"⚠ Possible brute force attack detected from {ip}"
                    if alert not in self.alerts:
                        self.alerts.append(alert)

    def detect_errors(self, line):
        if "error" in line.lower():   # case-insensitive check
            self.error_counts[line.strip()] += 1
            if self.error_counts[line.strip()] > 5:
                alert = f"⚠ Error spike detected: {line.strip()}"
                if alert not in self.alerts:
                    self.alerts.append(alert)

    def show_report(self):
        self.text_area.delete("1.0", tk.END)
        self.text_area.insert(tk.END, "--- Security Alerts ---\n")
        if self.alerts:
            for alert in self.alerts:
                self.text_area.insert(tk.END, alert + "\n")
        else:
            self.text_area.insert(tk.END, "✅ No suspicious activity detected.\n")

        self.text_area.insert(tk.END, "\n--- Security Summary Report ---\n")
        self.text_area.insert(tk.END, "Failed login attempts per IP:\n")
        for ip, count in self.failed_attempts.items():
            self.text_area.insert(tk.END, f"{ip}: {count} attempts\n")

        self.text_area.insert(tk.END, "\nError occurrences:\n")
        for error, count in self.error_counts.items():
            self.text_area.insert(tk.END, f"{error}: {count} times\n")

    def export_csv(self):
        with open("security_report.csv", "w", newline="") as csvfile:
            writer = csv.writer(csvfile)
            writer.writerow(["IP Address", "Failed Attempts"])
            for ip, count in self.failed_attempts.items():
                writer.writerow([ip, count])
            writer.writerow([])
            writer.writerow(["Error Message", "Occurrences"])
            for error, count in self.error_counts.items():
                writer.writerow([error, count])
        messagebox.showinfo("Export Complete", "Report exported to security_report.csv")

    def export_pdf(self):
        pdf = FPDF()
        pdf.add_page()
        pdf.set_font("Arial", size=12)
        pdf.cell(200, 10, txt="Security Log Analyzer Report", ln=True, align="C")

        pdf.cell(200, 10, txt="Failed login attempts per IP:", ln=True)
        for ip, count in self.failed_attempts.items():
            pdf.cell(200, 10, txt=f"{ip}: {count} attempts", ln=True)

        pdf.cell(200, 10, txt="Error occurrences:", ln=True)
        for error, count in self.error_counts.items():
            pdf.cell(200, 10, txt=f"{error}: {count} times", ln=True)

        pdf.output("security_report.pdf")
        messagebox.showinfo("Export Complete", "Report exported to security_report.pdf")

    def show_graphs(self):
        if not self.failed_attempts and not self.error_counts:
            messagebox.showerror("Error", "No data to plot. Please analyze logs first.")
            return

        # Plot failed login attempts per IP
        if self.failed_attempts:
            plt.figure(figsize=(8,5))
            plt.bar(self.failed_attempts.keys(), self.failed_attempts.values(), color="skyblue")
            plt.title("Failed Login Attempts per IP")
            plt.xlabel("IP Address")
            plt.ylabel("Attempts")
            plt.xticks(rotation=45)
            plt.tight_layout()
            plt.show()

        # Plot error occurrences
        if self.error_counts:
            plt.figure(figsize=(8,5))
            plt.bar(self.error_counts.keys(), self.error_counts.values(), color="salmon")
            plt.title("Error Message Occurrences")
            plt.xlabel("Error Message")
            plt.ylabel("Count")
            plt.xticks(rotation=45, ha="right")
            plt.tight_layout()
            plt.show()
if __name__ == "__main__":
    root = tk.Tk()
    app = SecurityLogAnalyzerGUI(root)
    root.mainloop()


