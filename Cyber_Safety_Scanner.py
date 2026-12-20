"""
============================================================
CYBERSECURITY EMAIL & FILE SAFETY SCANNER
============================================================

PROJECT OVERVIEW
A beginner-friendly, defensive Python cybersecurity project.
When you run this file, a desktop application opens with a
description of the project and tools for checking suspicious
emails, messages, and files.

FEATURES
1. EMAIL SCANNER
   - Paste email content or headers for a basic safety review.
   - Looks for urgency, requests for passwords/OTP, suspicious
     links, unexpected attachments, and impersonation wording.
   - Gives reasons for each warning.

2. SUSPICIOUS MESSAGE SCANNER
   - Checks SMS, chat messages, and copied text.
   - Looks for common scam and phishing warning signs.
   - Provides a risk level and safety recommendations.

3. FILE SCANNER
   - Lets you choose a file from your computer.
   - Calculates its SHA-256 hash for identification.
   - Checks filename/extension warning signs and file size.
   - For readable text files, checks for suspicious wording
     and risky link patterns.
   - Does NOT execute, delete, upload, or modify the selected file.

4. SECURITY TIPS
   - Shows practical steps to stay safer online.

IMPORTANT LIMITATIONS
- This is an educational, rule-based scanner, not antivirus.
- A warning does not prove that something is malicious.
- A clean result does not guarantee that something is safe.
- It does not visit links, open attachments, or run files.
- Keep your operating system and antivirus software updated.

REQUIREMENTS
- Python 3
- Tkinter (usually included with standard Python on Windows)

HOW TO RUN
1. Save this file as Cyber_Safety_Scanner.py
2. Open it with Python, or run:
       python Cyber_Safety_Scanner.py

PROJECT AUTHOR: Abubakar Shaikh
PROJECT: Python for Cybersecurity
============================================================
"""

import hashlib
import os
import re
import tkinter as tk
from tkinter import filedialog, messagebox, scrolledtext, ttk
from pathlib import Path

APP_TITLE = "Cyber Safety Scanner | Python for Cybersecurity"

# Simple indicators used for educational, defensive screening.
URGENT_TERMS = [
    "urgent", "immediately", "act now", "final warning",
    "account suspended", "account blocked", "within 24 hours",
    "verify now", "limited time"
]
CREDENTIAL_TERMS = [
    "password", "one time password", "otp", "pin number",
    "bank details", "card number", "login details",
    "security code", "recovery phrase"
]
PRIZE_TERMS = [
    "you have won", "claim your prize", "free gift",
    "lottery winner", "congratulations winner", "cash reward"
]
PAYMENT_TERMS = [
    "send money", "pay a fee", "processing fee",
    "gift card", "wire transfer", "payment required"
]
LINK_PATTERN = re.compile(r"(https?://\S+|www\.\S+)", re.IGNORECASE)
IP_URL_PATTERN = re.compile(
    r"https?://(?:\d{1,3}\.){3}\d{1,3}(?::\d+)?", re.IGNORECASE
)

RISKY_EXTENSIONS = {
    ".exe", ".scr", ".bat", ".cmd", ".com", ".ps1",
    ".vbs", ".js", ".jar", ".msi", ".hta"
}
DOUBLE_EXTENSION_PATTERN = re.compile(
    r"\.(pdf|doc|docx|jpg|jpeg|png|txt)\.(exe|scr|bat|cmd|js|vbs)$",
    re.IGNORECASE
)
TEXT_EXTENSIONS = {
    ".txt", ".eml", ".csv", ".log", ".html", ".htm",
    ".json", ".xml", ".md"
}
MAX_TEXT_READ = 1_000_000  # Read at most 1 MB for text inspection.


def analyse_text(text):
    """Return rule-based findings for email or message text."""
    findings = []
    lowered = text.lower()

    checks = [
        (URGENT_TERMS, "Urgent or pressure-based language"),
        (CREDENTIAL_TERMS, "Request or mention of sensitive credentials"),
        (PRIZE_TERMS, "Unexpected prize or reward wording"),
        (PAYMENT_TERMS, "Unusual payment request wording"),
    ]

    for terms, description in checks:
        matched = [term for term in terms if term in lowered]
        if matched:
            findings.append(f"{description}: {', '.join(matched[:5])}")

    links = LINK_PATTERN.findall(text)
    if links:
        findings.append(
            f"Contains {len(links)} web link(s). Check the real destination "
            "carefully; do not click unexpected links."
        )
    if IP_URL_PATTERN.search(text):
        findings.append("A link uses a numeric IP address instead of a domain name.")

    if re.search(r"\b(dear customer|dear user|valued customer)\b", lowered):
        findings.append("Generic greeting may be used in bulk phishing messages.")

    if not findings:
        findings.append("No listed warning patterns were detected.")

    score = 0
    for item in findings:
        if "credentials" in item.lower():
            score += 3
        elif "payment" in item.lower() or "prize" in item.lower():
            score += 2
        elif "link" in item.lower() or "urgent" in item.lower():
            score += 1

    if score >= 5:
        level = "HIGH"
    elif score >= 2:
        level = "MEDIUM"
    else:
        level = "LOW"

    return level, findings


def sha256_file(path):
    """Calculate a file's SHA-256 fingerprint without changing it."""
    digest = hashlib.sha256()
    with open(path, "rb") as file_obj:
        for chunk in iter(lambda: file_obj.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


class CyberSafetyScanner:
    def __init__(self, root):
        self.root = root
        self.root.title(APP_TITLE)
        self.root.geometry("900x690")
        self.root.minsize(760, 580)
        self.root.configure(bg="#f3f6fb")

        style = ttk.Style()
        try:
            style.theme_use("clam")
        except tk.TclError:
            pass
        style.configure("TNotebook.Tab", padding=(16, 9), font=("Segoe UI", 10, "bold"))
        style.configure("Action.TButton", font=("Segoe UI", 10, "bold"), padding=8)

        header = tk.Frame(root, bg="#142b4a", padx=22, pady=17)
        header.pack(fill="x")
        tk.Label(
            header, text="CYBER SAFETY SCANNER",
            font=("Segoe UI", 21, "bold"), fg="white", bg="#142b4a"
        ).pack(anchor="w")
        tk.Label(
            header, text="Email • Suspicious Messages • File Inspection",
            font=("Segoe UI", 10), fg="#d8e6f7", bg="#142b4a"
        ).pack(anchor="w", pady=(4, 0))

        self.notebook = ttk.Notebook(root)
        self.notebook.pack(fill="both", expand=True, padx=16, pady=14)

        self.home_tab = tk.Frame(self.notebook, bg="white", padx=22, pady=18)
        self.email_tab = tk.Frame(self.notebook, bg="white", padx=18, pady=15)
        self.message_tab = tk.Frame(self.notebook, bg="white", padx=18, pady=15)
        self.file_tab = tk.Frame(self.notebook, bg="white", padx=18, pady=15)
        self.tips_tab = tk.Frame(self.notebook, bg="white", padx=22, pady=18)

        self.notebook.add(self.home_tab, text="Project Description")
        self.notebook.add(self.email_tab, text="Email Scanner")
        self.notebook.add(self.message_tab, text="Message Scanner")
        self.notebook.add(self.file_tab, text="File Scanner")
        self.notebook.add(self.tips_tab, text="Security Tips")

        self.build_home()
        self.build_text_scanner(self.email_tab, "Paste the email content below:",
                                "email_result", "email")
        self.build_text_scanner(self.message_tab, "Paste the SMS or message below:",
                                "message_result", "message")
        self.build_file_tab()
        self.build_tips()

        footer = tk.Label(
            root,
            text="Educational tool only • No files are executed, changed, or uploaded",
            bg="#f3f6fb", fg="#52657d", font=("Segoe UI", 9)
        )
        footer.pack(pady=(0, 10))

    def build_home(self):
        tk.Label(
            self.home_tab, text="Project Description",
            font=("Segoe UI", 18, "bold"), bg="white", fg="#142b4a"
        ).pack(anchor="w")
        description = (
            "This project demonstrates how Python can support basic "
            "cybersecurity awareness by checking text and file information "
            "for common warning signs.\n\n"
            "EMAIL SCANNING\n"
            "Review copied email text for suspicious links, urgent language, "
            "credential requests, unexpected prizes, and payment pressure.\n\n"
            "SUSPICIOUS MESSAGE SCANNING\n"
            "Review SMS and chat messages for common phishing and scam patterns. "
            "The report explains which indicators were found.\n\n"
            "FILE SCANNING\n"
            "Select a file to calculate its SHA-256 hash and review its extension, "
            "name, and size. Readable text files receive an additional basic "
            "pattern check. The scanner never executes or modifies files.\n\n"
            "HOW THE SCANNER WORKS\n"
            "It uses Python regular expressions, keyword matching, pathlib, "
            "file handling, and hashlib. Results are based on simple rules, "
            "not artificial intelligence or a full antivirus engine.\n\n"
            "PROJECT LEARNING OUTCOMES\n"
            "• Python functions, conditions, loops, and exception handling\n"
            "• String processing and regular expressions\n"
            "• File selection and safe read-only file handling\n"
            "• SHA-256 hashing and basic security reporting\n\n"
            "Created by: ABUBAKAR SHAIKH\n"
            "Course: Python for Cybersecurity"
        )
        box = scrolledtext.ScrolledText(
            self.home_tab, wrap="word", font=("Segoe UI", 10),
            bg="#f8fafc", fg="#24364b", relief="flat", padx=14, pady=12
        )
        box.pack(fill="both", expand=True, pady=(12, 0))
        box.insert("1.0", description)
        box.configure(state="disabled")

    def build_text_scanner(self, tab, prompt, result_attr, scan_type):
        tk.Label(
            tab, text=prompt, font=("Segoe UI", 11, "bold"),
            bg="white", fg="#142b4a"
        ).pack(anchor="w")
        entry = scrolledtext.ScrolledText(
            tab, height=12, wrap="word", font=("Consolas", 10),
            padx=10, pady=10
        )
        entry.pack(fill="both", expand=True, pady=10)
        setattr(self, f"{scan_type}_input", entry)

        result = scrolledtext.ScrolledText(
            tab, height=9, wrap="word", font=("Segoe UI", 10),
            bg="#f6f8fb", padx=10, pady=8
        )
        result.pack(fill="both", expand=True)
        result.insert("1.0", "Scan results will appear here.")
        result.configure(state="disabled")
        setattr(self, result_attr, result)

        ttk.Button(
            tab, text="Scan Now", style="Action.TButton",
            command=lambda: self.run_text_scan(scan_type)
        ).pack(anchor="e", pady=(10, 0))

    def show_result(self, widget, content):
        widget.configure(state="normal")
        widget.delete("1.0", "end")
        widget.insert("1.0", content)
        widget.configure(state="disabled")

    def run_text_scan(self, scan_type):
        widget = getattr(self, f"{scan_type}_input")
        content = widget.get("1.0", "end").strip()
        if not content:
            messagebox.showinfo("Input required", "Please paste some text first.")
            return
        level, findings = analyse_text(content)
        report = [
            f"{scan_type.upper()} SCAN REPORT",
            "=" * 42,
            f"Risk indication: {level}",
            "",
            "Findings:"
        ]
        report.extend(f"• {finding}" for finding in findings)
        report += [
            "",
            "Recommended action:",
            "• Do not share passwords, OTPs, PINs, or banking details.",
            "• Verify the sender using an official contact method.",
            "• Do not open unexpected attachments or links.",
            "",
            "Reminder: this is a basic indicator check, not proof of fraud."
        ]
        self.show_result(getattr(self, f"{scan_type}_result"), "\n".join(report))

    def build_file_tab(self):
        tk.Label(
            self.file_tab, text="Choose a file for read-only inspection",
            font=("Segoe UI", 11, "bold"), bg="white", fg="#142b4a"
        ).pack(anchor="w")
        tk.Label(
            self.file_tab,
            text="The file is not opened as a program, changed, deleted, or uploaded.",
            bg="white", fg="#52657d", font=("Segoe UI", 9)
        ).pack(anchor="w", pady=(4, 12))
        ttk.Button(
            self.file_tab, text="Choose File and Scan",
            style="Action.TButton", command=self.scan_file
        ).pack(anchor="w")
        self.file_path_label = tk.Label(
            self.file_tab, text="No file selected", bg="white",
            fg="#52657d", wraplength=780, justify="left"
        )
        self.file_path_label.pack(anchor="w", pady=12)
        self.file_result = scrolledtext.ScrolledText(
            self.file_tab, height=19, wrap="word", font=("Segoe UI", 10),
            bg="#f6f8fb", padx=10, pady=10
        )
        self.file_result.pack(fill="both", expand=True)
        self.file_result.insert("1.0", "File scan report will appear here.")
        self.file_result.configure(state="disabled")

    def scan_file(self):
        path = filedialog.askopenfilename(title="Select a file to inspect")
        if not path:
            return
        try:
            file_path = Path(path)
            size = file_path.stat().st_size
            digest = sha256_file(path)
            extension = file_path.suffix.lower()
            findings = []

            if extension in RISKY_EXTENSIONS:
                findings.append(
                    f"Potentially risky executable/script extension: {extension}"
                )
            if DOUBLE_EXTENSION_PATTERN.search(file_path.name):
                findings.append("Double extension pattern may disguise the real file type.")
            if size == 0:
                findings.append("The selected file is empty.")
            if size > 100 * 1024 * 1024:
                findings.append("Large file (over 100 MB); only metadata and hash were checked.")

            if extension in TEXT_EXTENSIONS and size <= MAX_TEXT_READ:
                try:
                    with open(path, "r", encoding="utf-8", errors="replace") as handle:
                        sample = handle.read(MAX_TEXT_READ)
                    text_level, text_findings = analyse_text(sample)
                    if text_level != "LOW" or any(
                        "No listed" not in item for item in text_findings
                    ):
                        findings.append("Text-content review:")
                        findings.extend(text_findings)
                except OSError as exc:
                    findings.append(f"Could not read text content: {exc}")
            elif extension not in TEXT_EXTENSIONS:
                findings.append(
                    "Content inspection skipped for this file type; "
                    "only basic metadata and SHA-256 were checked."
                )

            if not findings:
                findings.append("No listed warning patterns were detected.")

            report = [
                "FILE SCAN REPORT",
                "=" * 42,
                f"File name: {file_path.name}",
                f"File size: {size:,} bytes",
                f"Extension: {extension or '(none)'}",
                f"SHA-256: {digest}",
                "",
                "Findings:"
            ]
            report.extend(f"• {item}" for item in findings)
            report += [
                "",
                "Safety note:",
                "A file hash identifies file content; it does not prove the file is safe.",
                "Use trusted, updated antivirus software for a full security scan."
            ]
            self.file_path_label.configure(text=f"Selected: {path}")
            self.show_result(self.file_result, "\n".join(report))
        except (OSError, PermissionError) as exc:
            messagebox.showerror("File scan error", f"Could not inspect this file:\n{exc}")

    def build_tips(self):
        tips = (
            "CYBERSECURITY SAFETY TIPS\n\n"
            "1. Never share an OTP, password, PIN, or recovery code.\n"
            "2. Check the sender's full email address, not just the display name.\n"
            "3. Avoid clicking unexpected links in messages.\n"
            "4. Visit important websites by typing their official address yourself.\n"
            "5. Do not enable macros or run unexpected attachments.\n"
            "6. Keep your operating system, browser, and security software updated.\n"
            "7. Use unique passwords and multi-factor authentication where available.\n"
            "8. Back up important files regularly.\n"
            "9. If a message creates panic or demands immediate payment, pause and verify.\n"
            "10. Report suspected phishing to the relevant service or organization.\n\n"
            "REMEMBER\n"
            "No simple scanner can detect every scam or malicious file. "
            "Use multiple safety checks and ask a trusted adult or IT professional "
            "if you are unsure."
        )
        tk.Label(
            self.tips_tab, text="Stay Safe Online",
            font=("Segoe UI", 18, "bold"), bg="white", fg="#142b4a"
        ).pack(anchor="w")
        tk.Label(
            self.tips_tab, text=tips, justify="left", anchor="nw",
            wraplength=790, font=("Segoe UI", 11), bg="white", fg="#24364b"
        ).pack(fill="both", expand=True, pady=16)


def main():
    root = tk.Tk()
    CyberSafetyScanner(root)
    root.mainloop()


if __name__ == "__main__":
    main()
