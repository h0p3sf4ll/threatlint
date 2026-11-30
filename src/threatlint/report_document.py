"""The shareable report document: a PDF rendered from the Markdown report.

Reports from runs before PDF export are Word files; they are still accepted wherever an existing report is read,
attached, or replaced, so earlier attachments are recognised and cleaned up.
"""

from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

PDF_TYPE = "application/pdf"
DOCX_TYPE = "application/vnd.openxmlformats-officedocument.wordprocessingml.document"
EXTENSIONS = r"(?:pdf|docx)"  # Report document extensions accepted in attachment names.
SCRIPT = Path(__file__).resolve().parent / "data" / "scripts" / "md_to_pdf.py"


class DocumentError(RuntimeError):
    pass


def extension(name: str) -> str:
    return "docx" if str(name).lower().endswith(".docx") else "pdf"


def content_type(name: str) -> str:
    return DOCX_TYPE if extension(name) == "docx" else PDF_TYPE


def matches(name: str, content: bytes) -> bool:
    """The bytes are the document the name says: a PDF for .pdf, a Word (ZIP) file for .docx."""
    return content.startswith(b"PK") if extension(name) == "docx" else content.startswith(b"%PDF-")


def to_pdf(markdown_path: str, pdf_path: str, *, timeout: int = 180) -> str:
    """Render the Markdown report as a PDF with the bundled, dependency-free converter."""
    result = subprocess.run(
        [sys.executable, str(SCRIPT), str(markdown_path), str(pdf_path)],
        capture_output=True,
        text=True,
        timeout=timeout,
        check=False,
    )
    if result.returncode != 0 or not os.path.isfile(pdf_path) or not os.path.getsize(pdf_path):
        detail = (result.stderr.strip().splitlines() or ["failed"])[-1][:200]
        raise DocumentError(f"Could not render the PDF report: {detail}")
    return pdf_path
