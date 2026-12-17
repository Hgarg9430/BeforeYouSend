#!/usr/bin/env python3
"""
BeforeYouSend — "What the recipient can see that you can't."

A pre-send file checker. Drop in a file you are about to share and get a
report card of the hidden content a recipient could find: hidden sheets,
tracked deletions, speaker notes, comments, metadata, EXIF GPS, embedded
objects, sensitive ID patterns, and more.

100% local. Standard library only. Nothing is uploaded, ever.

Usage:
    python beforeyousend.py FILE [--clean OUT] [--json]

Exit code: 0 = no red findings, 1 = red findings present, 2 = error.

BeforeYouSend never promises a file is "100% safe". It shows you what the
recipient can see, so you can decide. Your original file is never modified.
"""

from __future__ import annotations

import argparse
import json
import re
import struct
import sys
import zipfile
from dataclasses import asdict, dataclass
from pathlib import Path
from xml.etree import ElementTree as ET

# --------------------------------------------------------------------------
# Findings
# --------------------------------------------------------------------------

SEVERITIES = ("red", "orange", "yellow", "green")
SEVERITY_ICON = {"red": "🔴", "orange": "🟠", "yellow": "🟡", "green": "🟢"}


@dataclass
class Finding:
    severity: str  # red | orange | yellow | green
    category: str  # e.g. "Hidden content", "Metadata", "Sensitive IDs"
    title: str
    detail: str = ""


def mask(value: str) -> str:
    """Mask a sensitive value for display: keep 2 chars each side."""
    value = value.strip()
    if len(value) <= 5:
        return value[:1] + "***"
    return f"{value[:2]}***{value[-2:]}"


# --------------------------------------------------------------------------
# Sensitive ID patterns (India-first, plus global basics)
# --------------------------------------------------------------------------

ID_PATTERNS: list[tuple[str, re.Pattern[str], str]] = [
    # (label, pattern, severity)
    ("GSTIN", re.compile(r"\b\d{2}[A-Z]{5}\d{4}[A-Z][1-9A-Z]Z[0-9A-Z]\b"), "red"),
    ("PAN", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"), "red"),
    ("IFSC", re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b"), "orange"),
    ("Aadhaar-like number", re.compile(r"\b[2-9]\d{3} \d{4} \d{4}\b"), "red"),
    ("Email address", re.compile(r"\b[\w.+-]+@[\w-]+\.[\w.]+\b"), "yellow"),
    ("Indian mobile number", re.compile(r"(?<!\d)(?:\+91[\s-]?)?[6-9]\d{9}(?!\d)"), "orange"),
    ("Long number (bank-account-like)", re.compile(r"(?<!\d)\d{11,18}(?!\d)"), "yellow"),
]


def scan_text_for_ids(text: str, where: str, findings: list[Finding]) -> None:
    """Scan a blob of text for sensitive ID patterns; values are masked."""
    if not text:
        return
    seen: set[tuple[str, str]] = set()
    for label, pattern, severity in ID_PATTERNS:
        for match in pattern.finditer(text):
            value = match.group(0)
            key = (label, value)
            if key in seen:
                continue
            seen.add(key)
            findings.append(
                Finding(
                    severity,
                    "Sensitive IDs",
                    f"{label} found in {where}",
                    f"Value (masked): {mask(value)}",
                )
            )


# --------------------------------------------------------------------------
# Small XML helpers (namespace-agnostic: match on local names)
# --------------------------------------------------------------------------


def local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_xml(data: bytes) -> ET.Element | None:
    try:
        return ET.fromstring(data)
    except ET.ParseError:
        return None


def find_all(root: ET.Element, name: str) -> list[ET.Element]:
    return [el for el in root.iter() if local(el.tag) == name]


def all_text(root: ET.Element) -> str:
    return " ".join(t for t in root.itertext() if t and t.strip())


def rels_map(zf: zipfile.ZipFile, part: str) -> dict[str, str]:
    """Map relationship Id -> Target for a part, e.g. xl/workbook.xml."""
    folder, _, name = part.rpartition("/")
    rels_part = f"{folder}/_rels/{name}.rels" if folder else f"_rels/{name}.rels"
    if rels_part not in zf.namelist():
        return {}
    root = parse_xml(zf.read(rels_part))
    if root is None:
        return {}
    return {el.get("Id", ""): el.get("Target", "") for el in find_all(root, "Relationship")}


def resolve_target(base_part: str, target: str) -> str:
    """Resolve a relationship target relative to its source part."""
    if target.startswith("/"):
        return target.lstrip("/")
    folder = base_part.rpartition("/")[0]
    parts: list[str] = []
    for chunk in f"{folder}/{target}".split("/"):
        if chunk == "..":
            if parts:
                parts.pop()
        elif chunk not in ("", "."):
            parts.append(chunk)
    return "/".join(parts)


# --------------------------------------------------------------------------
# Shared OOXML checks (XLSX / DOCX / PPTX are all zip + XML)
# --------------------------------------------------------------------------

METADATA_FIELDS = {
    "creator": "Author",
    "lastModifiedBy": "Last modified by",
    "title": "Title",
    "subject": "Subject",
    "keywords": "Keywords",
    "category": "Category",
    "description": "Description",
    "Company": "Company",
    "Manager": "Manager",
    "Template": "Template path/name",
}


def check_metadata(zf: zipfile.ZipFile, findings: list[Finding]) -> None:
    for part in ("docProps/core.xml", "docProps/app.xml", "docProps/custom.xml"):
        if part not in zf.namelist():
            continue
        root = parse_xml(zf.read(part))
        if root is None:
            continue
        for el in root.iter():
            name = local(el.tag)
            if name in METADATA_FIELDS and el.text and el.text.strip():
                findings.append(
                    Finding(
                        "orange",
                        "Metadata",
                        f"{METADATA_FIELDS[name]}: {el.text.strip()}",
                        f"Stored in {part}; visible to anyone who opens file properties.",
                    )
                )


def check_embedded_and_macros(zf: zipfile.ZipFile, findings: list[Finding]) -> None:
    for name in zf.namelist():
        low = name.lower()
        if low.endswith("vbaproject.bin"):
            findings.append(
                Finding("red", "Macros", "Macro project (vbaProject.bin) embedded",
                        "Macros travel with the file and can run code on the recipient's machine.")
            )
        elif "/embeddings/" in low or low.endswith((".ole", ".bin")) and "embeddings" in low:
            findings.append(
                Finding("orange", "Embedded objects", f"Embedded object: {name}",
                        "Embedded files can contain far more than what is shown on the page.")
            )


def check_external_rels(zf: zipfile.ZipFile, findings: list[Finding]) -> None:
    """External relationships: links to file paths, servers, other documents."""
    for name in zf.namelist():
        if not name.endswith(".rels"):
            continue
        root = parse_xml(zf.read(name))
        if root is None:
            continue
        for el in find_all(root, "Relationship"):
            if el.get("TargetMode") == "External":
                target = el.get("Target", "")
                rtype = el.get("Type", "").rsplit("/", 1)[-1]
                sev = "orange" if re.match(r"^[a-zA-Z]:[\\/]|^\\\\|^file:", target) else "yellow"
                findings.append(
                    Finding(sev, "External links", f"External {rtype}: {target}",
                            f"Referenced from {name}. Local paths leak your folder structure.")
                )


def scan_ooxml_text(zf: zipfile.ZipFile, findings: list[Finding]) -> None:
    """ID-pattern scan over the text-bearing XML parts."""
    text_parts = [
        n for n in zf.namelist()
        if n.endswith(".xml") and any(k in n for k in
           ("sharedStrings", "worksheets/", "document.xml", "slides/slide",
            "notesSlides/", "comments", "header", "footer"))
    ]
    for part in text_parts:
        root = parse_xml(zf.read(part))
        if root is not None:
            scan_text_for_ids(all_text(root), part, findings)


# --------------------------------------------------------------------------
# XLSX
# --------------------------------------------------------------------------


def check_xlsx(zf: zipfile.ZipFile, findings: list[Finding]) -> None:
    names = zf.namelist()
    workbook = parse_xml(zf.read("xl/workbook.xml")) if "xl/workbook.xml" in names else None

    if workbook is not None:
        for sheet in find_all(workbook, "sheet"):
            state = sheet.get("state", "visible")
            sheet_name = sheet.get("name", "?")
            if state == "veryHidden":
                findings.append(Finding(
                    "red", "Hidden content",
                    f"Very-hidden sheet: “{sheet_name}”",
                    "Very-hidden sheets don't even appear in Excel's Unhide list, "
                    "but the recipient can open them with one line of code."))
            elif state == "hidden":
                findings.append(Finding(
                    "red", "Hidden content",
                    f"Hidden sheet: “{sheet_name}”",
                    "Hidden sheets are one right-click away for the recipient."))
        # Defined names pointing at other workbooks / file paths
        for dn in find_all(workbook, "definedName"):
            text = (dn.text or "")
            if "[" in text or re.search(r"[a-zA-Z]:[\\/]", text):
                findings.append(Finding(
                    "orange", "External links",
                    f"Defined name “{dn.get('name', '?')}” points outside this file",
                    f"Refers to: {text}"))
        if find_all(workbook, "externalReference"):
            findings.append(Finding(
                "orange", "External links", "External workbook references present",
                "Linked workbooks reveal file paths and can pull in outside data."))

    # Hidden rows / columns, data validations
    hidden_rows = hidden_cols = validations = 0
    for part in names:
        if re.match(r"xl/worksheets/sheet\d+\.xml$", part):
            root = parse_xml(zf.read(part))
            if root is None:
                continue
            hidden_rows += sum(1 for r in find_all(root, "row") if r.get("hidden") == "1")
            hidden_cols += sum(1 for c in find_all(root, "col") if c.get("hidden") == "1")
            validations += len(find_all(root, "dataValidation"))
    if hidden_rows:
        findings.append(Finding("orange", "Hidden content",
                                f"{hidden_rows} hidden row(s)",
                                "Hidden rows are fully readable by the recipient."))
    if hidden_cols:
        findings.append(Finding("orange", "Hidden content",
                                f"{hidden_cols} hidden column(s)",
                                "Hidden columns are fully readable by the recipient."))
    if validations:
        findings.append(Finding("yellow", "Hidden content",
                                f"{validations} data validation rule(s)",
                                "Dropdown lists can reveal values you didn't intend to share."))

    comments = [n for n in names if re.match(r"xl/(comments\d*|threadedComments/.*)\.xml$", n)]
    for part in comments:
        root = parse_xml(zf.read(part))
        text = all_text(root) if root is not None else ""
        findings.append(Finding("red", "Comments", f"Cell comments present ({part})",
                                f"Comment text: {text[:300]}" if text else ""))

    check_metadata(zf, findings)
    check_embedded_and_macros(zf, findings)
    check_external_rels(zf, findings)
    scan_ooxml_text(zf, findings)


# --------------------------------------------------------------------------
# DOCX
# --------------------------------------------------------------------------


def check_docx(zf: zipfile.ZipFile, findings: list[Finding]) -> None:
    names = zf.namelist()
    doc = parse_xml(zf.read("word/document.xml")) if "word/document.xml" in names else None
    if doc is not None:
        deletions = find_all(doc, "del")
        insertions = find_all(doc, "ins")
        if deletions:
            deleted_text = " ".join(all_text(d) for d in deletions)[:300]
            findings.append(Finding(
                "red", "Tracked changes",
                f"{len(deletions)} tracked deletion(s) still in the file",
                f"Deleted text is still readable: {deleted_text}"))
        if insertions:
            findings.append(Finding(
                "orange", "Tracked changes",
                f"{len(insertions)} tracked insertion(s)",
                "Insertions reveal who edited what, and when."))
        vanish = [el for el in find_all(doc, "vanish")]
        if vanish:
            findings.append(Finding(
                "red", "Hidden content",
                f"{len(vanish)} run(s) of hidden text (w:vanish)",
                "Hidden text is invisible on screen but present in the file."))
        if find_all(doc, "commentRangeStart"):
            findings.append(Finding("orange", "Comments",
                                    "Comment anchors in document body", ""))

    for part in names:
        if part == "word/comments.xml":
            root = parse_xml(zf.read(part))
            text = all_text(root) if root is not None else ""
            findings.append(Finding("red", "Comments", "Comments present",
                                    f"Comment text: {text[:300]}" if text else ""))
        elif re.match(r"word/(header|footer)\d*\.xml$", part):
            root = parse_xml(zf.read(part))
            text = all_text(root) if root is not None else ""
            if text:
                findings.append(Finding("yellow", "Headers/footers",
                                        f"{part} contains text",
                                        f"Text: {text[:200]}"))

    check_metadata(zf, findings)
    check_embedded_and_macros(zf, findings)
    check_external_rels(zf, findings)
    scan_ooxml_text(zf, findings)


# --------------------------------------------------------------------------
# PPTX
# --------------------------------------------------------------------------


def check_pptx(zf: zipfile.ZipFile, findings: list[Finding]) -> None:
    names = zf.namelist()
    notes = [n for n in names if re.match(r"ppt/notesSlides/notesSlide\d+\.xml$", n)]
    for part in notes:
        root = parse_xml(zf.read(part))
        text = all_text(root) if root is not None else ""
        # Notes placeholders also carry the slide number; only flag real text.
        if len(text) > 3:
            findings.append(Finding(
                "red", "Speaker notes", f"Speaker notes in {part}",
                f"Notes text: {text[:300]}"))
    for part in names:
        if re.match(r"ppt/slides/slide\d+\.xml$", part):
            root = parse_xml(zf.read(part))
            if root is not None and root.get("show") == "0":
                findings.append(Finding(
                    "red", "Hidden content", f"Hidden slide: {part}",
                    "Hidden slides don't present, but the recipient can unhide them."))
        elif re.match(r"ppt/comments/.*\.xml$", part):
            root = parse_xml(zf.read(part))
            text = all_text(root) if root is not None else ""
            findings.append(Finding("red", "Comments", f"Slide comments in {part}",
                                    f"Comment text: {text[:300]}" if text else ""))

    check_metadata(zf, findings)
    check_embedded_and_macros(zf, findings)
    check_external_rels(zf, findings)
    scan_ooxml_text(zf, findings)


# --------------------------------------------------------------------------
# PDF (raw-byte heuristics; no external parser)
# --------------------------------------------------------------------------


def check_pdf(data: bytes, findings: list[Finding]) -> None:
    text = data.decode("latin-1", errors="ignore")
    for field, label in (("Author", "Author"), ("Title", "Title"),
                         ("Producer", "Producer software"), ("Creator", "Creator software")):
        m = re.search(rf"/{field}\s*\(([^)]*)\)", text)
        if m and m.group(1).strip():
            findings.append(Finding("orange", "Metadata",
                                    f"{label}: {m.group(1).strip()}",
                                    "Stored in the PDF info dictionary."))
    if "/EmbeddedFiles" in text or "/EF" in text:
        findings.append(Finding("red", "Attachments",
                                "Embedded file attachment(s) in PDF",
                                "Attachments travel inside the PDF, invisible on the page."))
    if "/JavaScript" in text or re.search(r"/JS\s", text):
        findings.append(Finding("red", "JavaScript", "JavaScript embedded in PDF",
                                "PDF JavaScript can run when the recipient opens the file."))
    if "/OCProperties" in text:
        findings.append(Finding("orange", "Layers", "PDF layers (optional content) present",
                                "Hidden layers can contain content that isn't displayed."))
    if "/Launch" in text:
        findings.append(Finding("red", "Actions", "Launch action in PDF",
                                "Launch actions can open external programs/files."))
    # Extract literal strings from content streams for a basic ID scan.
    strings = " ".join(re.findall(r"\(([^()]{4,})\)\s*Tj", text))
    scan_text_for_ids(strings, "extractable PDF text", findings)
    findings.append(Finding(
        "yellow", "Limitations",
        "PDF redaction check is heuristic in v1",
        "Text under black rectangles is on the roadmap; visually verify redactions."))


# --------------------------------------------------------------------------
# Images (EXIF)
# --------------------------------------------------------------------------

EXIF_TAGS = {0x010F: "Camera make", 0x0110: "Camera model", 0x0131: "Software",
             0x0132: "Date/time", 0x013B: "Artist/author", 0x8298: "Copyright",
             0x9003: "Original date/time"}


def _parse_tiff(tiff: bytes, findings: list[Finding]) -> None:
    if len(tiff) < 8:
        return
    endian = "<" if tiff[:2] == b"II" else ">"
    try:
        ifd0_off = struct.unpack_from(endian + "I", tiff, 4)[0]

        def read_ifd(offset: int) -> list[tuple[int, int, int, int]]:
            entries = []
            if offset + 2 > len(tiff):
                return entries
            count = struct.unpack_from(endian + "H", tiff, offset)[0]
            for i in range(count):
                pos = offset + 2 + i * 12
                if pos + 12 > len(tiff):
                    break
                tag, typ, num = struct.unpack_from(endian + "HHI", tiff, pos)
                entries.append((tag, typ, num, pos + 8))
            return entries

        def ascii_value(typ: int, num: int, val_off: int) -> str:
            if typ != 2:  # ASCII
                return ""
            if num <= 4:
                raw = tiff[val_off:val_off + num]
            else:
                ptr = struct.unpack_from(endian + "I", tiff, val_off)[0]
                raw = tiff[ptr:ptr + num]
            return raw.split(b"\x00")[0].decode("utf-8", errors="ignore").strip()

        for tag, typ, num, val_off in read_ifd(ifd0_off):
            if tag == 0x8825:  # GPS IFD pointer
                findings.append(Finding(
                    "red", "EXIF", "GPS location data in photo",
                    "The recipient can extract where this photo was taken."))
            elif tag == 0x8769:  # Exif IFD
                ptr = struct.unpack_from(endian + "I", tiff, val_off)[0]
                for t2, ty2, n2, v2 in read_ifd(ptr):
                    if t2 in EXIF_TAGS:
                        val = ascii_value(ty2, n2, v2)
                        if val:
                            findings.append(Finding("orange", "EXIF",
                                                    f"{EXIF_TAGS[t2]}: {val}", ""))
            elif tag in EXIF_TAGS:
                val = ascii_value(typ, num, val_off)
                if val:
                    findings.append(Finding("orange", "EXIF",
                                            f"{EXIF_TAGS[tag]}: {val}", ""))
    except (struct.error, IndexError):
        findings.append(Finding("yellow", "EXIF", "EXIF present but could not be fully parsed", ""))


def check_jpeg(data: bytes, findings: list[Finding]) -> None:
    pos = 2
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            break
        marker = data[pos + 1]
        if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
            pos += 2
            continue
        length = struct.unpack_from(">H", data, pos + 2)[0]
        segment = data[pos + 4:pos + 2 + length]
        if marker == 0xE1 and segment.startswith(b"Exif\x00\x00"):
            _parse_tiff(segment[6:], findings)
            return
        if marker == 0xDA:  # start of scan
            break
        pos += 2 + length


def check_png(data: bytes, findings: list[Finding]) -> None:
    pos = 8
    while pos + 12 <= len(data):
        length = struct.unpack_from(">I", data, pos)[0]
        ctype = data[pos + 4:pos + 8]
        chunk = data[pos + 8:pos + 8 + length]
        if ctype in (b"tEXt", b"iTXt", b"zTXt"):
            key = chunk.split(b"\x00")[0].decode("latin-1", errors="ignore")
            findings.append(Finding("orange", "Metadata",
                                    f"PNG text chunk: {key}",
                                    "Text chunks can carry author/software/creation details."))
        elif ctype == b"eXIf":
            findings.append(Finding("orange", "EXIF", "EXIF data embedded in PNG", ""))
            _parse_tiff(chunk, findings)
        elif ctype == b"tIME":
            findings.append(Finding("yellow", "Metadata",
                                    "PNG modification timestamp present", ""))
        pos += 12 + length
        if ctype == b"IEND":
            break


# --------------------------------------------------------------------------
# CSV / ZIP
# --------------------------------------------------------------------------


def check_csv(data: bytes, findings: list[Finding]) -> None:
    text = data.decode("utf-8", errors="replace")
    lines = text.splitlines()
    if not lines:
        return
    header_cols = lines[0].count(",") + 1
    ragged = [i + 1 for i, ln in enumerate(lines[1:], start=1)
              if ln.strip() and ln.count(",") + 1 > header_cols]
    if ragged:
        findings.append(Finding(
            "orange", "Structure",
            f"{len(ragged)} row(s) have more columns than the header",
            f"Extra columns may hold data you didn't mean to share. Lines: {ragged[:10]}"))
    comments = [i + 1 for i, ln in enumerate(lines) if ln.lstrip().startswith("#")]
    if comments:
        findings.append(Finding("yellow", "Structure",
                                f"{len(comments)} comment line(s) starting with #",
                                f"Lines: {comments[:10]}"))
    scan_text_for_ids(text, "CSV content", findings)


def check_zip(zf: zipfile.ZipFile, findings: list[Finding]) -> None:
    for info in zf.infolist():
        name = info.filename
        low = name.lower()
        if name.startswith("__MACOSX/") or name.endswith(".DS_Store"):
            findings.append(Finding("yellow", "Archive",
                                    f"Hidden/system file in archive: {name}", ""))
        elif low.endswith((".exe", ".dll", ".bat", ".ps1", ".sh", ".msi", ".scr")):
            findings.append(Finding("red", "Archive",
                                    f"Executable in archive: {name}", ""))
        elif low.endswith((".xlsx", ".docx", ".pptx", ".xlsm", ".docm")):
            findings.append(Finding(
                "orange", "Archive",
                f"Office document inside archive: {name}",
                "Run BeforeYouSend on it separately — it may carry its own hidden content."))
        scan_text_for_ids(name, "a filename in the archive", findings)


# --------------------------------------------------------------------------
# Cleaning (OOXML only in v1; original file is never touched)
# --------------------------------------------------------------------------

MINIMAL_CORE = (
    b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    b'<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"'
    b' xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/"'
    b' xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance"/>'
)
MINIMAL_APP = (
    b'<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    b'<Properties xmlns="http://schemas.openxmlformats.org/officeDocument/2006/extended-properties"/>'
)

# Parts that are dropped outright during cleaning (plus their references).
DROP_PATTERNS = [
    re.compile(r"xl/comments\d*\.xml$"),
    re.compile(r"xl/threadedComments/.*\.xml$"),
    re.compile(r"xl/persons/.*\.xml$"),
    re.compile(r"xl/externalLinks/.*\.xml$"),
    re.compile(r"xl/calcChain\.xml$"),
    re.compile(r"word/comments\.xml$"),
    re.compile(r"ppt/comments/.*\.xml$"),
    re.compile(r"ppt/notesSlides/.*\.xml$"),
    re.compile(r"ppt/notesMasters/.*\.xml$"),
    re.compile(r".*/embeddings/.*"),
    re.compile(r".*/vbaProject\.bin$"),
    re.compile(r"xl/drawings/vmlDrawing\d*\.vml$"),  # comment anchors
]

R_NS = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
ET.register_namespace("r", R_NS)


def _strip_refs_to_dropped(zf: zipfile.ZipFile, dropped: set[str],
                           overrides: dict[str, bytes]) -> None:
    """Remove relationship entries + content-type overrides pointing at dropped parts."""
    for name in zf.namelist():
        if name in dropped:
            continue
        if name.endswith(".rels"):
            root = parse_xml(zf.read(name))
            if root is None:
                continue
            source = name.replace("/_rels/", "/").removesuffix(".rels")
            changed = False
            for el in list(root):
                target = resolve_target(source, el.get("Target", ""))
                if target in dropped:
                    root.remove(el)
                    changed = True
            if changed:
                overrides[name] = ET.tostring(root, xml_declaration=True, encoding="UTF-8")
        elif name == "[Content_Types].xml":
            root = parse_xml(zf.read(name))
            if root is None:
                continue
            changed = False
            for el in list(root):
                part = (el.get("PartName") or "").lstrip("/")
                if part in dropped:
                    root.remove(el)
                    changed = True
            if changed:
                overrides[name] = ET.tostring(root, xml_declaration=True, encoding="UTF-8")


def clean_ooxml(src: Path, out: Path, kind: str) -> list[str]:
    """Write a cleaned copy. Returns human-readable notes about what was done."""
    notes: list[str] = []
    zf = zipfile.ZipFile(src)
    names = zf.namelist()
    dropped: set[str] = set()
    overrides: dict[str, bytes] = {}

    for name in names:
        if any(p.search(name) for p in DROP_PATTERNS):
            dropped.add(name)
    if dropped:
        notes.append(f"Removed {len(dropped)} part(s): comments/notes/external links/"
                     "macros/embedded objects/calc chain.")

    # Metadata -> minimal empty versions (keeps package valid).
    if "docProps/core.xml" in names:
        overrides["docProps/core.xml"] = MINIMAL_CORE
        notes.append("Cleared core metadata (author, title, dates).")
    if "docProps/app.xml" in names:
        overrides["docProps/app.xml"] = MINIMAL_APP
        notes.append("Cleared app metadata (company, manager, template).")
    if "docProps/custom.xml" in names:
        dropped.add("docProps/custom.xml")
        notes.append("Removed custom document properties.")

    if kind == "xlsx":
        notes += _clean_xlsx(zf, dropped, overrides)
    elif kind == "docx":
        notes += _clean_docx(zf, overrides)
    elif kind == "pptx":
        notes += _clean_pptx(zf, dropped, overrides)

    _strip_refs_to_dropped(zf, dropped, overrides)

    with zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as dst:
        for item in zf.infolist():
            if item.filename in dropped:
                continue
            data = overrides.get(item.filename, zf.read(item.filename))
            dst.writestr(item.filename, data)
    return notes


def _clean_xlsx(zf, dropped, overrides) -> list[str]:
    notes = []
    if "xl/workbook.xml" not in zf.namelist():
        return notes
    wb = parse_xml(zf.read("xl/workbook.xml"))
    rels = rels_map(zf, "xl/workbook.xml")
    removed_sheets = []
    for sheets_el in find_all(wb, "sheets"):
        for sheet in list(sheets_el):
            if sheet.get("state", "visible") != "visible":
                rid = sheet.get(f"{{{R_NS}}}id", "")
                target = resolve_target("xl/workbook.xml", rels.get(rid, ""))
                if target:
                    dropped.add(target)
                    # The sheet's own rels file goes too.
                    folder, _, fname = target.rpartition("/")
                    dropped.add(f"{folder}/_rels/{fname}.rels")
                removed_sheets.append(sheet.get("name", "?"))
                sheets_el.remove(sheet)
    if removed_sheets:
        notes.append(f"Removed hidden sheet(s): {', '.join(removed_sheets)}.")
    # External references + defined names pointing outside / at removed sheets.
    for el in find_all(wb, "externalReferences"):
        for parent in wb.iter():
            if el in list(parent):
                parent.remove(el)
    for dns in find_all(wb, "definedNames"):
        for dn in list(dns):
            text = dn.text or ""
            if "[" in text or any(s in text for s in removed_sheets):
                dns.remove(dn)
    overrides["xl/workbook.xml"] = ET.tostring(wb, xml_declaration=True, encoding="UTF-8")

    # Delete hidden rows; unhide hidden columns (content becomes visible —
    # deleting columns would corrupt cell references, so we surface instead).
    rows_deleted = cols_unhidden = 0
    for part in zf.namelist():
        if part in dropped or not re.match(r"xl/worksheets/sheet\d+\.xml$", part):
            continue
        root = parse_xml(zf.read(part))
        if root is None:
            continue
        changed = False
        for parent in root.iter():
            for child in list(parent):
                if local(child.tag) == "row" and child.get("hidden") == "1":
                    parent.remove(child)
                    rows_deleted += 1
                    changed = True
                elif local(child.tag) == "legacyDrawing":
                    parent.remove(child)  # comment drawing anchor
                    changed = True
        for col in find_all(root, "col"):
            if col.get("hidden") == "1":
                del col.attrib["hidden"]
                cols_unhidden += 1
                changed = True
        if changed:
            overrides[part] = ET.tostring(root, xml_declaration=True, encoding="UTF-8")
    if rows_deleted:
        notes.append(f"Deleted {rows_deleted} hidden row(s). "
                     "Note: formulas referencing shifted rows are not adjusted.")
    if cols_unhidden:
        notes.append(f"Unhid {cols_unhidden} hidden column(s) so nothing stays hidden — "
                     "review their content before sending.")

    # Rebuild sharedStrings from ONLY the surviving sheets. Without this,
    # strings from a removed hidden sheet (PANs, account numbers) would
    # still be sitting in the cleaned file — the exact leak we exist to stop.
    if "xl/sharedStrings.xml" in zf.namelist():
        sst = parse_xml(zf.read("xl/sharedStrings.xml"))
        if sst is not None:
            old_strings = [all_text(si) for si in sst if local(si.tag) == "si"]
            sheet_parts = [p for p in zf.namelist()
                           if p not in dropped
                           and re.match(r"xl/worksheets/sheet\d+\.xml$", p)]
            roots = {}
            used: list[int] = []
            for part in sheet_parts:
                data = overrides.get(part, zf.read(part))
                root = parse_xml(data)
                roots[part] = root
                if root is None:
                    continue
                for cell in find_all(root, "c"):
                    if cell.get("t") == "s":
                        v = next((c for c in cell if local(c.tag) == "v"), None)
                        if v is not None and v.text and v.text.strip().isdigit():
                            idx = int(v.text)
                            if idx not in used:
                                used.append(idx)
            remap = {old: new for new, old in enumerate(used)}
            for part, root in roots.items():
                if root is None:
                    continue
                for cell in find_all(root, "c"):
                    if cell.get("t") == "s":
                        v = next((c for c in cell if local(c.tag) == "v"), None)
                        if v is not None and v.text and v.text.strip().isdigit():
                            v.text = str(remap[int(v.text)])
                overrides[part] = ET.tostring(root, xml_declaration=True,
                                              encoding="UTF-8")
            ns = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
            ET.register_namespace("", ns)
            new_sst = ET.Element(f"{{{ns}}}sst",
                                 {"count": str(len(used)),
                                  "uniqueCount": str(len(used))})
            for old in used:
                si = ET.SubElement(new_sst, f"{{{ns}}}si")
                t = ET.SubElement(si, f"{{{ns}}}t")
                t.text = old_strings[old]
            overrides["xl/sharedStrings.xml"] = ET.tostring(
                new_sst, xml_declaration=True, encoding="UTF-8")
            pruned = len(old_strings) - len(used)
            if pruned:
                notes.append(f"Pruned {pruned} unused shared string(s) left behind "
                             "by removed content.")
    return notes


def _clean_docx(zf, overrides) -> list[str]:
    notes = []
    if "word/document.xml" not in zf.namelist():
        return notes
    doc = parse_xml(zf.read("word/document.xml"))
    removed_del = accepted_ins = removed_hidden = 0

    def walk(parent: ET.Element) -> None:
        nonlocal removed_del, accepted_ins, removed_hidden
        for child in list(parent):
            name = local(child.tag)
            if name == "del":
                parent.remove(child)  # reject tracked deletions: text goes away
                removed_del += 1
            elif name == "ins":
                idx = list(parent).index(child)
                for grandchild in reversed(list(child)):
                    parent.insert(idx, grandchild)
                parent.remove(child)  # accept tracked insertions
                accepted_ins += 1
            elif name in ("commentRangeStart", "commentRangeEnd", "commentReference"):
                parent.remove(child)
            elif name == "r" and find_all(child, "vanish"):
                parent.remove(child)  # hidden-text run
                removed_hidden += 1
            else:
                walk(child)

    walk(doc)
    overrides["word/document.xml"] = ET.tostring(doc, xml_declaration=True, encoding="UTF-8")
    if removed_del:
        notes.append(f"Removed {removed_del} tracked deletion(s) (deleted text is gone).")
    if accepted_ins:
        notes.append(f"Accepted {accepted_ins} tracked insertion(s).")
    if removed_hidden:
        notes.append(f"Removed {removed_hidden} hidden-text run(s).")
    notes.append("Headers/footers were left as-is — review them in the report.")
    return notes


def _clean_pptx(zf, dropped, overrides) -> list[str]:
    notes = []
    if "ppt/presentation.xml" not in zf.namelist():
        return notes
    pres = parse_xml(zf.read("ppt/presentation.xml"))
    rels = rels_map(zf, "ppt/presentation.xml")
    removed = []
    for sld_id in find_all(pres, "sldId"):
        rid = sld_id.get(f"{{{R_NS}}}id", "")
        target = resolve_target("ppt/presentation.xml", rels.get(rid, ""))
        if target in zf.namelist():
            slide_root = parse_xml(zf.read(target))
            if slide_root is not None and slide_root.get("show") == "0":
                dropped.add(target)
                folder, _, fname = target.rpartition("/")
                dropped.add(f"{folder}/_rels/{fname}.rels")
                removed.append(target)
                for parent in pres.iter():
                    if sld_id in list(parent):
                        parent.remove(sld_id)
    if removed:
        notes.append(f"Removed {len(removed)} hidden slide(s).")
        overrides["ppt/presentation.xml"] = ET.tostring(
            pres, xml_declaration=True, encoding="UTF-8")
    notes.append("Speaker notes and comments removed (see part list).")
    return notes


# --------------------------------------------------------------------------
# Dispatch + reporting
# --------------------------------------------------------------------------

OOXML_KINDS = {".xlsx": "xlsx", ".xlsm": "xlsx", ".docx": "docx",
               ".docm": "docx", ".pptx": "pptx", ".pptm": "pptx"}


def scan(path: Path) -> tuple[str, list[Finding]]:
    ext = path.suffix.lower()
    data = path.read_bytes()
    findings: list[Finding] = []
    if ext in OOXML_KINDS:
        kind = OOXML_KINDS[ext]
        with zipfile.ZipFile(path) as zf:
            {"xlsx": check_xlsx, "docx": check_docx, "pptx": check_pptx}[kind](zf, findings)
        return kind, findings
    if ext == ".pdf":
        check_pdf(data, findings)
        return "pdf", findings
    if ext in (".jpg", ".jpeg"):
        check_jpeg(data, findings)
        return "jpeg", findings
    if ext == ".png":
        check_png(data, findings)
        return "png", findings
    if ext == ".csv":
        check_csv(data, findings)
        return "csv", findings
    if ext == ".zip":
        with zipfile.ZipFile(path) as zf:
            check_zip(zf, findings)
        return "zip", findings
    raise ValueError(f"Unsupported file type: {ext or '(none)'} — "
                     "supported: XLSX/DOCX/PPTX/PDF/JPG/PNG/CSV/ZIP")


def verdict(findings: list[Finding]) -> str:
    sevs = {f.severity for f in findings}
    if "red" in sevs:
        return "DO NOT SEND — red findings need your attention"
    if "orange" in sevs:
        return "REVIEW BEFORE SENDING"
    if findings:
        return "Minor findings — review, then send"
    return "No hidden content found by these checks"


def print_report(path: Path, kind: str, findings: list[Finding]) -> None:
    order = {s: i for i, s in enumerate(SEVERITIES)}
    findings = sorted(findings, key=lambda f: order[f.severity])
    print(f"\nBeforeYouSend — {path.name} ({kind})")
    print("Scanned locally. Nothing was uploaded. Original file untouched.\n")
    if not findings:
        print("🟢 No findings.")
    for f in findings:
        print(f"{SEVERITY_ICON[f.severity]} [{f.category}] {f.title}")
        if f.detail:
            print(f"     {f.detail}")
    counts = {s: sum(1 for f in findings if f.severity == s) for s in SEVERITIES}
    print(f"\n{len(findings)} finding(s): "
          + ", ".join(f"{counts[s]} {s}" for s in SEVERITIES if counts[s]))
    print(f"Verdict: {verdict(findings)}")
    print("BeforeYouSend shows what the recipient can see — it never promises "
          "a file is 100% safe.")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="beforeyousend",
        description="What the recipient can see that you can't. "
                    "100% local pre-send file checker.")
    parser.add_argument("file", help="File you are about to share")
    parser.add_argument("--clean", metavar="OUT",
                        help="Write a cleaned copy to OUT (XLSX/DOCX/PPTX only in v1)")
    parser.add_argument("--json", action="store_true", help="Output JSON")
    args = parser.parse_args(argv)

    path = Path(args.file)
    if not path.is_file():
        print(f"Error: {path} not found", file=sys.stderr)
        return 2
    try:
        kind, findings = scan(path)
    except (ValueError, zipfile.BadZipFile) as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 2

    clean_notes: list[str] = []
    if args.clean:
        if kind not in ("xlsx", "docx", "pptx"):
            print(f"Note: cleaning is report-only for {kind} in v1; no file written.",
                  file=sys.stderr)
        else:
            clean_notes = clean_ooxml(path, Path(args.clean), kind)

    if args.json:
        print(json.dumps({
            "file": path.name, "kind": kind, "verdict": verdict(findings),
            "findings": [asdict(f) for f in findings],
            "clean_notes": clean_notes,
        }, indent=2, ensure_ascii=False))
    else:
        print_report(path, kind, findings)
        if clean_notes:
            print(f"\nCleaned copy written to {args.clean}:")
            for note in clean_notes:
                print(f"  - {note}")
            print("Re-run BeforeYouSend on the cleaned copy to verify.")

    return 1 if any(f.severity == "red" for f in findings) else 0


if __name__ == "__main__":
    raise SystemExit(main())
