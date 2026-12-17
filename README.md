# BeforeYouSend

**What the recipient can see that you can't.**

**▶ Try it live: https://hgarg9430.github.io/BeforeYouSend/** — no install, runs entirely in your browser tab.

Drop a file you're about to share — Excel, Word, PowerPoint, PDF, photo, CSV, ZIP — and get an instant report card of the hidden content the recipient could find. Then download a cleaned copy.

**100% local.** The web app runs entirely in your browser; the CLI runs entirely on your machine. Nothing is uploaded, ever. That is the whole point: a tool that checks your confidential files should never see them on a server.

## Why this exists

In August 2023, the Police Service of Northern Ireland shared a spreadsheet in response to a freedom-of-information request. The visible sheet looked fine. A hidden tab contained the details of **9,483 staff members**. As reported at the time, the breach led to a **£750,000 fine** — and real fear for the people named.

No hacker was involved. Someone attached a file without knowing what else was inside it.

That file is not rare. Hidden sheets, tracked deletions that still read perfectly, speaker notes, comments saying *"do not share this"*, photo GPS coordinates, author metadata, embedded objects — ordinary files carry extraordinary amounts of invisible content. BeforeYouSend shows it to you **before** you hit send, while you can still do something about it.

## The 10-second demo

1. Open the web app (or run the CLI below).
2. Click **"Try the horror demo file"** — a synthetic salary summary that looks innocent.
3. Read the report: 🔴 very-hidden sheet with individual CTCs, PANs and bank accounts · 🔴 a comment saying *"Do NOT share raw sheet"* · 🟠 hidden row · 🟠 confidential metadata. Verdict: **DO NOT SEND**.
4. Click **Download cleaned copy**, re-scan it, watch it go green.

Want to open the horror file yourself? Generate it with [`demo/make_horror_file.py`](demo/make_horror_file.py) (see [Demo file](#demo-file) below) — the generated `.xlsx` is deliberately not committed to this repo. You'll see one innocent sheet; the raw salary sheet is in there too, invisible. All data is fake.

## What it checks

| Format | Checks |
|---|---|
| **XLSX** | Hidden sheets · **very-hidden sheets** (not even in Excel's Unhide list) · hidden rows/columns · cell comments · external workbook links · defined names pointing outside the file · macros (`vbaProject.bin`) · embedded objects · data-validation lists · metadata (author, company, title…) · sensitive ID patterns |
| **DOCX** | Tracked deletions (deleted text, still readable) · tracked insertions · comments · hidden text (`w:vanish`) · header/footer text · external links to file paths · embedded objects · metadata · ID patterns |
| **PPTX** | Speaker notes · hidden slides · comments · embedded objects · metadata · ID patterns |
| **PDF** | Author/producer/title metadata · embedded file attachments · JavaScript · layers (optional content) · launch actions · ID patterns in extractable text |
| **JPG / PNG** | EXIF GPS location · camera make/model · timestamps · author/software tags · PNG text chunks |
| **CSV** | Rows with extra columns beyond the header · comment lines · ID patterns |
| **ZIP** | Executables · nested Office documents (scan them separately!) · hidden/system files (`.DS_Store`, `__MACOSX`) · ID patterns in filenames |

**Sensitive ID patterns** (India-first, masked in every report): PAN, Aadhaar-like numbers, GSTIN, IFSC, Indian mobile numbers, bank-account-like long numbers, email addresses.

### Cleaning

For **XLSX / DOCX / PPTX**, BeforeYouSend writes a cleaned copy:

- hidden and very-hidden sheets, hidden slides, speaker notes, comments — **removed**
- tracked deletions — **removed** (the deleted text is actually gone); tracked insertions — accepted
- hidden text runs, hidden rows — **removed**; hidden columns — unhidden so nothing stays hidden (review them)
- macros, embedded objects, external links, calc chain — **removed**
- metadata — **cleared** to empty
- shared strings — **rebuilt from the surviving sheets only**, so values from a removed sheet don't linger in the file (this is the leak most "cleaners" miss)

Your original file is never modified. Other formats are report-only in v1.

> **Honest promise:** BeforeYouSend shows you what the recipient can see. It never claims a file is "100% safe" — no tool honestly can. Re-scan the cleaned copy, and use your judgement.

## Usage

### Web (no install)

Use the live version at **https://hgarg9430.github.io/BeforeYouSend/**, open `index.html` in any modern browser, or serve the folder with GitHub Pages / any static host. Drag, drop, read, clean. JSZip is inlined into the page, so it makes **zero network requests** and works fully offline — download the single HTML file and it runs with your Wi-Fi off. Your files never leave the tab.

### CLI (Python 3, standard library only)

```bash
python cli/beforeyousend.py Q3_Summary_for_client.xlsx
python cli/beforeyousend.py report.docx --clean report_cleaned.docx
python cli/beforeyousend.py photo.jpg --json
```

Exit code is `1` when red findings exist, so it drops straight into scripts and CI:

```bash
python cli/beforeyousend.py attachment.xlsx || echo "Not sending that."
```

### Demo file

```bash
python demo/make_horror_file.py     # regenerates demo/Q3_Summary_for_client.xlsx
python cli/beforeyousend.py demo/Q3_Summary_for_client.xlsx
```

## Privacy guarantee

- No uploads, no analytics, no tracking, no accounts.
- Web: all parsing happens in your browser tab.
- CLI: Python standard library only — read the source, it's one file.
- Sensitive values found in your files are **masked** in reports (`AB***4F`, never the full PAN).

## Roadmap

- [ ] PDF: text-under-black-rectangle (fake redaction) detection; cleaned PDF output
- [ ] Image cleaning (strip EXIF, keep the picture)
- [ ] More formats: ODS/ODT/ODP, RTF, EML/MSG attachments, HEIC
- [ ] Locale ID packs: US SSN, UK NI number, IBAN, credit cards (Luhn-checked) — contributions welcome
- [ ] XLSX: filtered-out rows, very-hidden defined names, external-link cached values
- [ ] DOCX: revision authors/dates summary, custom XML parts
- [ ] Batch mode: scan a whole folder before a data-room upload
- [ ] Browser extension / Outlook & Gmail add-in: check at the moment of attaching

## Contributing

Issues and PRs are welcome — especially new checks, new locale ID packs, and horror stories (anonymised!) of files that leaked more than their sender knew. The codebase is deliberately small and readable: one HTML file, one Python file, no build step.

If you add a check, add it to both the web app and the CLI, and include a synthetic test file that triggers it. Never commit real personal data — fake PANs only, please.

## License

MIT — see [LICENSE](LICENSE). Use it, fork it, ship it in your company. Just check your files before you send them.
