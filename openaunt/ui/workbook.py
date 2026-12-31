"""Offline Excel export. External text is always an inline string, never a formula."""

import io
import re
from xml.sax.saxutils import escape
from zipfile import ZIP_DEFLATED, ZipFile

from .report import plain

MIME = "application/vnd.openxmlformats-officedocument.spreadsheetml.sheet"
SHEET = "http://schemas.openxmlformats.org/spreadsheetml/2006/main"
REL = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
PACKAGE = "http://schemas.openxmlformats.org/package/2006/relationships"


def _tables(report):
    meta, summary = report["meta"], report["summary"]
    yield "Summary", ["Metric", "Value"], [
        ("Name", meta["name"]), ("Scope", meta["scope"]), ("Generated", meta["generated"]),
        # Reports of earlier versions do not have all of what follows.
        ("What the grade rests on", summary.get("basis", "not recorded")),
        ("Grade", summary["grade"] or "Not graded"), ("Explanation", summary["sentence"]),
        *(("Incomplete", sentence) for sentence in summary.get("incomplete", [])),
        *summary["byStatus"].items(),
        *((row["what"], row["answer"]) for row in [*meta.get("done", []), *summary.get("figures", [])]),
    ]
    yield "Findings", ["ID", "Severity", "Status", "Title", "Asset", "Target", "Source", "Rule", "CWE", "OWASP",
                       "CVSS", "Observation", "Impact", "Remediation", "Key", "Controls", "Last evidence"], (
        (f["id"], f["severity"], f["status"], f["title"], f["asset"], f["target"], f["source"], f["rule"],
         f["cwe"], f["owasp"], (f["cvss"] or {}).get("score"), d["observed"], d["impact"], d["fix"], f["key"],
         ", ".join(d.get("controls", [])), f.get("asOf"))
        for f, d in zip(report["register"], report["details"])
    )
    yield "History", ["ID", "Time", "Status", "Note", "In the report of"], (
        (d["id"], event["time"], event["status"], event["note"], event.get("reported"))
        for d in report["details"] for event in d["history"]
    )
    yield "Requests", ["Site", "Method", "Address", "Status", "Seconds", "Error", "Made by", "Headers"], (
        (r["origin"], r["method"], r["address"], r["status"], r.get("seconds"), r["error"], r.get("by"), "\n".join(r.get("headers", [])))
        for r in report["evidence"]["requests"]
    )
    yield "Rules", ["Site", "Time", "Made by", "Rule", "Title", "Result", "Reason"], (
        (check["origin"], check["time"], check["by"], r["rule"], r["title"], r["result"], r["reason"])
        for check in report["evidence"].get("checks", []) for r in check["rules"]
    )
    found = report.get("discovery") or {}
    yield "Hosts", ["Host", "Status", "Category", "Addresses", "Provider", "Rules evaluated", "Open findings", "Notes"], (
        (h["name"], h["status"], h["category"], ", ".join(h["addresses"]), h["provider"], h["rules"], ", ".join(h["findings"]), "\n".join(h["notes"]))
        for h in found.get("attackSurface", {}).get("hosts", [])
    )
    yield "Email", ["Control", "Result", "What it means", "Records", "Remediation"], (
        (c["name"], c["result"], c["sentence"], "\n".join(c.get("records", [])), c.get("fix"))
        for c in found.get("email", {}).get("controls", [])
    )
    yield "Coverage", ["Area", "Method", "Coverage", "Result", "Notes"], (
        (r["area"], r["how"], r["coverage"], r["result"], "\n".join(r["notes"])) for r in summary["checked"]
    )


def _cell(value):
    if type(value) in (int, float):
        return f'<c t="n"><v>{value}</v></c>'
    # Two that XML does not allow are left then.
    text = re.sub("[\ufffe\uffff]", "", plain(value or ""))
    return f'<c t="inlineStr"><is><t xml:space="preserve">{escape(text[:32767])}</t></is></c>'


def _sheet(archive, index, columns, rows):
    with archive.open(f"xl/worksheets/sheet{index}.xml", "w") as stream:
        def write(text):
            stream.write(text.encode("utf-8"))

        write(f'<worksheet xmlns="{SHEET}"><sheetViews><sheetView workbookViewId="0">'
              '<pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/>'
              '</sheetView></sheetViews><cols>')
        for i, title in enumerate(columns, 1):
            width = 48 if title in ("Observation", "Impact", "Remediation", "Value", "Title", "Address", "Note") else 24
            write(f'<col min="{i}" max="{i}" width="{width}" customWidth="1"/>')
        write('</cols><sheetData><row>' + ''.join(map(_cell, columns)) + '</row>')
        count = 1
        for row in rows:
            count += 1
            if count > 1048576:
                raise ValueError("Excel row limit exceeded. Use JSON or narrow the report scope.")
            write('<row>' + ''.join(map(_cell, row)) + '</row>')
        write(f'</sheetData><autoFilter ref="A1:{chr(64 + len(columns))}{count}"/></worksheet>')


def workbook(report: dict) -> bytes:
    output = io.BytesIO()
    with ZipFile(output, "w", compression=ZIP_DEFLATED) as archive:
        archive.writestr("_rels/.rels", f'<Relationships xmlns="{PACKAGE}"><Relationship Id="rId1" '
                         f'Type="{REL}/officeDocument" Target="xl/workbook.xml"/></Relationships>')
        content = ['<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">',
                   '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>',
                   '<Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/>']
        sheets, links = [], []
        for i, (name, columns, rows) in enumerate(_tables(report), 1):
            _sheet(archive, i, columns, rows)
            sheets.append(f'<sheet name="{name}" sheetId="{i}" r:id="rId{i}"/>')
            links.append(f'<Relationship Id="rId{i}" Type="{REL}/worksheet" Target="worksheets/sheet{i}.xml"/>')
            content.append(f'<Override PartName="/xl/worksheets/sheet{i}.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>')
        archive.writestr("[Content_Types].xml", "".join(content) + "</Types>")
        archive.writestr("xl/workbook.xml", f'<workbook xmlns="{SHEET}" xmlns:r="{REL}"><sheets>{"".join(sheets)}</sheets></workbook>')
        archive.writestr("xl/_rels/workbook.xml.rels", f'<Relationships xmlns="{PACKAGE}">{"".join(links)}</Relationships>')
    return output.getvalue()
