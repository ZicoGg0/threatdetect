"""
File stripper.

Turns any uploaded file into readable text that the AI analyst (in n8n) can
reason about, plus a list of structural observations noticed along the way.

  scripts / text / HTML  -> decoded source with line numbers
  ZIP / JAR / APK        -> member list + contents of text members
  Office (docx/xlsm/doc) -> VBA macro source, document text, external links
  PDF                    -> page text, link targets, risky actions (JS, Launch)
  Windows executables    -> PE header, sections + entropy, imports, strings
  other binaries         -> printable strings
  images / media         -> data hidden after the end of the image
"""

import gzip
import io
import math
import re
import zipfile

MAX_CHARS = 120_000          # content budget sent to the AI
MEMBER_LIMIT = 2 * 1024 * 1024
MAX_MEMBERS = 100

EXEC_EXTS = {"exe", "dll", "scr", "com", "pif", "cpl", "sys", "msi", "bat", "cmd",
             "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "jar",
             "lnk", "reg", "sh", "elf", "apk", "app", "dmg", "iso", "msc"}
DOC_MEDIA_EXTS = {"pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "txt", "rtf",
                  "jpg", "jpeg", "png", "gif", "bmp", "mp3", "mp4", "avi", "mov",
                  "wav", "csv", "odt", "zip", "rar"}
TEXT_LABELS = {
    "py": "Python script", "pyw": "Python script", "js": "JavaScript", "mjs": "JavaScript",
    "ts": "TypeScript", "ps1": "PowerShell script", "psm1": "PowerShell module",
    "bat": "Windows batch script", "cmd": "Windows batch script", "vbs": "VBScript",
    "vbe": "Encoded VBScript", "wsf": "Windows Script File", "hta": "HTML Application (HTA)",
    "sh": "Shell script", "bash": "Shell script", "php": "PHP script", "rb": "Ruby script",
    "pl": "Perl script", "html": "HTML page", "htm": "HTML page", "svg": "SVG image (XML)",
    "xml": "XML document", "json": "JSON data", "txt": "Text file", "csv": "CSV data",
    "md": "Markdown text", "c": "C source", "cpp": "C++ source", "cs": "C# source",
    "java": "Java source", "go": "Go source", "rs": "Rust source", "reg": "Registry file",
    "ini": "Config file", "cfg": "Config file", "yml": "YAML config", "yaml": "YAML config",
    "rtf": "Rich Text document", "eml": "Email message", "url": "Internet shortcut",
}


# --------------------------------------------------------------------------- #
# helpers
# --------------------------------------------------------------------------- #
def _ext(name):
    return name.rsplit(".", 1)[-1].lower() if "." in name else ""


def _entropy(data):
    if not data:
        return 0.0
    counts = [0] * 256
    for b in data:
        counts[b] += 1
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in counts if c)


def _looks_text(data):
    sample = data[:8192]
    if sample.startswith((b"\xff\xfe", b"\xfe\xff", b"\xef\xbb\xbf")):
        return True
    if b"\x00" in sample:
        return False
    if not sample:
        return True
    ctrl = sum(1 for b in sample if b < 9 or 13 < b < 32)
    return ctrl / len(sample) < 0.05


def _decode(data):
    if data.startswith(b"\xef\xbb\xbf"):
        return data[3:].decode("utf-8", "replace")
    if data.startswith((b"\xff\xfe", b"\xfe\xff")):
        return data.decode("utf-16", "replace")
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return data.decode("cp1252", "replace")


def _numbered(text):
    lines = text.splitlines()
    width = len(str(len(lines)))
    return "\n".join(f"{i:>{width}}| {line}" for i, line in enumerate(lines, 1))


def _strings(data, min_len=6, limit=40_000):
    found, seen, total = [], set(), 0
    for m in re.finditer(rb"[\x20-\x7e]{%d,}" % min_len, data):
        s = m.group().decode("ascii")
        if s not in seen:
            seen.add(s); found.append(s); total += len(s) + 1
            if total > limit:
                break
    if total <= limit:
        for m in re.finditer(rb"(?:[\x20-\x7e]\x00){%d,}" % min_len, data):
            s = m.group().decode("utf-16le")
            if s not in seen:
                seen.add(s); found.append(s); total += len(s) + 1
                if total > limit:
                    break
    return "\n".join(found)


def _strip_xml(xml):
    text = re.sub(r"</w:p>|</a:p>|<w:br/>|</si>", "\n", xml)
    text = re.sub(r"<[^>]+>", "", text)
    return re.sub(r"\n{3,}", "\n\n", text).strip()


# --------------------------------------------------------------------------- #
# type detection
# --------------------------------------------------------------------------- #
def detect(name, data):
    ext = _ext(name)
    if data[:2] == b"MZ":
        return "pe", "Windows executable (PE)"
    if data[:4] == b"\x7fELF":
        return "binary", "Linux executable (ELF)"
    if data[:4] in (b"\xcf\xfa\xed\xfe", b"\xce\xfa\xed\xfe", b"\xca\xfe\xba\xbe", b"\xfe\xed\xfa\xcf"):
        return "binary", "macOS executable (Mach-O) or Java class"
    if data[:5] == b"%PDF-":
        return "pdf", "PDF document"
    if data[:4] == b"PK\x03\x04":
        head = data[:65536]
        if b"[Content_Types].xml" in head or ext in ("docx", "docm", "xlsx", "xlsm", "pptx", "pptm"):
            return "zip", "Office document (OOXML)"
        if b"AndroidManifest.xml" in head:
            return "zip", "Android app (APK)"
        if b"META-INF/" in head and ext == "jar":
            return "zip", "Java archive (JAR)"
        return "zip", "ZIP archive"
    if data[:8] == b"\xd0\xcf\x11\xe0\xa1\xb1\x1a\xe1":
        return "ole", "Legacy Office document / OLE file"
    if data[:4] == b"L\x00\x00\x00":
        return "binary", "Windows shortcut (LNK)"
    if data[:2] == b"\x1f\x8b":
        return "gzip", "GZIP compressed file"
    if data[:6] == b"7z\xbc\xaf\x27\x1c" or data[:4] == b"Rar!":
        return "archive", "7-Zip/RAR archive"
    if data[:8] == b"\x89PNG\r\n\x1a\n":
        return "media", "PNG image"
    if data[:3] == b"\xff\xd8\xff":
        return "media", "JPEG image"
    if data[:4] == b"GIF8":
        return "media", "GIF image"
    if data[4:8] == b"ftyp" or data[:4] in (b"RIFF", b"ID3\x03", b"OggS"):
        return "media", "Audio/video file"
    if _looks_text(data):
        return "text", TEXT_LABELS.get(ext, "Text / script file")
    return "binary", "Unknown binary file"


# --------------------------------------------------------------------------- #
# per-format extraction
# --------------------------------------------------------------------------- #
def _macros(name, data, parts, obs):
    try:
        from oletools.olevba import VBA_Parser
    except ImportError:
        return
    try:
        vba = VBA_Parser(name, data=data)
        if not vba.detect_vba_macros():
            vba.close()
            return
        obs.append("Document contains VBA macros")
        for _, stream, vba_name, code in vba.extract_macros():
            if code and code.strip():
                parts.append((f"VBA macro: {vba_name or stream}", _numbered(code)))
        flags = sorted({f"{kw} ({typ})" for typ, kw, _ in vba.analyze_macros()
                        if typ in ("AutoExec", "Suspicious", "IOC")})
        if flags:
            obs.append("Macro keywords flagged by olevba: " + ", ".join(flags[:25]))
        vba.close()
    except Exception as exc:  # parser errors on malformed docs are common
        obs.append(f"Macro extraction failed: {exc.__class__.__name__}")


def _zip(name, data, label, parts, obs):
    try:
        zf = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile:
        obs.append("Corrupt ZIP structure")
        parts.append(("Printable strings", _strings(data)))
        return
    infos = zf.infolist()
    listing = [f"{i.filename}  ({i.file_size} bytes{', ENCRYPTED' if i.flag_bits & 1 else ''})" for i in infos[:300]]
    parts.append((f"Archive members ({len(infos)})", "\n".join(listing)))

    if any(i.flag_bits & 1 for i in infos):
        obs.append("Archive has password-protected members (contents hidden from scanners)")
    risky = [i.filename for i in infos if _ext(i.filename) in EXEC_EXTS]
    if risky:
        obs.append("Archive contains executable or script files: " + ", ".join(risky[:15]))
    for i in infos:
        _name_checks(i.filename, obs, prefix=f"Archive member '{i.filename}': ")

    if label.startswith("Office"):
        _macros(name, data, parts, obs)
        for i in infos:
            n = i.filename
            if i.file_size > MEMBER_LIMIT:
                continue
            if n in ("word/document.xml", "xl/sharedStrings.xml") or re.match(r"ppt/slides/slide\d+\.xml$", n):
                xml = zf.read(n).decode("utf-8", "replace")
                if re.search(r"DDEAUTO|\bDDE\b", xml):
                    obs.append("Document contains a DDE field that can launch commands when opened")
                text = _strip_xml(xml)
                if text:
                    parts.append((f"Document text ({n})", text))
            elif n.endswith(".rels"):
                rels = zf.read(n).decode("utf-8", "replace")
                ext_links = re.findall(r'Target="([^"]+)"[^>]*TargetMode="External"', rels)
                if ext_links:
                    parts.append((f"External links ({n})", "\n".join(ext_links)))
                    if re.search(r"attachedTemplate|oleObject|frame", rels):
                        obs.append("Document loads an external template or object (remote template injection technique)")
        return

    budget = 0
    for i in infos[:MAX_MEMBERS]:
        if i.is_dir() or i.flag_bits & 1 or i.file_size > MEMBER_LIMIT:
            continue
        member = zf.read(i)
        budget += len(member)
        if budget > 20 * MEMBER_LIMIT:
            obs.append("Archive too large to read every member; remaining members skipped")
            break
        kind, mlabel = detect(i.filename, member)
        if kind == "text":
            parts.append((f"Archive member: {i.filename} [{mlabel}]", _numbered(_decode(member))))
        elif kind in ("pe", "binary"):
            parts.append((f"Archive member: {i.filename} [{mlabel}] printable strings",
                          _strings(member, limit=6000)))


def _pdf(data, parts, obs):
    raw = data.decode("latin-1")
    for key, desc in (("/JavaScript", "embedded JavaScript"), ("/JS", "JavaScript action"),
                      ("/OpenAction", "an action that runs when opened"), ("/AA", "automatic actions"),
                      ("/Launch", "a Launch action that can run programs"),
                      ("/EmbeddedFile", "embedded files"), ("/SubmitForm", "a form that submits data"),
                      ("/RichMedia", "rich media (Flash) content")):
        count = len(re.findall(re.escape(key) + r"(?![A-Za-z])", raw))
        if count:
            obs.append(f"PDF contains {desc} ({key} x{count})")
    js = re.findall(r"/JS\s*\((.{1,3000}?)\)\s*[/>]", raw, re.S)
    if js:
        parts.append(("PDF JavaScript (uncompressed)", "\n---\n".join(js[:10])))
    try:
        from pypdf import PdfReader
        reader = PdfReader(io.BytesIO(data))
        if reader.is_encrypted:
            obs.append("PDF is encrypted")
            try:
                reader.decrypt("")
            except Exception:
                pass
        pages, links = [], []
        for n, page in enumerate(reader.pages[:50], 1):
            try:
                t = page.extract_text() or ""
            except Exception:
                t = ""
            if t.strip():
                pages.append(f"--- page {n} ---\n{t.strip()}")
            for annot in page.get("/Annots") or []:
                try:
                    a = annot.get_object().get("/A") or {}
                    uri = a.get("/URI") if hasattr(a, "get") else None
                    if uri:
                        links.append(f"page {n}: {uri}")
                except Exception:
                    continue
        if links:
            parts.append(("PDF link targets", "\n".join(links[:100])))
        if pages:
            parts.append((f"PDF text ({len(reader.pages)} pages)", "\n\n".join(pages)))
        else:
            obs.append("PDF has no extractable text (may be image-only)")
    except Exception as exc:
        obs.append(f"PDF parsing failed: {exc.__class__.__name__}")
        parts.append(("Printable strings", _strings(data)))


def _pe(data, parts, obs):
    try:
        import pefile
        pe = pefile.PE(data=data, fast_load=False)
    except Exception as exc:
        obs.append(f"PE header could not be parsed ({exc.__class__.__name__})")
        parts.append(("Printable strings", _strings(data)))
        return
    info = []
    is_dll = bool(pe.FILE_HEADER.Characteristics & 0x2000)
    info.append(f"Type: {'DLL' if is_dll else 'EXE'}; machine 0x{pe.FILE_HEADER.Machine:x}; "
                f"subsystem {pe.OPTIONAL_HEADER.Subsystem}; compile timestamp {pe.FILE_HEADER.TimeDateStamp}")
    sec_dir = pe.OPTIONAL_HEADER.DATA_DIRECTORY[4]
    info.append("Authenticode signature: " + ("present" if sec_dir.Size else "NOT signed"))
    if not sec_dir.Size:
        obs.append("Executable is not digitally signed")
    overlay = pe.get_overlay_data_start_offset()
    extra = len(data) - overlay if overlay else 0
    if extra and sec_dir.Size and sec_dir.VirtualAddress >= overlay:
        extra -= sec_dir.Size  # the Authenticode signature lives in the overlay
    if extra > 1024:
        info.append(f"Overlay (data appended after the image): {extra} bytes")
        obs.append("Executable has appended overlay data (common for droppers/installers)")
    info.append("Sections:")
    for s in pe.sections:
        nm = s.Name.rstrip(b"\x00").decode("latin-1")
        ent = s.get_entropy()
        info.append(f"  {nm:<10} size={s.SizeOfRawData:<9} entropy={ent:.2f}")
        if ent > 7.2:
            obs.append(f"Section {nm} has very high entropy ({ent:.2f}): packed or encrypted code")
        if nm.upper().startswith(("UPX", ".ASPACK", ".THEMIDA", "MPRESS", ".PETITE")):
            obs.append(f"Packer section name found: {nm}")
    parts.append(("PE header", "\n".join(info)))
    imports = []
    for entry in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dll = entry.dll.decode("latin-1")
        funcs = [i.name.decode("latin-1") for i in entry.imports if i.name][:80]
        imports.append(f"{dll}: {', '.join(funcs)}")
    if imports:
        parts.append(("Imported functions", "\n".join(imports)))
    else:
        obs.append("Executable has no readable import table (packed or obfuscated)")
    pe.close()
    parts.append(("Printable strings", _strings(data)))


def _media(data, label, parts, obs):
    end = -1
    if label.startswith("PNG"):
        i = data.find(b"IEND")
        end = i + 8 if i != -1 else -1
    elif label.startswith("JPEG"):
        i = data.rfind(b"\xff\xd9")
        end = i + 2 if i != -1 else -1
    if end != -1 and len(data) - end > 64:
        tail = data[end:]
        obs.append(f"{len(tail)} bytes of hidden data appended after the end of the image")
        parts.append(("Data hidden after image end", _decode(tail) if _looks_text(tail) else _strings(tail)))
    else:
        parts.append(("Media file", f"{label}; no appended data found. Embedded readable strings:\n"
                      + _strings(data, min_len=10, limit=3000)))


def _name_checks(name, obs, prefix=""):
    if "‮" in name:
        obs.append(prefix + "filename contains a right-to-left override character used to fake the extension")
    pieces = name.lower().split(".")
    if len(pieces) >= 3 and pieces[-1] in EXEC_EXTS and pieces[-2] in DOC_MEDIA_EXTS:
        obs.append(prefix + f"double extension '.{pieces[-2]}.{pieces[-1]}' disguises an executable as a document")


# --------------------------------------------------------------------------- #
# entry point
# --------------------------------------------------------------------------- #
def extract(filename, data):
    parts, obs = [], []
    kind, label = detect(filename, data)
    ext = _ext(filename)

    _name_checks(filename, obs)
    if kind == "pe" and ext not in ("exe", "dll", "scr", "sys", "com", "cpl", "msi", "ocx", "efi"):
        obs.append(f"File is a Windows executable but is named '.{ext or 'no extension'}' (disguised executable)")
    if kind == "text" and ext in ("jpg", "jpeg", "png", "gif", "pdf", "docx", "xlsx", "mp4"):
        obs.append(f"File is named '.{ext}' but actually contains text/script content")

    if kind == "text":
        text = _decode(data)
        parts.append(("File content (line numbered)", _numbered(text)))
    elif kind == "zip":
        _zip(filename, data, label, parts, obs)
    elif kind == "ole":
        _macros(filename, data, parts, obs)
        parts.append(("Printable strings", _strings(data)))
    elif kind == "pdf":
        _pdf(data, parts, obs)
    elif kind == "pe":
        _pe(data, parts, obs)
    elif kind == "gzip":
        try:
            inner = gzip.decompress(data)[: 20 * MEMBER_LIMIT]
            ik, il = detect(filename[:-3] if filename.endswith(".gz") else filename, inner)
            parts.append((f"Decompressed content [{il}]",
                          _numbered(_decode(inner)) if ik == "text" else _strings(inner)))
        except Exception:
            obs.append("GZIP data could not be decompressed")
    elif kind == "media":
        _media(data, label, parts, obs)
    else:
        if kind == "archive":
            obs.append("7-Zip/RAR archives are not unpacked; only readable strings were checked")
        ent = _entropy(data[: 4 * 1024 * 1024])
        if ent > 7.5:
            obs.append(f"Content has very high entropy ({ent:.2f}): compressed or encrypted")
        parts.append(("Printable strings", _strings(data)))

    content = "\n\n".join(f"===== {title} =====\n{body}" for title, body in parts if body)
    truncated = len(content) > MAX_CHARS
    if truncated:
        content = content[:MAX_CHARS] + "\n\n[... content truncated ...]"
    if not content.strip():
        content = "[no readable content could be extracted]"
        obs.append("No readable content could be extracted")

    return {
        "file_type": label,
        "content": content,
        "truncated": truncated,
        "observations": obs,
        "sections": [title for title, body in parts if body],
    }
