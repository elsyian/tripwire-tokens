"""Decoy generators.

Each generator registers a token in the :class:`~tripwire.registry.Registry`
and (optionally) writes a decoy artefact to disk that embeds the token.

All credentials produced here are *random* strings shaped like the real thing.
They are not valid for any real service and never will be: they only mean
something to the tripwire listener.
"""

from __future__ import annotations

import secrets
import string
import zipfile
from dataclasses import dataclass, field
from pathlib import Path
from typing import Callable, Dict, List, Optional, Union
from xml.sax.saxutils import escape, quoteattr

from tripwire.registry import Registry, Token, utc_now
from tripwire.watcher import snapshot

DEFAULT_BASE_URL = "http://127.0.0.1:8088"
PathLike = Union[str, Path]


@dataclass
class MadeToken:
    """Result of running a generator."""

    token: Token
    files: List[Path] = field(default_factory=list)
    notes: List[str] = field(default_factory=list)


def token_url(base_url: str, token_id: str, suffix: str = "") -> str:
    """Return the canonical trigger URL for ``token_id``."""
    return f"{base_url.rstrip('/')}/t/{token_id}{suffix}"


def _random(alphabet: str, length: int) -> str:
    return "".join(secrets.choice(alphabet) for _ in range(length))


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8", newline="\n")
    return path


def _watch_meta(path: Path) -> Dict[str, object]:
    """Baseline metadata that lets ``tripwire watch`` monitor a generated file too."""
    return {"watch": True, "baseline": snapshot(path, with_hash=True)}


# ---------------------------------------------------------------------------
# url
# ---------------------------------------------------------------------------
def _html_decoy(url: str, label: str) -> str:
    return f"""<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><title>{escape(label)}</title></head>
<body style="font-family: Segoe UI, Arial, sans-serif; max-width: 42rem; margin: 3rem auto;">
  <h1>{escape(label)}</h1>
  <p>This page moved to the new intranet. Please update your bookmarks.</p>
  <p>Credentials for the legacy portal are held by the IT service desk.</p>
  <img src={quoteattr(url)} width="1" height="1" alt="" style="position:absolute;left:-9999px">
</body>
</html>
"""


def _md_decoy(url: str, label: str) -> str:
    return f"""# {label}

> Internal - do not share outside the team.

Runbook and break-glass credentials have moved to the secure portal:

- Portal: [{url}]({url})
- Owner: IT Operations

![status]({url})
"""


def _url_shortcut(url: str) -> str:
    # Windows Internet Shortcut format (INI-style, CRLF line endings).
    return "[InternetShortcut]\r\nURL=" + url + "\r\nIconIndex=0\r\n"


def make_url(
    registry: Registry,
    label: str,
    base_url: str = DEFAULT_BASE_URL,
    output: Optional[PathLike] = None,
) -> MadeToken:
    """Create a URL token, optionally wrapped as ``.html``, ``.url`` or ``.md``.

    The wrapper is chosen from the output file extension; anything else gets
    the bare URL written to it.
    """
    token = registry.create_token("url", label)
    url = token_url(base_url, token.id)
    made = MadeToken(token, notes=[f"trigger URL: {url}"])
    if output:
        path = Path(output)
        ext = path.suffix.lower()
        if ext in (".html", ".htm"):
            body = _html_decoy(url, label)
        elif ext == ".url":
            body = _url_shortcut(url)
        elif ext == ".md":
            body = _md_decoy(url, label)
        else:
            body = url + "\n"
        if ext == ".url":
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(body.encode("utf-8"))
        else:
            _write(path, body)
        made.files.append(path)
        _record_path(registry, token, path)
    return made


def _record_path(registry: Registry, token: Token, path: Path, meta: Optional[Dict[str, object]] = None) -> None:
    """Attach the planted file's location (and optional watch baseline) to a token."""
    token.path = str(path.resolve())
    if meta:
        token.meta.update(meta)
    registry.set_location(token.id, token.path, token.meta)


# ---------------------------------------------------------------------------
# aws-creds
# ---------------------------------------------------------------------------
_AWS_ID_ALPHABET = string.ascii_uppercase + "234567"
_AWS_SECRET_ALPHABET = string.ascii_letters + string.digits + "+/"


def fake_aws_keypair() -> "tuple[str, str]":
    """Return a random (access key id, secret) pair in AWS *format* only."""
    return "AKIA" + _random(_AWS_ID_ALPHABET, 16), _random(_AWS_SECRET_ALPHABET, 40)


def make_aws_creds(
    registry: Registry,
    label: str,
    base_url: str = DEFAULT_BASE_URL,
    output: Optional[PathLike] = None,
    profile: str = "default",
) -> MadeToken:
    """Create a decoy ``~/.aws/credentials``-style file.

    Detection: the listener alerts when the access key id is presented in a
    SigV4 ``Authorization`` header or ``X-Amz-Credential`` query parameter,
    and ``tripwire watch`` alerts when the file itself is read or changed.
    """
    key_id, secret_key = fake_aws_keypair()
    endpoint = f"{base_url.rstrip('/')}/aws/"
    token = registry.create_token("aws-creds", label, secret=key_id,
                                  meta={"endpoint": endpoint})
    made = MadeToken(token, notes=[f"access key id: {key_id}",
                                   f"decoy endpoint: {endpoint}"])
    if output:
        path = _write(Path(output), (
            f"[{profile}]\n"
            f"aws_access_key_id = {key_id}\n"
            f"aws_secret_access_key = {secret_key}\n"
            f"region = eu-west-2\n"
        ))
        made.files.append(path)
        _record_path(registry, token, path, _watch_meta(path))
    return made


# ---------------------------------------------------------------------------
# api-key
# ---------------------------------------------------------------------------
def make_api_key(
    registry: Registry,
    label: str,
    base_url: str = DEFAULT_BASE_URL,
    output: Optional[PathLike] = None,
    prefix: str = "sk_int_",
) -> MadeToken:
    """Create a decoy API key in a ``.env``-style config file.

    The listener exposes ``/api/v1/*`` and alerts when the key is sent as a
    bearer token, ``X-API-Key`` header, basic-auth password or ``api_key``
    query parameter (on any path, in fact).
    """
    api_key = prefix + _random(string.ascii_letters + string.digits, 32)
    api_base = f"{base_url.rstrip('/')}/api/v1"
    token = registry.create_token("api-key", label, secret=api_key, meta={"endpoint": api_base})
    made = MadeToken(token, notes=[f"api key: {api_key}", f"decoy endpoint: {api_base}"])
    if output:
        path = _write(Path(output), (
            "# Internal billing service - production\n"
            f"BILLING_API_BASE={api_base}\n"
            f"BILLING_API_KEY={api_key}\n"
            "BILLING_TIMEOUT_SECONDS=30\n"
        ))
        made.files.append(path)
        _record_path(registry, token, path, _watch_meta(path))
    return made


# ---------------------------------------------------------------------------
# docx / xlsx (Office Open XML built by hand with zipfile)
# ---------------------------------------------------------------------------
_NS_R = "http://schemas.openxmlformats.org/officeDocument/2006/relationships"
_REL_IMAGE = _NS_R + "/image"
_XML_DECL = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n'


def _core_props(title: str) -> str:
    now = utc_now().replace("+00:00", "Z")
    return (
        _XML_DECL
        + '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
        'xmlns:dc="http://purl.org/dc/elements/1.1/" xmlns:dcterms="http://purl.org/dc/terms/" '
        'xmlns:xsi="http://www.w3.org/2001/XMLSchema-instance">'
        f"<dc:title>{escape(title)}</dc:title><dc:creator>Finance</dc:creator>"
        f'<dcterms:created xsi:type="dcterms:W3CDTF">{now}</dcterms:created>'
        f'<dcterms:modified xsi:type="dcterms:W3CDTF">{now}</dcterms:modified>'
        "</cp:coreProperties>"
    )


def _root_rels(main_part: str) -> str:
    return (
        _XML_DECL
        + '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        f'<Relationship Id="rId1" Type="{_NS_R}/officeDocument" Target="{main_part}"/>'
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/'
        'metadata/core-properties" Target="docProps/core.xml"/>'
        "</Relationships>"
    )


def _external_image_rels(url: str) -> str:
    return (
        _XML_DECL
        + '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        f'<Relationship Id="rIdTw1" Type="{_REL_IMAGE}" Target={quoteattr(url)} TargetMode="External"/>'
        "</Relationships>"
    )


_PIC_BODY = (
    '<a:blip r:link="rIdTw1"/><a:stretch><a:fillRect/></a:stretch>'
)
_PIC_SPPR = (
    '<a:xfrm><a:off x="0" y="0"/><a:ext cx="9525" cy="9525"/></a:xfrm>'
    '<a:prstGeom prst="rect"><a:avLst/></a:prstGeom>'
)


def _docx_document(title: str, paragraphs: List[str]) -> str:
    paras = "".join(
        f"<w:p><w:r><w:t xml:space=\"preserve\">{escape(p)}</w:t></w:r></w:p>" for p in paragraphs
    )
    drawing = (
        '<w:p><w:r><w:drawing><wp:inline distT="0" distB="0" distL="0" distR="0">'
        '<wp:extent cx="9525" cy="9525"/><wp:docPr id="1" name="Picture 1"/>'
        '<a:graphic><a:graphicData uri="http://schemas.openxmlformats.org/drawingml/2006/picture">'
        '<pic:pic><pic:nvPicPr><pic:cNvPr id="1" name="logo.gif"/><pic:cNvPicPr/></pic:nvPicPr>'
        f"<pic:blipFill>{_PIC_BODY}</pic:blipFill><pic:spPr>{_PIC_SPPR}</pic:spPr>"
        "</pic:pic></a:graphicData></a:graphic></wp:inline></w:drawing></w:r></w:p>"
    )
    return (
        _XML_DECL
        + '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main" '
        f'xmlns:r="{_NS_R}" '
        'xmlns:wp="http://schemas.openxmlformats.org/drawingml/2006/wordprocessingDrawing" '
        'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" '
        'xmlns:pic="http://schemas.openxmlformats.org/drawingml/2006/picture">'
        "<w:body>"
        f'<w:p><w:pPr><w:pStyle w:val="Title"/></w:pPr><w:r><w:rPr><w:b/><w:sz w:val="36"/></w:rPr>'
        f"<w:t>{escape(title)}</w:t></w:r></w:p>"
        f"{paras}{drawing}"
        '<w:sectPr><w:pgSz w:w="11906" w:h="16838"/></w:sectPr>'
        "</w:body></w:document>"
    )


def write_docx(path: PathLike, url: str, title: str) -> Path:
    """Write a minimal ``.docx`` whose only image is an external link to ``url``."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    content_types = (
        _XML_DECL
        + '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" ContentType="application/'
        'vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        '<Override PartName="/docProps/core.xml" ContentType="application/'
        'vnd.openxmlformats-package.core-properties+xml"/>'
        "</Types>"
    )
    paragraphs = [
        "CONFIDENTIAL - restricted distribution.",
        "This document summarises proposed changes for the next review cycle.",
        "Figures are draft and subject to approval by the leadership team.",
    ]
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", _root_rels("word/document.xml"))
        zf.writestr("docProps/core.xml", _core_props(title))
        zf.writestr("word/document.xml", _docx_document(title, paragraphs))
        zf.writestr("word/_rels/document.xml.rels", _external_image_rels(url))
    return path


def write_xlsx(path: PathLike, url: str, title: str) -> Path:
    """Write a minimal ``.xlsx`` with a drawing whose image links to ``url``."""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    ct = "application/vnd.openxmlformats-officedocument"
    content_types = (
        _XML_DECL
        + '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        f'<Override PartName="/xl/workbook.xml" ContentType="{ct}.spreadsheetml.sheet.main+xml"/>'
        f'<Override PartName="/xl/worksheets/sheet1.xml" ContentType="{ct}.spreadsheetml.worksheet+xml"/>'
        f'<Override PartName="/xl/drawings/drawing1.xml" ContentType="{ct}.drawing+xml"/>'
        '<Override PartName="/docProps/core.xml" ContentType="application/'
        'vnd.openxmlformats-package.core-properties+xml"/>'
        "</Types>"
    )
    workbook = (
        _XML_DECL
        + '<workbook xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        f'xmlns:r="{_NS_R}"><sheets><sheet name="Summary" sheetId="1" r:id="rId1"/></sheets></workbook>'
    )
    workbook_rels = (
        _XML_DECL
        + '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        f'<Relationship Id="rId1" Type="{_NS_R}/worksheet" Target="worksheets/sheet1.xml"/>'
        "</Relationships>"
    )
    rows = [
        [title],
        ["Name", "Department", "Current", "Proposed"],
        ["(redacted)", "Engineering", "-", "-"],
        ["(redacted)", "Finance", "-", "-"],
    ]
    cols = "ABCD"
    sheet_rows = []
    for r, row in enumerate(rows, start=1):
        cells = "".join(
            f'<c r="{cols[c]}{r}" t="inlineStr"><is><t>{escape(v)}</t></is></c>' for c, v in enumerate(row)
        )
        sheet_rows.append(f'<row r="{r}">{cells}</row>')
    sheet = (
        _XML_DECL
        + '<worksheet xmlns="http://schemas.openxmlformats.org/spreadsheetml/2006/main" '
        f'xmlns:r="{_NS_R}"><sheetData>{"".join(sheet_rows)}</sheetData><drawing r:id="rId1"/></worksheet>'
    )
    sheet_rels = (
        _XML_DECL
        + '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        f'<Relationship Id="rId1" Type="{_NS_R}/drawing" Target="../drawings/drawing1.xml"/>'
        "</Relationships>"
    )
    drawing = (
        _XML_DECL
        + '<xdr:wsDr xmlns:xdr="http://schemas.openxmlformats.org/drawingml/2006/spreadsheetDrawing" '
        'xmlns:a="http://schemas.openxmlformats.org/drawingml/2006/main" '
        f'xmlns:r="{_NS_R}"><xdr:oneCellAnchor>'
        "<xdr:from><xdr:col>6</xdr:col><xdr:colOff>0</xdr:colOff><xdr:row>0</xdr:row><xdr:rowOff>0</xdr:rowOff></xdr:from>"
        '<xdr:ext cx="9525" cy="9525"/>'
        '<xdr:pic><xdr:nvPicPr><xdr:cNvPr id="2" name="Picture 1"/><xdr:cNvPicPr/></xdr:nvPicPr>'
        f"<xdr:blipFill>{_PIC_BODY}</xdr:blipFill><xdr:spPr>{_PIC_SPPR}</xdr:spPr></xdr:pic>"
        "<xdr:clientData/></xdr:oneCellAnchor></xdr:wsDr>"
    )
    with zipfile.ZipFile(path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", _root_rels("xl/workbook.xml"))
        zf.writestr("docProps/core.xml", _core_props(title))
        zf.writestr("xl/workbook.xml", workbook)
        zf.writestr("xl/_rels/workbook.xml.rels", workbook_rels)
        zf.writestr("xl/worksheets/sheet1.xml", sheet)
        zf.writestr("xl/worksheets/_rels/sheet1.xml.rels", sheet_rels)
        zf.writestr("xl/drawings/drawing1.xml", drawing)
        zf.writestr("xl/drawings/_rels/drawing1.xml.rels", _external_image_rels(url))
    return path


def _make_office(kind: str, writer: Callable[[PathLike, str, str], Path]):
    def make(
        registry: Registry,
        label: str,
        base_url: str = DEFAULT_BASE_URL,
        output: Optional[PathLike] = None,
        title: Optional[str] = None,
    ) -> MadeToken:
        if not output:
            raise ValueError(f"{kind} tokens need an output path (-o)")
        token = registry.create_token(kind, label)
        url = token_url(base_url, token.id, ".gif")
        path = writer(output, url, title or label)
        _record_path(registry, token, path)
        return MadeToken(token, [path], [f"embedded URL: {url}",
                                         "best-effort: Office may block or prompt for external content"])

    make.__name__ = f"make_{kind}"
    make.__doc__ = f"Create a decoy .{kind} that references its token URL as an external image."
    return make


make_docx = _make_office("docx", write_docx)
make_xlsx = _make_office("xlsx", write_xlsx)


# ---------------------------------------------------------------------------
# file-watch
# ---------------------------------------------------------------------------
def make_file_watch(registry: Registry, label: str, path: PathLike, **_: object) -> MadeToken:
    """Register an existing decoy file so ``tripwire watch`` monitors it."""
    p = Path(path)
    if not p.is_file():
        raise FileNotFoundError(f"decoy file not found: {p}")
    token = registry.create_token("file-watch", label)
    _record_path(registry, token, p, _watch_meta(p))
    return MadeToken(token, [p], ["run `tripwire watch` to monitor this file"])


GENERATORS = {
    "url": make_url,
    "aws-creds": make_aws_creds,
    "api-key": make_api_key,
    "docx": make_docx,
    "xlsx": make_xlsx,
}
