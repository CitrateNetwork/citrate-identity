"""
PDF417 barcode reader for US and Canadian driver's licences and ID cards (AAMVA format).

A North American licence has no machine-readable zone, so the MRZ reader in inference.py
finds nothing on it. The back of the card carries a PDF417 barcode with the holder's data
in the AAMVA DL/ID Card Design Standard layout. This module decodes that barcode and
returns only the fields the identity engine uses:

    familyName, givenNames, dob, expiry   (dates as YYYY-MM-DD)
    documentNumber                        (licence / ID number, DAQ)
    jurisdiction                          (two-letter issuing state or province, DAJ)
    country                               (USA or CAN when the card says so, DCG)
    version                               (AAMVA standard version from the header)

Address, sex, height, eye colour and every other element are skipped. Nothing here logs,
and no exception message carries a field value. The decoded text lives only inside
`read_aamva`.

Decoder: zxing-cpp (Python wheel pinned by sha256 in requirements-barcode.txt), imported
lazily so the parser can be tested without it.
"""

from __future__ import annotations

import re
from datetime import date
from typing import Optional

# Placeholder values the standard allows for an element that is not available.
_ABSENT = {"", "NONE", "UNAVL", "UNAVAILABLE", "N/A"}

# A data element: three characters, the first is D (standard) or Z (jurisdiction-specific).
_ELEMENT = re.compile(r"^[DZ][A-Z]{2}$")

# The only elements read.
_WANTED = {"DAA", "DAB", "DAC", "DAD", "DCS", "DCT", "DBA", "DBB", "DAQ", "DAJ", "DCG"}


def _ascii_digits(s: str) -> bool:
    """True for a non-empty run of ASCII digits (str.isdigit also accepts other scripts)."""
    return re.fullmatch(r"[0-9]+", s) is not None


def _clean(value: Optional[str]) -> Optional[str]:
    if value is None:
        return None
    v = " ".join(value.replace("\x00", " ").split())
    return None if v.upper() in _ABSENT else v


def _valid_date(y: int, m: int, d: int) -> Optional[str]:
    try:
        return date(y, m, d).isoformat()
    except ValueError:
        return None


def parse_date(raw: Optional[str], *, year_first: bool) -> Optional[str]:
    """
    An AAMVA date as YYYY-MM-DD. US cards (version 2 and later) write MMDDCCYY; Canadian
    cards and version 1 write CCYYMMDD. The expected layout is tried first and the other
    one only if the first does not give a valid date.
    """
    if not raw:
        return None
    digits = re.sub(r"[^0-9]", "", raw)
    if len(digits) != 8:
        return None

    def ymd() -> Optional[str]:
        return _valid_date(int(digits[0:4]), int(digits[4:6]), int(digits[6:8]))

    def mdy() -> Optional[str]:
        return _valid_date(int(digits[4:8]), int(digits[0:2]), int(digits[2:4]))

    first, second = (ymd, mdy) if year_first else (mdy, ymd)
    return first() or second()


def _subfile(text: str) -> tuple[Optional[str], Optional[int]]:
    """
    The DL or ID subfile of an AAMVA payload, and the standard version. Uses the subfile
    designators in the header; when their offsets are wrong (common on real cards), falls
    back to searching for the subfile type after the header.
    """
    start = text.find("@")
    if start < 0 or start > 4:
        return None, None
    body = text[start:]
    m = re.search(r"(ANSI ?|AAMVA)(\d{6})(\d{2})", body[:40])
    if not m:
        return None, None
    version = int(m.group(3))
    pos = m.end()
    if version >= 2:
        pos += 2  # jurisdiction version number
    entries_raw = body[pos : pos + 2]
    if not _ascii_digits(entries_raw):
        return None, version
    entries = int(entries_raw)
    pos += 2

    designators = []
    for _ in range(min(entries, 16)):
        d = body[pos : pos + 10]
        if len(d) < 10 or not _ascii_digits(d[2:]):
            break
        designators.append((d[0:2], int(d[2:6]), int(d[6:10])))
        pos += 10

    for kind, offset, length in designators:
        if kind not in ("DL", "ID"):
            continue
        chunk = body[offset : offset + length]
        if chunk.startswith(kind):
            return chunk[2:], version
        # Offset wrong: search for the subfile type after the designators.
        at = body.find(kind, pos)
        if at >= 0:
            return body[at + 2 :], version
    # No usable designator: the first DL or ID marker after the header.
    for kind in ("DL", "ID"):
        at = body.find(kind, pos)
        if at >= 0:
            return body[at + 2 :], version
    return None, version


def parse_aamva(text: str) -> Optional[dict]:
    """
    Parse decoded AAMVA text. Returns None when the text is not an AAMVA DL/ID payload.
    Never raises on malformed input.
    """
    if not isinstance(text, str) or not text:
        return None
    sub, version = _subfile(text)
    if sub is None or version is None:
        return None
    # The subfile ends at the first CR; elements are separated by LF (some cards use CR).
    elements: dict[str, str] = {}
    for line in re.split(r"[\r\n]+", sub):
        token = line.strip("\x1e\x1d\x1c ")
        if len(token) < 3:
            continue
        key = token[:3]
        if not _ELEMENT.match(key) or key not in _WANTED or key in elements:
            continue
        elements[key] = token[3:]

    country = _clean(elements.get("DCG"))
    country = country.upper() if country and country.upper() in ("USA", "CAN") else None
    jurisdiction = _clean(elements.get("DAJ"))
    jurisdiction = jurisdiction.upper() if jurisdiction and re.fullmatch(r"[A-Za-z]{2}", jurisdiction) else None

    family = _clean(elements.get("DCS")) or _clean(elements.get("DAB"))
    first = _clean(elements.get("DAC"))
    middle = _clean(elements.get("DAD"))
    given_v2 = _clean(elements.get("DCT"))  # versions 2-3: all given names in one element
    full = _clean(elements.get("DAA"))  # version 1: "FAMILY,GIVEN,MIDDLE"

    givens: list[str] = []
    if first:
        givens.append(first)
        if middle:
            givens.append(middle)
    elif given_v2:
        givens.extend(p for p in (_clean(x) for x in re.split(r"[,$]", given_v2)) if p)
    if (not family or not givens) and full:
        parts = [p for p in (_clean(x) for x in re.split(r"[,$]", full)) if p]
        if parts:
            family = family or parts[0]
            if not givens:
                givens = parts[1:]
    given = " ".join(" ".join(givens).replace(",", " ").split()) or None

    year_first = country == "CAN" or version <= 1
    number = _clean(elements.get("DAQ"))

    return {
        "format": "AAMVA",
        "version": version,
        "country": country,
        "jurisdiction": jurisdiction,
        "familyName": family,
        "givenNames": given,
        "dob": parse_date(elements.get("DBB"), year_first=year_first),
        "expiry": parse_date(elements.get("DBA"), year_first=year_first),
        "documentNumber": number.upper() if number else None,
    }


# Single-pass skew tolerance of the PDF417 detector is a few degrees; a phone photo of a
# card is often tilted more. When the upright pass finds nothing, the image is rotated in
# 3-degree steps up to 18 degrees each way, on a copy no larger than _SWEEP_MAX_SIDE.
_SWEEP_ANGLES = tuple(a for step in range(3, 19, 3) for a in (-step, step))
_SWEEP_MAX_SIDE = 2048


def _to_gray(image):
    """A PIL grayscale image from a PIL image, or a numpy BGR / grayscale array."""
    from PIL import Image

    if isinstance(image, Image.Image):
        return image.convert("L")
    import numpy as np

    arr = np.asarray(image)
    if arr.ndim == 3:
        arr = arr[:, :, ::-1]  # BGR -> RGB
        return Image.fromarray(np.ascontiguousarray(arr)).convert("L")
    return Image.fromarray(arr).convert("L")


def _decode_once(zxingcpp, image) -> Optional[dict]:
    # LocalAverage (the default) suits uneven lighting; GlobalHistogram reads some photos it
    # misses (a speckled background around the symbol). Tried in that order.
    for binarizer in (zxingcpp.Binarizer.LocalAverage, zxingcpp.Binarizer.GlobalHistogram):
        results = zxingcpp.read_barcodes(
            image,
            formats=zxingcpp.BarcodeFormat.PDF417,
            try_rotate=True,
            try_downscale=True,
            text_mode=zxingcpp.TextMode.Plain,
            binarizer=binarizer,
        )
        for r in results:
            try:
                text = bytes(r.bytes).decode("latin-1")
            except Exception:
                continue
            parsed = parse_aamva(text)
            if parsed is not None:
                return parsed
    return None


def read_aamva(image, *, budget_s: float = 8.0) -> Optional[dict]:
    """
    Decode the PDF417 barcode in `image` (PIL image, or a numpy BGR / grayscale array) and
    parse it. Returns None when no AAMVA barcode is found. The rotation sweep stops once
    `budget_s` seconds have passed (the identity client waits 20 s by default).
    """
    import time

    import zxingcpp  # pinned in requirements-barcode.txt
    from PIL import Image

    gray = _to_gray(image)
    found = _decode_once(zxingcpp, gray)
    if found is not None:
        return found

    deadline = time.monotonic() + budget_s
    small = gray
    if max(gray.size) > _SWEEP_MAX_SIDE:
        small = gray.copy()
        small.thumbnail((_SWEEP_MAX_SIDE, _SWEEP_MAX_SIDE), Image.LANCZOS)
    for angle in _SWEEP_ANGLES:
        if time.monotonic() > deadline:
            break
        found = _decode_once(zxingcpp, small.rotate(angle, resample=Image.BILINEAR, expand=True, fillcolor=255))
        if found is not None:
            return found
    return None
