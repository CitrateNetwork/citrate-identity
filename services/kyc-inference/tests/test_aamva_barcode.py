"""
Tests for the AAMVA PDF417 reader (aamva_barcode.py) and its use in analyze_document.

All data is synthetic: fictitious names, the AAMVA sample IIN 636000, made-up numbers.
Barcode images are generated here with zxing-cpp's own PDF417 writer.

Run (needs zxing-cpp from requirements-barcode.txt, Pillow, numpy, pytest):
    cd services/kyc-inference && python -m pytest -q tests
"""

from __future__ import annotations

import os
import random
import sys

import numpy as np
import pytest
from PIL import Image, ImageFilter

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

import aamva_barcode  # noqa: E402
from aamva_barcode import parse_aamva, parse_date, read_aamva  # noqa: E402

zxingcpp = pytest.importorskip("zxingcpp")

KEYS = {"format", "version", "country", "jurisdiction", "familyName", "givenNames", "dob", "expiry", "documentNumber"}


def aamva(elements: list[str], *, version: int = 10, kind: str = "DL", iin: str = "636000", offset_delta: int = 0) -> str:
    """Build an AAMVA payload with a correct header (one subfile) from element lines."""
    sub = kind + "\n".join(elements) + "\r"
    head_prefix = "@\n\x1e\rANSI " + iin + f"{version:02d}" + ("00" if version >= 2 else "") + "01"
    offset = len(head_prefix) + 10
    return head_prefix + f"{kind}{offset + offset_delta:04d}{len(sub):04d}" + sub


US_V10 = [
    "DAQT0000001",
    "DCSSAMPLE",
    "DDEN",
    "DACALEX",
    "DDFN",
    "DADJORDAN",
    "DDGN",
    "DCAC",
    "DBD01012024",
    "DBB07041990",
    "DBA07042029",
    "DBC9",
    "DAU069 IN",
    "DAG100 EXAMPLE ST",
    "DAIANYTOWN",
    "DAJCA",
    "DAK900010000",
    "DCGUSA",
]


def card_image(
    payload: str,
    *,
    scale: int = 3,
    rotate: float = 0,
    blur: float = 0.0,
    canvas: tuple[int, int] = (1400, 900),
    speckle: float = 0.0,
) -> Image.Image:
    """
    A synthetic 'photo of the back of a card': a light card (ID-1 aspect ratio) carrying the
    barcode, tilted by `rotate` degrees, on a darker textured background, with mild sensor
    noise. `speckle` adds strong per-pixel noise to the background only.
    """
    rng = np.random.default_rng(7)
    bc = zxingcpp.create_barcode(payload, zxingcpp.BarcodeFormat.PDF417)
    sym = Image.fromarray(np.asarray(bc.to_image(scale=scale))).convert("L")
    w, h = canvas
    low = np.clip(rng.normal(110, 30, (h // 40 + 1, w // 40 + 1)), 0, 255).astype(np.uint8)
    bg = Image.fromarray(low).resize((w, h), Image.BICUBIC)
    if speckle:
        bg = Image.fromarray(np.clip(np.asarray(bg) + rng.normal(0, speckle, (h, w)), 0, 255).astype(np.uint8))
    cw = int(sym.width * 1.2)
    ch = max(int(cw / 1.586), sym.height + 4 * scale)
    card = Image.new("L", (cw, ch), 232)
    card.paste(sym, ((cw - sym.width) // 2, (ch - sym.height) // 2))
    mask = Image.new("L", (cw, ch), 255)
    if rotate:
        card = card.rotate(rotate, resample=Image.BICUBIC, expand=True)
        mask = mask.rotate(rotate, resample=Image.BICUBIC, expand=True)
    assert card.width <= w and card.height <= h, "canvas too small for the card"
    bg.paste(card, ((w - card.width) // 2, (h - card.height) // 2), mask)
    img = np.asarray(bg).astype(np.float32) + rng.normal(0, 3, (h, w))
    out = Image.fromarray(np.clip(img, 0, 255).astype(np.uint8))
    if blur:
        out = out.filter(ImageFilter.GaussianBlur(blur))
    return out.convert("RGB")


# ---------------------------------------------------------------- parser


def test_us_v10_fields():
    r = parse_aamva(aamva(US_V10))
    assert r == {
        "format": "AAMVA",
        "version": 10,
        "country": "USA",
        "jurisdiction": "CA",
        "familyName": "SAMPLE",
        "givenNames": "ALEX JORDAN",
        "dob": "1990-07-04",
        "expiry": "2029-07-04",
        "documentNumber": "T0000001",
    }


def test_only_the_needed_fields_are_returned():
    r = parse_aamva(aamva(US_V10))
    assert set(r) == KEYS
    flat = " ".join(str(v) for v in r.values())
    for skipped in ("EXAMPLE ST", "ANYTOWN", "900010000", "069"):
        assert skipped not in flat


def test_canadian_dates_are_year_first():
    els = ["DAQ0000-0002", "DCSTESTER", "DACROBIN", "DADNONE", "DBB19850315", "DBA20300315", "DAJON", "DCGCAN"]
    r = parse_aamva(aamva(els, version=8))
    assert r["country"] == "CAN" and r["jurisdiction"] == "ON"
    assert r["dob"] == "1985-03-15" and r["expiry"] == "2030-03-15"
    assert r["givenNames"] == "ROBIN"  # NONE middle name dropped
    assert r["documentNumber"] == "0000-0002"


def test_version_1_full_name_and_year_first_dates():
    els = ["DAQX0000003", "DAATESTER,CASEY,LEE", "DBB19791231", "DBA20281231", "DAJTX"]
    r = parse_aamva(aamva(els, version=1))
    assert r["version"] == 1
    assert r["familyName"] == "TESTER" and r["givenNames"] == "CASEY LEE"
    assert r["dob"] == "1979-12-31" and r["expiry"] == "2028-12-31"
    assert r["country"] is None and r["jurisdiction"] == "TX"


def test_version_3_given_names_element():
    els = ["DAQ000000004", "DCSSAMPLE", "DCTMORGAN,AVERY", "DBB02291992", "DBA02282027", "DAJNY", "DCGUSA"]
    r = parse_aamva(aamva(els, version=3))
    assert r["givenNames"] == "MORGAN AVERY"
    assert r["dob"] == "1992-02-29"


def test_id_card_subfile():
    els = ["DAQI0000005", "DCSSAMPLE", "DACJAMIE", "DBB01151970", "DBA01152031", "DAJWA", "DCGUSA"]
    r = parse_aamva(aamva(els, kind="ID"))
    assert r["documentNumber"] == "I0000005" and r["jurisdiction"] == "WA"


def test_wrong_subfile_offset_falls_back_to_search():
    r = parse_aamva(aamva(US_V10, offset_delta=7))
    assert r["familyName"] == "SAMPLE" and r["dob"] == "1990-07-04"


def test_mmddccyy_falls_back_when_invalid():
    assert parse_date("07041990", year_first=False) == "1990-07-04"
    assert parse_date("19900704", year_first=False) == "1990-07-04"  # month 19 invalid -> year first
    assert parse_date("19900704", year_first=True) == "1990-07-04"
    assert parse_date("13401990", year_first=False) is None
    assert parse_date("", year_first=False) is None
    assert parse_date("0704199", year_first=False) is None


def test_missing_dates_are_none():
    els = ["DAQT0000006", "DCSSAMPLE", "DACALEX", "DBBunavl", "DAJCA", "DCGUSA"]
    r = parse_aamva(aamva(els))
    assert r["dob"] is None and r["expiry"] is None


@pytest.mark.parametrize(
    "text",
    ["", "hello", "@", "@\n\x1e\rANSI ", "@\n\x1e\rANSI 6360", "P<UTOERIKSSON<<ANNA<MARIA<<<<<<<<<<<<<<<<<<<", "x" * 5000],
)
def test_non_aamva_text_is_none(text):
    assert parse_aamva(text) is None


def test_parser_never_raises_on_random_input():
    rnd = random.Random(1234)
    base = aamva(US_V10)
    for _ in range(3000):
        n = rnd.randint(0, 400)
        if rnd.random() < 0.5:
            s = "".join(chr(rnd.randint(0, 255)) for _ in range(n))
        else:  # mutate a valid payload
            chars = list(base)
            for _ in range(rnd.randint(1, 20)):
                chars[rnd.randrange(len(chars))] = chr(rnd.randint(0, 255))
            s = "".join(chars)[: rnd.randint(0, len(chars))]
        r = parse_aamva(s)
        assert r is None or set(r) == KEYS


# ---------------------------------------------------------------- decoder


def test_reads_barcode_from_a_card_photo():
    r = read_aamva(card_image(aamva(US_V10)))
    assert r is not None
    assert r["familyName"] == "SAMPLE" and r["dob"] == "1990-07-04" and r["documentNumber"] == "T0000001"


@pytest.mark.parametrize("rotate", [90, 180, 270])
def test_reads_rotated(rotate):
    r = read_aamva(card_image(aamva(US_V10), rotate=rotate))
    assert r is not None and r["expiry"] == "2029-07-04"


@pytest.mark.parametrize("skew", [2, 5, -7, 10, -13, 16])
def test_reads_a_tilted_photo(skew):
    r = read_aamva(card_image(aamva(US_V10), scale=4, rotate=skew, canvas=(1920, 1080)))
    assert r is not None and r["dob"] == "1990-07-04"


def test_large_upload_is_swept_on_a_smaller_copy():
    r = read_aamva(card_image(aamva(US_V10), scale=8, rotate=9, canvas=(4032, 3024)))
    assert r is not None and r["familyName"] == "SAMPLE"


def test_sweep_stops_at_the_budget():
    import time

    rng = np.random.default_rng(3)
    noise = Image.fromarray(np.clip(rng.normal(150, 40, (1080, 1920)), 0, 255).astype(np.uint8))
    t = time.monotonic()
    assert read_aamva(noise, budget_s=0.0) is None
    assert time.monotonic() - t < 5.0


def test_reads_with_a_speckled_background():
    # The default binarizer misses this one; the GlobalHistogram retry reads it.
    r = read_aamva(card_image(aamva(US_V10), speckle=25))
    assert r is not None and r["documentNumber"] == "T0000001"


def test_reads_a_slightly_blurred_photo():
    r = read_aamva(card_image(aamva(US_V10), scale=4, blur=1.0))
    assert r is not None and r["jurisdiction"] == "CA"


def test_numpy_bgr_input():
    arr = np.asarray(card_image(aamva(US_V10)))[:, :, ::-1].copy()
    assert read_aamva(arr)["familyName"] == "SAMPLE"


def test_no_barcode_is_none():
    blank = Image.fromarray(np.full((600, 900, 3), 200, dtype=np.uint8))
    assert read_aamva(blank) is None


def test_a_pdf417_that_is_not_aamva_is_none():
    assert read_aamva(card_image("just some text, not a licence")) is None


def test_a_qr_code_is_ignored():
    bc = zxingcpp.create_barcode(aamva(US_V10), zxingcpp.BarcodeFormat.QRCode)
    img = Image.fromarray(np.asarray(bc.to_image(scale=6))).convert("RGB")
    assert read_aamva(img) is None


# ---------------------------------------------------------------- analyze_document


class _FakeFaceApp:
    """Test fixture: stands in for insightface (no models here). Reports no faces."""

    def get(self, _img):
        return []


@pytest.fixture
def inference(monkeypatch):
    import inference as mod

    monkeypatch.setattr(mod, "_load", lambda: (_FakeFaceApp(), None))
    return mod


def _b64(img: Image.Image) -> str:
    import base64
    import io

    buf = io.BytesIO()
    img.save(buf, "PNG")
    return base64.b64encode(buf.getvalue()).decode()


def test_analyze_document_reads_the_back(inference):
    front = Image.fromarray(np.full((500, 800, 3), 180, dtype=np.uint8))
    out = inference.analyze_document(_b64(front), _b64(card_image(aamva(US_V10))))
    assert out["mrz"] in (None, [])
    assert out["barcode"]["familyName"] == "SAMPLE"
    assert out["barcode"]["dob"] == "1990-07-04"
    assert set(out["barcode"]) == KEYS
    # The raw barcode text is never returned.
    assert "ANSI" not in repr(out) and "EXAMPLE ST" not in repr(out)


def test_analyze_document_without_back_and_no_barcode(inference):
    front = Image.fromarray(np.full((500, 800, 3), 180, dtype=np.uint8))
    out = inference.analyze_document(_b64(front))
    assert out["barcode"] is None
    assert "portraitPresent" in out and "tamperScore" in out


def test_analyze_document_back_is_preferred_over_front(inference):
    other = aamva(["DAQF0000009", "DCSFRONTSIDE", "DACX", "DBB01011980", "DAJNV", "DCGUSA"])
    out = inference.analyze_document(_b64(card_image(other)), _b64(card_image(aamva(US_V10))))
    assert out["barcode"]["familyName"] == "SAMPLE"


def test_decoder_error_reports_the_type_only(inference, monkeypatch):
    def boom(_img):
        raise RuntimeError("SAMPLE 1990-07-04")

    monkeypatch.setattr(aamva_barcode, "read_aamva", boom)
    front = Image.fromarray(np.full((500, 800, 3), 180, dtype=np.uint8))
    out = inference.analyze_document(_b64(front), _b64(front))
    assert out["barcode"] is None
    assert "barcode read failed: RuntimeError" in out["reason"]
    assert "SAMPLE" not in out["reason"]
