#!/usr/bin/env python3
"""Build the console font: Terminus Bold 12x24, in the vt(4) font format vidcontrol loads.

FreeBSD converts BDF fonts with vtfontcvt(8), which only builds on FreeBSD, so this script
does the same conversion in Python and can run on the machine that installs the display.
It downloads the Terminus source from Debian (checked against a pinned SHA-256), then
writes into the output folder:

- terminus-12x24b.fnt: the font, for `vidcontrol -f`.
- OFL.TXT: Terminus's license, the SIL Open Font License, which goes with the font.

usage: make_font.py OUTPUT_DIR

The output matches vtfontcvt's: glyph 0 is U+FFFD (what the console shows for a
character the font lacks), identical glyphs are stored once, and runs of characters whose
glyphs follow each other share one map entry. Only the normal map is written; the display
never asks for bold, which vt(4) draws from the normal map when a font has no bold one.
"""

import hashlib
import io
import struct
import sys
import tarfile
import urllib.request
from pathlib import Path

TARBALL_URL = ("https://deb.debian.org/debian/pool/main/x/xfonts-terminus/"
               "xfonts-terminus_4.49.orig.tar.gz")
TARBALL_SHA256 = "d844fa91cf89ef9703cd0441748993f62c14051307843022d1c5e15388a27cff"
BDF_NAME = "ter-u24b.bdf"
FONT_NAME = "terminus-12x24b.fnt"
FALLBACK = 0xFFFD

# Limits vt(4) checks when it loads a font (sys/dev/vt/vt_font.c), and the map entry's
# 16-bit glyph number.
MAX_DIMENSION = 128
MAX_GLYPHS = 65536


def fetch_tarball(cache_dir):
    """The Terminus source tarball, from the cache or downloaded, after checking it."""
    path = cache_dir / TARBALL_URL.rsplit("/", 1)[1]
    if path.exists():
        data = path.read_bytes()
    else:
        with urllib.request.urlopen(TARBALL_URL, timeout=60) as response:
            data = response.read()
    digest = hashlib.sha256(data).hexdigest()
    if digest != TARBALL_SHA256:
        sys.exit(f"{path.name}: SHA-256 {digest} does not match the pinned "
                 f"{TARBALL_SHA256}; not using it")
    if not path.exists():
        cache_dir.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
    return data


def extract(data, name):
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tar:
        member = next(m for m in tar.getmembers() if m.name.endswith("/" + name))
        return tar.extractfile(member).read()


def parse_bdf(text):
    """The font's width and height, and each code point's bitmap as bytes, row by row.

    Terminus fills every glyph's box, so each glyph's rows are the font's rows; anything
    else is refused rather than drawn wrong.
    """
    width = height = None
    glyphs = dict()
    code = None
    rows = None
    for line in text.splitlines():
        if line.startswith("FONTBOUNDINGBOX"):
            width, height = (int(v) for v in line.split()[1:3])
        elif line.startswith("ENCODING"):
            code = int(line.split()[1])
        elif line.startswith("BBX"):
            bbx_w, bbx_h = (int(v) for v in line.split()[1:3])
            if (bbx_w, bbx_h) != (width, height):
                raise ValueError(f"glyph {code} is {bbx_w}x{bbx_h}, not {width}x{height}")
        elif line == "BITMAP":
            rows = []
        elif line == "ENDCHAR":
            if code is not None and code >= 0:
                if len(rows) != height:
                    raise ValueError(f"glyph {code} has {len(rows)} rows, not {height}")
                glyphs[code] = b"".join(rows)
            rows = None
        elif rows is not None:
            stride = (width + 7) // 8
            row = bytes.fromhex(line.strip())
            if len(row) < stride:
                raise ValueError(f"glyph {code} has a short row")
            rows.append(row[:stride])
    return width, height, glyphs


def build_fnt(width, height, glyphs):
    """The font file's bytes, laid out as sys/sys/font.h and vtfontcvt.c write it."""
    if not (1 <= width <= MAX_DIMENSION and 1 <= height <= MAX_DIMENSION):
        raise ValueError(f"{width}x{height} is outside vt(4)'s limits")
    if FALLBACK not in glyphs:
        raise ValueError("the font has no U+FFFD for glyph 0")
    # Glyph 0 is the fallback; the rest follow in code point order, each stored once.
    bitmaps = [glyphs[FALLBACK]]
    index_of = dict([(glyphs[FALLBACK], 0)])
    mapping = []
    for code in sorted(glyphs):
        if code == FALLBACK:
            continue
        bitmap = glyphs[code]
        if bitmap not in index_of:
            index_of[bitmap] = len(bitmaps)
            bitmaps.append(bitmap)
        mapping.append((code, index_of[bitmap]))
    if len(bitmaps) > MAX_GLYPHS:
        raise ValueError(f"{len(bitmaps)} glyphs is more than the format holds")

    # Fold runs: consecutive code points whose glyphs are consecutive share one entry,
    # stored with its length minus one.
    entries = []
    for code, index in mapping:
        if entries:
            first_code, first_index, length = entries[-1]
            if code == first_code + length and index == first_index + length:
                entries[-1] = (first_code, first_index, length + 1)
                continue
        entries.append((code, index, 1))
    for code, index, length in entries:
        if index + length - 1 >= len(bitmaps):
            raise ValueError(f"map entry for {code:#x} runs past the last glyph")

    out = bytearray(b"VFNT0002")
    out += struct.pack(">BBHI4I", width, height, 0, len(bitmaps), len(entries), 0, 0, 0)
    for bitmap in bitmaps:
        out += bitmap
    for code, index, length in entries:
        out += struct.pack(">IHH", code, index, length - 1)
    return bytes(out)


def main():
    if len(sys.argv) != 2:
        sys.exit(__doc__.split("\n\n")[2])
    out_dir = Path(sys.argv[1])
    cache_dir = Path(__file__).resolve().parent.parent / ".cache"
    data = fetch_tarball(cache_dir)
    width, height, glyphs = parse_bdf(extract(data, BDF_NAME).decode("latin-1"))
    fnt = build_fnt(width, height, glyphs)
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / FONT_NAME).write_bytes(fnt)
    (out_dir / "OFL.TXT").write_bytes(extract(data, "OFL.TXT"))
    print(f"wrote {out_dir / FONT_NAME}: {width}x{height}, {len(glyphs)} characters, "
          f"{len(fnt):,} bytes")


if __name__ == "__main__":
    main()
