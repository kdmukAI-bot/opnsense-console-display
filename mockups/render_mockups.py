#!/usr/bin/env python3
"""Mockups of the console display, for the README.

Runs console_display.py's own pages against dev/preview.py's pretend box (the README's
example household; every number is made up) and draws them the way FreeBSD's vt(4)
console would show them on the 1024x600 Elecrow screen: Terminus Bold 12x24 (an 85 x 25
text grid) and a custom 16-color palette that the console takes at boot. Each page is an
animated GIF that redraws once a second, as the display does.

Run with python3 (needs Pillow). On the first run, tools/make_font.py's download of the
Terminus source from Debian is checked against its pinned SHA-256 and kept in the
project's .cache folder, which install.sh also uses.
"""

import importlib.util
import sys
from pathlib import Path

from PIL import Image

sys.dont_write_bytecode = True     # no __pycache__ beside the modules it loads
HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "tools"))
import make_font        # noqa: E402 (the font's download and its checksum)

SCREEN_W, SCREEN_H = 1024, 600
FRAMES = 15               # seconds of animation per page
LEAD = 45                 # seconds run after the preview's hour, so the GIFs span 14:06:00

# The console's 16 colors, set at boot with kern.vt.color.N.rgb. Each slot keeps roughly
# its usual meaning (1 is a red, 2 a green), so OPNsense's own console menu still looks
# normal on the other screens. This is the "neon" set; PALETTE_ALTERNATIVES holds two
# others, "vivid" and "deep" (run with --compare to see all three).
PALETTE_HEX = [
    "#0b0e14",   # 0  background: near black with a little blue
    "#8f1d21",   # 1  dark red
    "#2e7d32",   # 2  dark green
    "#ff8c00",   # 3  orange: your devices stopped
    "#1c3f6e",   # 4  dark blue: the header band
    "#b026ff",   # 5  purple: the guest network
    "#00c9a7",   # 6  teal: the lab network
    "#a9b1bd",   # 7  gray: labels, ordinary text, and the mgmt network
    "#262d38",   # 8  dark gray: empty bar tracks, grid lines, the footer band
    "#ff2d2d",   # 9  red: probes from the internet, warnings
    "#00ff66",   # 10 green: up, healthy, and the iot network
    "#ffe600",   # 11 yellow: busy, and the local-only network
    "#1e7bff",   # 12 blue: the home network
    "#ff1fa9",   # 13 pink: the media network
    "#00e5ff",   # 14 cyan: the work network
    "#f4f6fa",   # 15 white: values and headings
]
PALETTE_ALTERNATIVES = dict(
    vivid=dict([(3, "#f97316"), (5, "#8b5cf6"), (6, "#14b8a6"), (9, "#ef4444"),
                (10, "#22c55e"), (11, "#facc15"), (12, "#3b82f6"), (13, "#ec4899"),
                (14, "#06b6d4")]),
    deep=dict([(3, "#ea580c"), (5, "#7e22ce"), (6, "#0f766e"), (9, "#dc2626"),
               (10, "#16a34a"), (11, "#eab308"), (12, "#1d4ed8"), (13, "#be185d"),
               (14, "#0891b2")]),
)


def palette(name=None):
    """PALETTE_HEX, with one of the alternatives' colors swapped in if named."""
    colors = list(PALETTE_HEX)
    for slot, hex_color in PALETTE_ALTERNATIVES.get(name, dict()).items():
        colors[slot] = hex_color
    return colors
BG, TRACK, WHITE = 0, 8, 15


def vt_rgb(hex_color):
    """The color as vt(4) shows it: it stores each channel in whole percent."""
    value = int(hex_color[1:], 16)
    channels = ((value >> 16) & 255, (value >> 8) & 255, value & 255)
    return [c * 100 // 255 * 255 // 100 for c in channels]


# ---------------------------------------------------------------------------------------
# Font

class Font:
    def __init__(self, width, height, glyphs):
        self.width = width
        self.height = height
        self.stride = (width + 7) // 8 * 8     # bits per stored glyph row
        self.glyphs = glyphs                   # code point -> list of row bitmaps

    def glyph(self, ch):
        return self.glyphs.get(ord(ch)) or self.glyphs[ord("?")]


def load_font():
    """Terminus Bold 12x24, from the Terminus source as make_font.py downloads and
    checks it (the check runs on the cached copy too).
    """
    data = make_font.fetch_tarball(HERE.parent / ".cache")
    return load_bdf_font(make_font.extract(data, make_font.BDF_NAME).decode("latin-1"))


def load_bdf_font(text):
    """Load a BDF font whose glyphs all fill the font's bounding box, as Terminus's do."""
    width = height = None
    glyphs = dict()
    code = None
    rows = None
    for line in text.splitlines():
        if line.startswith("FONTBOUNDINGBOX"):
            width, height = (int(v) for v in line.split()[1:3])
        elif line.startswith("ENCODING"):
            code = int(line.split()[1])
        elif line == "BITMAP":
            rows = []
        elif line == "ENDCHAR":
            if code is not None and code >= 0 and len(rows) == height:
                glyphs[code] = rows
            rows = None
        elif rows is not None:
            rows.append(int(line, 16))
    return Font(width, height, glyphs)


# ---------------------------------------------------------------------------------------
# The console screen

def render(cells, font, colors=None):
    """A screen's cells, as console_display.Screen holds them, drawn as vt(4) would."""
    rows, cols = len(cells), len(cells[0])
    img = Image.new("P", (SCREEN_W, SCREEN_H), BG)
    colors = colors or PALETTE_HEX
    img.putpalette([c for hex_color in colors for c in vt_rgb(hex_color)])
    px = img.load()
    # vt(4) centers the text grid in the framebuffer.
    x_off = (SCREEN_W - cols * font.width) // 2
    y_off = (SCREEN_H - rows * font.height) // 2
    for r, line in enumerate(cells):
        for c, (ch, fg, bg) in enumerate(line):
            if ch == " " and bg == BG:
                continue
            x0 = x_off + c * font.width
            y0 = y_off + r * font.height
            for y, bits in enumerate(font.glyph(ch)):
                for x in range(font.width):
                    lit = bits >> (font.stride - 1 - x) & 1
                    px[x0 + x, y0 + y] = fg if lit else bg
    return img


def load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


# ---------------------------------------------------------------------------------------

def main():
    font = load_font()
    preview = load("preview", HERE.parent / "dev" / "preview.py")
    cd = preview.cd
    names = ["page-1-traffic.gif", "page-2-inbound.gif", "page-3-outbound.gif",
             "page-4-the-box.gif", "page-5-networks.gif"]
    frames = dict((name, []) for name in names)
    with preview.pretend_clock():
        live = preview.warm_up()
        # The hour charts lock in a column every 90 seconds, at 14:06:00 among others; the
        # GIFs show one happen.
        for _ in range(LEAD):
            preview.step(live)
        for i in range(FRAMES):
            if i:
                preview.step(live)
            now = preview.Clock.now
            for page in range(cd.ROTATING):
                held = page == 3            # the box: as held after an arrow key
                seconds_left = (cd.HOLD_SECONDS - 8 - i if held
                                else cd.ROTATE_SECONDS - 1 - i)
                screen = cd.draw_page(live, page, now, seconds_left, held, 0)
                frames[names[page]].append(render(screen.cells, font))
            # The networks page, with a key press every 3 seconds moving down the list.
            # Each press restarts the one-minute hold.
            screen = cd.draw_page(live, cd.ROTATING, now, cd.HOLD_SECONDS - i % 3, True,
                                  i // 3)
            frames[names[-1]].append(render(screen.cells, font))
        if "--compare" in sys.argv:
            compare_palettes(cd, live, now, font)
    for name in names:
        frames[name][0].save(HERE / name, save_all=True, append_images=frames[name][1:],
                             duration=1000, loop=0)
        print(f"wrote {name}")
    overview([frames[name][-1] for name in names[:4]])
    box_states(preview, font)


def box_states(preview, font, gap=16):
    """Page 4 in each of the preview's states, two by two, each under a label band."""
    cd = preview.cd
    band_h = font.height
    out = Image.new("RGBA", (2 * SCREEN_W + gap, 2 * (band_h + SCREEN_H) + gap),
                    (0, 0, 0, 0))
    for i, state in enumerate(preview.BOX_STATES):
        with preview.pretend_clock():
            live = preview.warm_up()
            preview.box_state(live, state)
            screen = cd.draw_page(live, 3, preview.Clock.now, cd.HOLD_SECONDS - 8, True, 0)
        band = cd.Screen()
        band.band(0, TRACK)
        band.put(0, 1, (state, WHITE, TRACK))
        x, y = (i % 2) * (SCREEN_W + gap), (i // 2) * (band_h + SCREEN_H + gap)
        out.paste(render(band.cells, font).convert("RGBA").crop((0, 0, SCREEN_W, band_h)),
                  (x, y))
        out.paste(render(screen.cells, font).convert("RGBA"), (x, y + band_h))
    out.save(HERE / "page-4-states.png", optimize=True)
    print("wrote page-4-states.png")


def overview(stills, gap=16):
    """The four rotating pages in a two-by-two grid, for the top of the README. The gaps
    are transparent, so the screens stand apart on a light or a dark page.
    """
    out = Image.new("RGBA", (2 * SCREEN_W + gap, 2 * SCREEN_H + gap), (0, 0, 0, 0))
    for i, still in enumerate(stills):
        out.paste(still.convert("RGBA"), ((i % 2) * (SCREEN_W + gap),
                                          (i // 2) * (SCREEN_H + gap)))
    out.save(HERE / "overview.png", optimize=True)
    print("wrote overview.png")


def compare_palettes(cd, live, now, font):
    """The traffic page in each palette, stacked, each under a label band."""
    options = [("A  VIVID", "vivid"), ("B  NEON", None), ("C  DEEP", "deep")]
    out = Image.new("RGB", (SCREEN_W, len(options) * (font.height + SCREEN_H)))
    page = cd.draw_page(live, 0, now, cd.ROTATE_SECONDS - 8, False, 0)
    for i, (label, name) in enumerate(options):
        colors = palette(name)
        band = cd.Screen()
        band.band(0, TRACK)
        band.put(0, 1, (label, WHITE, TRACK))
        top = i * (font.height + SCREEN_H)
        out.paste(render(band.cells, font, colors).convert("RGB")
                  .crop((0, 0, SCREEN_W, font.height)), (0, top))
        out.paste(render(page.cells, font, colors).convert("RGB"),
                  (0, top + font.height))
    out.save(HERE / "traffic-colors-compare.png")
    print("wrote traffic-colors-compare.png")


if __name__ == "__main__":
    main()
