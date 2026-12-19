"""Build the static UI fonts from the Rune OpenCode theme's fonts directory."""

from math import copysign
from pathlib import Path
from shutil import copyfile
from sys import argv

from fontTools import subset
from fontTools.misc.bezierTools import splitQuadraticAtT
from fontTools.pens.areaPen import AreaPen
from fontTools.pens.basePen import BasePen
from fontTools.pens.ttGlyphPen import TTGlyphPen
from fontTools.ttLib import TTFont
from fontTools.varLib.instancer import instantiateVariableFont


class Smooth(BasePen):
    """The native atlas disables smoothing. Bake Rune's CoreText dilation
    into the design outlines, retaining the original advances and kerning.
    Expand each monotone piece outwards; the baseline stays in place.
    """

    def __init__(self, glyphs, radius):
        super().__init__(glyphs)
        self.radius = radius
        self.out = TTGlyphPen(None)

    def _moveTo(self, p):
        self.first = self.prev = p
        self.started = False

    def segment(self, end, control=None):
        x, y = self.prev
        dx, dy = end[0] - x, end[1] - y
        if not dx and not dy:
            return
        rx = self.radius * ((dy > 0) - (dy < 0)) * self.sign
        ry = self.radius * (1 - ((dx > 0) - (dx < 0)) * self.sign)
        def offset(p):
            return (p[0] + rx, p[1] + ry)
        start = offset(self.prev)
        if not self.started:
            self.out.moveTo(start)
            self.started = True
        else:
            self.out.lineTo(start)
        if control is None:
            self.out.lineTo(offset(end))
        else:
            self.out.qCurveTo(offset(control), offset(end))
        self.prev = end

    def _lineTo(self, p):
        self.segment(p)

    def _qCurveToOne(self, q, p):
        roots = set()
        for a, b, c in zip(self.prev, q, p):
            if a - 2*b + c:
                t = (a - b) / (a - 2*b + c)
                if 0 < t < 1:
                    roots.add(t)
        for _, control, end in splitQuadraticAtT(self.prev, q, p, *sorted(roots)):
            self.segment(end, control)

    def _closePath(self):
        self.segment(self.first)
        if self.started:
            self.out.closePath()


def make(name, weight, size, tracking, luminance, optical=14):
    font = TTFont(src / ("InterVariable.ttf" if weight else "IBMPlexMono-Regular.ttf"),
                  recalcTimestamp=False)
    opts = subset.Options()
    opts.hinting = False
    opts.drop_tables.append('meta')
    opts.layout_features = ["kern", "mark", "mkmk", "ccmp", "liga", "calt", "rlig", "locl"]
    opts.name_IDs.extend([13, 14])
    sub = subset.Subsetter(options=opts)
    ui = [*range(0x20, 0x100), 0x2019, 0x2022, 0x2026, 0x21e7, 0x2318, 0x2325, 0x232b, 0x2713, 0xfffd]
    if name in {"Book", "Medium", "Title", "Fact", "Mono", "Text", "Small"}:
        ui += [*range(0x100, 0x250), *range(0x300, 0x370), *range(0x1e00, 0x1f00),
               *range(0x2000, 0x2300)]
    if name == "Small":
        # The countdown and device ages use Inter's tabular figures.
        for table in font["cmap"].tables:
            if table.isUnicode():
                for code in range(48, 58):
                    table.cmap[code] = table.cmap[code].removesuffix(".tf") + ".tf"
    if not weight:
        # Revealed values follow Rune's 20 pt line rhythm at 12 pt.
        font["hhea"].ascent += 183
        font["hhea"].descent -= 183
    sub.populate(unicodes=ui)
    sub.subset(font)
    if weight:
        instantiateVariableFont(font, {"wght": weight, "opsz": optical}, inplace=True)
    family = "Deadbolt UI " + name
    names = {1: family, 2: "Regular", 3: family + " v1.0", 4: family,
             6: "DeadboltUI-" + name, 16: family, 17: "Regular"}
    for n in font["name"].names:
        if n.nameID in names:
            n.string = names[n.nameID].encode(n.getEncoding())
    em = font["head"].unitsPerEm
    radius = min(0.0058 + 0.01 * luminance, 0.3 / (2 * size)) * em
    glyphs = font.getGlyphSet()
    outlines = {}
    for g in font.getGlyphOrder():
        if font["glyf"][g].isComposite():
            continue
        area = AreaPen(glyphs)
        glyphs[g].draw(area)
        pen = Smooth(glyphs, radius)
        pen.sign = copysign(1, area.value)
        glyphs[g].draw(pen)
        outlines[g] = pen.out.glyph()
    for g, glyph in outlines.items():
        font["glyf"][g] = glyph
    for g in font.getGlyphOrder():
        glyph = font["glyf"][g]
        glyph.recalcBounds(font["glyf"])
        w, _ = font["hmtx"].metrics[g]
        advance = max(0, w + round(em * tracking / size)) if w else 0
        font["hmtx"].metrics[g] = (advance, glyph.xMin)
    if "STAT" in font:
        del font["STAT"]
    font.save(out / (name + ".ttf"))


src = Path(argv[1])
out = Path(__file__).parent
for license in ["Inter-LICENSE.txt", "IBMPlexMono-LICENSE.txt"]:
    copyfile(src / license, out / license)
make("Book", 440, 13, -0.04, 1)
make("Medium", 530, 13, -0.04, 1)
make("Text", 400, 13, 0, 0.5)
make("Fact", 440, 11.5, 0, 0.25)
make("Caption", 530, 11, 0.05, 0.25)
make("Small", 440, 11, 0.05, 0.5)
make("Title", 600, 22, 0, 1, 22)
make("Wordmark", 600, 28, -0.84, 1, 28)
make("Welcome", 600, 40, -1.20, 1, 32)
make("Section", 600, 15, 0, 1, 15)
make("Badge", 500, 11, 0, 0.5)
make("Label", 530, 11, 0.05, 0.7)
make("About", 440, 12, 0, 0.5)
make("Mono", None, 13, 0, 1)
make("Hint", 440, 13, -0.04, 0.25)
make("MonoHint", None, 12, 0, 0.25)
make("Subheading", 500, 20, 0, 1, 20)
