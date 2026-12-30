"""A small PDF writer: headings, paragraphs and tables on A4, nothing else.

Why not a library: the same input must give the same bytes, on any machine, so `taintline verify` can
rebuild a report and compare it with the one in the bundle. For that reason the streams are not
compressed (zlib's output differs between builds) and the only dates are the ones passed in.

Text uses the fonts every PDF reader has (Helvetica, Courier) and the cp1252 character set. A
character outside it prints as "?"; reports keep the full text in their JSON file.
"""
from __future__ import annotations

import re

W, H = 595.28, 841.89            # A4, in points
LEFT, RIGHT, TOP, BOTTOM = 50, 50, 56, 54
INK, MUTED, LINE, SHADE = "1b1f24", "57606a", "d0d7de", "f3f5f7"

# advance widths for characters 32-255 (cp1252), 1/1000 of the font size
_WIDTHS = {
    "F1": """
    278 278 355 556 556 889 667 191 333 333 389 584 278 333 278 278 556 556 556 556 556 556 556
    556 556 556 278 278 584 584 584 556 1015 667 667 722 722 667 611 778 722 278 500 667 556 833
    722 778 667 778 722 667 611 722 667 944 667 667 611 278 278 278 469 556 333 556 556 500 556
    556 278 556 556 222 222 500 222 833 556 556 556 556 333 500 278 556 500 722 500 500 500 334
    260 334 584 0 744 0 222 556 333 1000 556 556 333 1000 667 333 1000 0 611 0 0 222 222 333 333
    350 556 1000 333 1000 500 333 944 0 500 667 278 333 556 556 556 556 260 556 333 737 370 556
    584 0 737 333 400 549 333 333 333 576 537 278 333 333 365 556 834 834 834 611 667 667 667
    667 667 667 1000 722 667 667 667 667 278 278 278 278 722 722 778 778 778 778 778 584 778 722
    722 722 722 667 667 611 556 556 556 556 556 556 889 500 556 556 556 556 278 278 278 278 556
    556 556 556 556 556 556 549 611 556 556 556 556 500 556 500
    """,
    "F2": """
    278 333 474 556 556 889 722 238 333 333 389 584 278 333 278 278 556 556 556 556 556 556 556
    556 556 556 333 333 584 584 584 611 975 722 722 722 722 667 611 778 722 278 556 722 611 833
    722 778 667 778 722 667 611 722 667 944 667 667 611 333 278 333 584 556 333 556 611 556 611
    556 333 611 611 278 278 556 278 889 611 611 611 611 389 556 333 611 556 778 556 556 500 389
    280 389 584 0 744 0 278 556 500 1000 556 556 333 1000 667 333 1000 0 611 0 0 278 278 500 500
    350 556 1000 333 1000 556 333 944 0 500 667 278 333 556 556 556 556 280 556 333 737 370 556
    584 0 737 333 400 549 333 333 333 576 556 278 333 333 365 556 834 834 834 611 722 722 722
    722 722 722 1000 722 667 667 667 667 278 278 278 278 722 722 778 778 778 778 778 584 778 722
    722 722 722 667 667 611 556 556 556 556 556 556 889 556 556 556 556 556 278 278 278 278 611
    611 611 611 611 611 611 549 611 611 611 611 611 556 611 556
    """,
}
WIDTHS = {k: [int(x) for x in v.split()] for k, v in _WIDTHS.items()}
FONTS = {"F1": "Helvetica", "F2": "Helvetica-Bold", "F3": "Courier"}


def _bytes(text: str) -> bytes:
    return re.sub(r"[\x00-\x1f\x7f]", " ", str(text)).encode("cp1252", "replace")


def text_width(text: str, font: str, size: float) -> float:
    data = _bytes(text)
    if font == "F3":
        return len(data) * 0.6 * size
    return sum(WIDTHS[font][b - 32] for b in data) * size / 1000


def wrap(text: str, font: str, size: float, width: float) -> list[str]:
    """Break at spaces; a single word wider than the column breaks after _ / - . or :, else anywhere."""
    lines: list[str] = []
    for para in str(text).split("\n"):
        cur = ""
        for word in para.split():
            trial = f"{cur} {word}" if cur else word
            if text_width(trial, font, size) <= width:
                cur = trial
                continue
            if cur:
                lines.append(cur)
            while text_width(word, font, size) > width and len(word) > 1:
                k = len(word) - 1
                while k > 1 and text_width(word[:k], font, size) > width:
                    k -= 1
                k = max((i for i in range(k // 3, k + 1) if word[i - 1] in "_/-.:"), default=k) or k
                lines.append(word[:k])
                word = word[k:]
            cur = word
        lines.append(cur)
    return lines


def _lit(text: str) -> bytes:
    b = _bytes(text).replace(b"\\", b"\\\\").replace(b"(", b"\\(").replace(b")", b"\\)")
    return b"(" + b + b")"


def _rgb(hex_: str) -> str:
    return " ".join(f"{int(hex_[i:i + 2], 16) / 255:.3f}" for i in (0, 2, 4))


class Pdf:
    def __init__(self, title: str, created: str, footer: str = ""):
        """`created`: ISO 8601 UTC time, written into the file's properties."""
        self.title, self.created, self.footer = title, created, footer
        self.pages: list[list[bytes]] = []
        self.marks: list[tuple[int, str, int, float]] = []       # level, text, page, y: the bookmarks
        self.new_page()

    # -- drawing ---------------------------------------------------------------------------------
    def new_page(self) -> None:
        self.pages.append([])
        self.y = H - TOP

    def _put(self, op: bytes) -> None:
        self.pages[-1].append(op)

    def _text(self, x: float, y: float, text: str, font: str, size: float, color: str = INK) -> None:
        self._put(f"BT {_rgb(color)} rg /{font} {size:g} Tf {x:.2f} {y:.2f} Td ".encode() + _lit(text) + b" Tj ET")

    def _rect(self, x: float, y: float, w: float, h: float, color: str) -> None:
        self._put(f"{_rgb(color)} rg {x:.2f} {y:.2f} {w:.2f} {h:.2f} re f".encode())

    def need(self, height: float) -> None:
        if self.y - height < BOTTOM:
            self.new_page()

    # -- blocks ----------------------------------------------------------------------------------
    def heading(self, text: str, level: int = 1, keep: float = 110) -> None:
        """`keep`: room that must be left under the heading, or it moves to the next page."""
        size = {0: 21, 1: 15, 2: 11.5}[level]
        lines = wrap(text, "F2", size, W - LEFT - RIGHT)
        gap = 0 if self.y > H - TOP - 1 else {0: 0, 1: 16, 2: 10}[level]
        self.need(gap + len(lines) * size * 1.25 + keep)
        self.y -= gap if self.y < H - TOP - 1 else 0
        self.marks.append((level, text, len(self.pages) - 1, self.y))
        for ln in lines:
            self.y -= size * 1.25
            self._text(LEFT, self.y + size * 0.25, ln, "F2", size)
        self.y -= 4

    def para(self, text: str, size: float = 9.5, font: str = "F1", color: str = INK, after: float = 5,
             indent: float = 0) -> None:
        for ln in wrap(text, font, size, W - LEFT - RIGHT - indent):
            self.need(size * 1.4)
            self.y -= size * 1.4
            self._text(LEFT + indent, self.y + size * 0.35, ln, font, size, color)
        self.y -= after

    def bullets(self, items: list[str], size: float = 9.5) -> None:
        for it in items:
            self.need(size * 1.4)
            self._text(LEFT + 4, self.y - size * 1.05, "\u2022", "F1", size, MUTED)
            self.para(it, size, after=2, indent=14)
        self.y -= 4

    def table(self, head: list[str] | None, widths: list[float], rows: list[list], size: float = 8.5) -> None:
        """Cells are text, or (text, color): a colored square in front of bold text, for a status.
        `widths` are shares of the page width. The header row, if any, repeats on every page."""
        total = W - LEFT - RIGHT
        cols = [total * w / sum(widths) for w in widths]
        pad, lead = 4, size * 1.32

        def lay(cells, bold):
            out = []
            for c, cw in zip(cells, cols, strict=True):
                color = c[1] if isinstance(c, tuple) else None
                font = "F2" if bold or color else "F1"
                lines = wrap(c[0] if color else c, font, size, cw - 2 * pad - (9 if color else 0))
                out.append((lines, font, color))
            return out, max(len(x[0]) for x in out) * lead + 2 * pad

        def draw(laid, first, last, shade):
            n = last - first
            height = n * lead + 2 * pad
            if shade:
                self._rect(LEFT, self.y - height, total, height, SHADE)
            x = LEFT
            for (lines, font, color), cw in zip(laid, cols, strict=True):
                off = 0
                if color:
                    off = 9
                    if first == 0:
                        self._rect(x + pad, self.y - pad - size * 0.88, 6, 6, color)
                for i, ln in enumerate(lines[first:last]):
                    self._text(x + pad + off, self.y - pad - size * 0.85 - i * lead, ln, font, size)
                x += cw
            self.y -= height
            self._rect(LEFT, self.y, total, 0.5, LINE)

        hd, hh = lay(head, True) if head else ([], 0)
        hn = max((len(x[0]) for x in hd), default=0)

        def header():
            if head:
                draw(hd, 0, hn, True)
            else:
                self._rect(LEFT, self.y, total, 0.5, LINE)

        first_row = lay(rows[0], False)[1] if rows else 0
        self.need(hh + min(first_row, 120))
        header()
        for r in rows:
            laid, height = lay(r, False)
            n, done = max(len(x[0]) for x in laid), 0
            if self.y - height < BOTTOM and height < H - TOP - BOTTOM - hh:
                self.new_page()
                header()
            while done < n:                       # only a row taller than a page is split
                room = int((self.y - BOTTOM - 2 * pad) // lead)
                if room < 1:
                    self.new_page()
                    header()
                    continue
                draw(laid, done, min(n, done + room), False)
                done += room
        self.y -= 8

    # -- file ------------------------------------------------------------------------------------
    def output(self) -> bytes:
        objs: list[bytes] = [b"", b""]            # 1 catalog, 2 page tree: filled in at the end

        def add(body: bytes) -> int:
            objs.append(body)
            return len(objs)

        fonts = b" ".join(
            f"/{k} {add(f'<< /Type /Font /Subtype /Type1 /BaseFont /{n} /Encoding /WinAnsiEncoding >>'.encode())} 0 R"
            .encode() for k, n in FONTS.items())
        ids = []
        for i, ops in enumerate(self.pages, 1):
            right = f"Page {i} of {len(self.pages)}"
            foot = [f"BT {_rgb(MUTED)} rg /F1 7.5 Tf {LEFT} 30 Td ".encode() + _lit(self.footer) + b" Tj ET",
                    f"BT {_rgb(MUTED)} rg /F1 7.5 Tf {W - RIGHT - text_width(right, 'F1', 7.5):.2f} 30 Td ".encode()
                    + _lit(right) + b" Tj ET"]
            data = b"\n".join(ops + foot)
            stream = add(b"<< /Length %d >>\nstream\n" % len(data) + data + b"\nendstream")
            ids.append(add(b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 %.2f %.2f] /Contents %d 0 R "
                           b"/Resources << /Font << " % (W, H, stream) + fonts + b" >> >> >>"))
        objs[1] = (b"<< /Type /Pages /Count %d /Kids [" % len(ids)
                   + b" ".join(b"%d 0 R" % i for i in ids) + b"] >>")
        tops = [m for m in self.marks if m[0] == 1]
        outline = b""
        if tops:
            root = len(objs) + 1
            add(b"<< /Type /Outlines /First %d 0 R /Last %d 0 R /Count %d >>" % (root + 1, root + len(tops), len(tops)))
            for k, (_, text, page, y) in enumerate(tops):
                link = b" /Prev %d 0 R" % (root + k) if k else b""
                link += b" /Next %d 0 R" % (root + k + 2) if k < len(tops) - 1 else b""
                add(b"<< /Title " + _lit(text) + b" /Parent %d 0 R" % root + link
                    + b" /Dest [%d 0 R /XYZ 0 %.2f 0] >>" % (ids[page], y + 10))
            outline = b" /Outlines %d 0 R /PageMode /UseOutlines" % root
        stamp = re.sub(r"\D", "", self.created[:19])
        info = add(b"<< /Title " + _lit(self.title) + b" /Producer (Taintline) /CreationDate (D:"
                   + stamp.encode() + b"Z) >>")
        objs[0] = (b"<< /Type /Catalog /Pages 2 0 R /Lang (en) /ViewerPreferences << /DisplayDocTitle true >>"
                   + outline + b" >>")
        out, at = bytearray(b"%PDF-1.7\n%\xe2\xe3\xcf\xd3\n"), []
        for i, body in enumerate(objs, 1):
            at.append(len(out))
            out += b"%d 0 obj\n" % i + body + b"\nendobj\n"
        xref = len(out)
        out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objs) + 1)
        out += b"".join(b"%010d 00000 n \n" % a for a in at)
        out += b"trailer\n<< /Size %d /Root 1 0 R /Info %d 0 R >>\nstartxref\n%d\n%%%%EOF\n" % (
            len(objs) + 1, info, xref)
        return bytes(out)
