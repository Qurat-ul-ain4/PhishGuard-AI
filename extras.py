import io, textwrap
from reportlab.pdfgen.canvas import Canvas
from PIL import Image
import zxingcpp


def decode(data):
    if not data or len(data) > 4_000_000:
        raise ValueError
    im = Image.open(io.BytesIO(data), formats=["JPEG", "PNG"])
    if im.width * im.height > 6000000:
        raise ValueError
    codes = zxingcpp.read_barcodes(
        im.convert("RGB"), formats=zxingcpp.BarcodeFormat.QRCode
    )
    if len(codes) != 1:
        raise ValueError
    return codes[0].text


def pdf(r):
    buf = io.BytesIO()
    c = Canvas(buf, pagesize=(595, 842))
    y = 780
    for line in [
        "PhishGuard AI   /   URL review",
        r["label"],
        *r["reasons"],
        r["reputation"],
        r["action"],
        *[f"{k}   {v:.1%}" for k, v in r["scores"].items()],
        "Hostname scores are estimates. No page was opened.",
    ]:
        for t in textwrap.wrap(line, 64):
            if y < 50:
                c.showPage()
                y = 780
            c.setFillColorRGB(0.05, 0.23, 0.29)
            c.setFont(
                "Helvetica-Bold" if y == 780 else "Helvetica", 15 if y == 780 else 11
            )
            c.drawString(42, y, t)
            y -= 17
        y -= 10
    c.save()
    return buf.getvalue()
