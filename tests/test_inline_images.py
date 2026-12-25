import base64
import json
import struct
import zlib

from prismor.runtime.inline_images import public, strip_images, strip_images_deep


def _png() -> str:
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))
    raw = b"".join(b"\x00" + bytes(range(256))[:192] for _ in range(64))  # 64x64 RGB rows
    png = (b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", 64, 64, 8, 2, 0, 0, 0))
           + chunk(b"IDAT", zlib.compress(raw, 0)) + chunk(b"IEND", b""))
    return base64.b64encode(png).decode()


def _jpeg() -> str:
    return base64.b64encode(b"\xff\xd8\xff\xe0" + bytes(range(256)) * 4 + b"\xff\xd9").decode()


def test_every_payload_shape_becomes_one_image_and_placeholders():
    png, jpg = _png(), _jpeg()
    raw = {
        "response": "Read it: " + png[:3000] + "… (more chars)",  # a clipped flat copy
        "metadata": {"raw": {"tool_response": {"type": "image", "file": {"base64": png, "type": "image/png"}}}},
        "blocks": [{"type": "image", "source": {"type": "base64", "media_type": "image/jpeg", "data": jpg}},
                   {"type": "image", "data": "data:image/jpeg;base64," + jpg, "mimeType": "image/jpeg"}],
    }
    out, images = strip_images_deep(raw)
    text = json.dumps(out)
    assert [(i["n"], i["mime"]) for i in images] == [(1, "image/png"), (2, "image/jpeg")]
    assert png[:300] not in text and jpg[:300] not in text
    assert out["metadata"]["raw"]["tool_response"]["file"]["base64"].startswith("[image 1: png")
    assert out["blocks"][1]["data"].startswith("[image 2: jpeg")
    # The clipped copy comes first in the walk and still names the whole image.
    assert out["response"].startswith("Read it: [image 1: png")
    assert all("_b64" not in i for i in public(images))
    assert base64.b64decode(public(images)[0]["src"].split(",", 1)[1]).startswith(b"\x89PNG")


def test_cut_image_is_named_not_drawn_and_plain_text_is_left_alone():
    text, images = strip_images("x " + _png()[:2000])
    assert images == [] and text.startswith("x [image: png") and text.endswith("incomplete]")
    plain = "A" * 5000 + " iVBORw0KGgo short"
    assert strip_images(plain) == (plain, [])


def test_keep_false_only_names_images():
    text, images = strip_images("shot " + _jpeg(), keep=False)
    assert images == [] and text.startswith("shot [image: jpeg") and "incomplete" not in text
    clipped = strip_images("shot " + _jpeg()[:600] + "\n… [9000 more characters]", keep=False)[0]
    assert clipped.startswith("shot [image: jpeg, 1 KB, incomplete]")


def test_only_text_that_can_hold_an_image_is_searched(monkeypatch):
    """The pattern is slow on long text, and a session page strips every payload."""
    from prismor.runtime import inline_images

    for magic, kind in zip(inline_images._MAGIC, ("png", "jpeg", "gif", "webp")):
        for lead in ("", "data:image/x;base64,"):
            out = strip_images("shot " + lead + magic + "A" * 300, keep=False)[0]
            assert out.startswith(f"shot [image: {kind}, "), (magic, lead)
    monkeypatch.setattr(inline_images, "_IMAGE_RE", None)  # searching would now raise
    plain = json.dumps({"stdout": "no picture here " * 500})
    assert strip_images(plain) == (plain, [])
