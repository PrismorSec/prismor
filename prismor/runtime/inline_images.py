"""Base64 images inside event payloads.

A Read of a PNG or a browser screenshot lands in the hook payload as a long
base64 string. Shown as text it is unreadable, and every place that clips a
payload cuts it mid-image. ``strip_images`` swaps each one for a short
placeholder and hands back the images that decode whole, so a view can draw
them instead.
"""
from __future__ import annotations

import base64
import binascii
import re
from typing import Any, Dict, List, Tuple

# Matched by the file's own magic bytes as base64, so the shape of the payload
# (Read's file.base64, a content block's source.data, MCP's data) never matters.
_MAGIC = ("iVBORw0KGgo", "/9j/", "R0lGOD", "UklGR")
_IMAGE_RE = re.compile(
    r"(?:data:image/[\w.+-]+;base64,)?"
    r"((?:" + "|".join(_MAGIC) + r")[A-Za-z0-9+/]{200,}={0,2})"
)
_MAX_IMAGES = 12
_MAX_BYTES = 8 * 1024 * 1024


def _sniff(data: bytes) -> str:
    """The image type when ``data`` is a whole png, jpeg, gif or webp."""
    if data.startswith(b"\x89PNG\r\n\x1a\n") and data.rstrip(b"\x00").endswith(b"IEND\xaeB`\x82"):
        return "png"
    if data.startswith(b"\xff\xd8\xff") and data.rstrip(b"\x00").endswith(b"\xff\xd9"):
        return "jpeg"
    if data.startswith((b"GIF87a", b"GIF89a")) and data.endswith(b";"):
        return "gif"
    if data[:4] == b"RIFF" and data[8:12] == b"WEBP" and int.from_bytes(data[4:8], "little") + 8 <= len(data):
        return "webp"
    return ""


def _kind(b64: str) -> str:
    return {"i": "png", "/": "jpeg", "R": "gif", "U": "webp"}[b64[0]]


# An oversize string reaches the scanners already cut to a head and a tail
# (payload_bounds), so a large image never decodes whole there.
_ONLY_IMAGE_RE = re.compile(_IMAGE_RE.pattern + r"(\n\[prismor: \d+ characters elided\]\n[A-Za-z0-9+/]*={0,2})?")


def is_image(text: Any) -> bool:
    """True when ``text`` is one base64 image and nothing else, so there are no
    words in it to scan or mask. Text around or after an image, or an image that
    does not decode whole, is not: it is scanned like any other string."""
    m = _ONLY_IMAGE_RE.fullmatch(text) if isinstance(text, str) and len(text) >= 200 else None
    if m is None:
        return False
    if m.group(2):
        return True
    try:
        return bool(_sniff(base64.b64decode(m.group(1), validate=True)))
    except (binascii.Error, ValueError):
        return False


def strip_images(text: str, images: List[Dict[str, Any]] | None = None, keep: bool = True) -> Tuple[str, List[Dict[str, Any]]]:
    """``text`` with each base64 image replaced by ``[image N: png, 84 KB]``.

    With ``keep``, images that decode whole are appended to ``images`` as
    ``{"n", "mime", "kb", "src"}`` (a data URL), the same image once.
    """
    images = [] if images is None else images
    if not isinstance(text, str) or len(text) < 200:
        return text, images
    # The pattern starts with an optional group, so it is tried at every
    # character. Most payloads hold no image: a substring check says so at once.
    if not any(magic in text for magic in _MAGIC):
        return text, images

    def swap(m: "re.Match[str]") -> str:
        b64 = m.group(1)
        kb = max(1, len(b64) * 3 // 4 // 1024)
        # The same image again, or a clipped copy of it (a flattened response).
        src = next((im for im in images if im.get("_b64", "").startswith(b64)), None)
        broken = False
        if src is None and keep and len(images) < _MAX_IMAGES and len(b64) * 3 // 4 <= _MAX_BYTES:
            try:
                kind = _sniff(base64.b64decode(b64 + "=" * (-len(b64) % 4), validate=True))
            except (binascii.Error, ValueError):
                kind = ""
            if kind:
                src = {"n": len(images) + 1, "mime": "image/" + kind, "kb": kb,
                       "src": f"data:image/{kind};base64,{b64}", "_b64": b64}
                images.append(src)
            broken = not kind
        # A view's own clip ("…") ends it early, so the size is a floor.
        broken = broken or text[m.end():m.end() + 3].lstrip().startswith("…")
        if src is not None:
            return f"[image {src['n']}: {_kind(b64)}, {src['kb']} KB]"
        # Did not decode whole: clipped somewhere before it reached us.
        return f"[image: {_kind(b64)}, {kb} KB{', incomplete' if broken else ''}]"

    return _IMAGE_RE.sub(swap, text), images


def _walk(obj: Any, images: List[Dict[str, Any]], keep: bool) -> Any:
    if isinstance(obj, str):
        return strip_images(obj, images, keep)[0]
    if isinstance(obj, dict):
        return {k: _walk(v, images, keep) for k, v in obj.items()}
    if isinstance(obj, list):
        return [_walk(v, images, keep) for v in obj]
    return obj


def strip_images_deep(obj: Any, keep: bool = True) -> Tuple[Any, List[Dict[str, Any]]]:
    """``strip_images`` over every string in a JSON-shaped value. Images are
    collected first, so a clipped copy met before the whole one still names it."""
    images: List[Dict[str, Any]] = []
    if keep:
        _walk(obj, images, True)
    return _walk(obj, images, False), images


def public(images: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The images without the matching key, for a response."""
    return [{k: v for k, v in im.items() if not k.startswith("_")} for im in images]
