import hashlib
import io

import numpy as np
from PIL import Image, ImageOps
import imagehash

try:
    from pyzbar.pyzbar import decode as qrdecode
except (ImportError, OSError):
    qrdecode = None

try:
    import cv2
except ImportError:
    cv2 = None

SUPPORTED_IMAGE_FORMATS = {"PNG", "JPEG", "WEBP"}
MAX_IMAGE_PIXELS = 25_000_000


def _opencv_qr_payloads(image: Image.Image) -> list[str]:
    if cv2 is None:
        return []

    detector = cv2.QRCodeDetector()
    rgb = np.asarray(image.convert("RGB"))
    bgr = cv2.cvtColor(rgb, cv2.COLOR_RGB2BGR)
    candidates = [bgr]
    if max(bgr.shape[:2]) > 384:
        scale = 384 / max(bgr.shape[:2])
        dimensions = (round(bgr.shape[1] * scale), round(bgr.shape[0] * scale))
        candidates.append(cv2.resize(bgr, dimensions, interpolation=cv2.INTER_AREA))

    for candidate in candidates:
        payload, _, _ = detector.detectAndDecode(candidate)
        if payload:
            return [payload]
    return []


def analyze_image(data: bytes):
    with Image.open(io.BytesIO(data)) as uploaded:
        image_format = uploaded.format or "unknown"
        image_size = uploaded.size
        if image_format not in SUPPORTED_IMAGE_FORMATS:
            raise ValueError(f"Unsupported image format: {image_format}")
        if image_size[0] <= 0 or image_size[1] <= 0 or image_size[0] * image_size[1] > MAX_IMAGE_PIXELS:
            raise ValueError("Image dimensions exceed the supported pixel limit")
        uploaded.verify()

    with Image.open(io.BytesIO(data)) as uploaded:
        image = ImageOps.exif_transpose(uploaded).convert("RGB")

    result = {
        "format": image_format,
        "size": list(image.size),
        "sha256": hashlib.sha256(data).hexdigest(),
        "phash": str(imagehash.phash(image)),
        "qr_payloads": [],
        "qr_decode_status": "unavailable" if qrdecode is None and cv2 is None else "complete",
        "qr_decoder": "pyzbar" if qrdecode is not None else "opencv" if cv2 is not None else None,
        "ocr_text": "",
        "matches": [],
    }
    if qrdecode:
        try:
            result["qr_payloads"] = [
                decoded.data.decode("utf-8", "replace")
                for decoded in qrdecode(image)
            ]
        except Exception as exc:
            result["qr_decode_error"] = type(exc).__name__
    if not result["qr_payloads"] and cv2 is not None:
        try:
            result["qr_payloads"] = _opencv_qr_payloads(image)
            result["qr_decoder"] = "opencv"
            result["qr_decode_status"] = "complete"
        except cv2.error as exc:
            result["qr_decode_status"] = "error"
            result["qr_decode_error"] = type(exc).__name__
    # No brand is asserted without a configured local reference image.
    return result
