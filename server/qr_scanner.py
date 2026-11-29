"""
PhishGuard - QR code scanner ("quishing" = QR-code phishing).

The user uploads a photo or screenshot of a QR code.  OpenCV finds and
decodes it; if it contains a link, the link is checked like any other URL
(without opening it).
"""

import numpy as np

try:
    import cv2
except ImportError:   # pip install opencv-python-headless
    cv2 = None

MAX_PIXELS = 4000 * 4000


def decode_qr(image_bytes):
    """Return the list of texts found in QR codes in the image."""
    if cv2 is None:
        raise RuntimeError("QR scanning needs OpenCV: pip install opencv-python-headless")
    data = np.frombuffer(image_bytes, dtype=np.uint8)
    img = cv2.imdecode(data, cv2.IMREAD_COLOR)
    if img is None:
        raise ValueError("The file is not a readable image")
    if img.shape[0] * img.shape[1] > MAX_PIXELS:
        scale = (MAX_PIXELS / (img.shape[0] * img.shape[1])) ** 0.5
        img = cv2.resize(img, None, fx=scale, fy=scale)
    detector = cv2.QRCodeDetector()
    texts = []
    try:
        ok, decoded, _, _ = detector.detectAndDecodeMulti(img)
        if ok:
            texts = [t for t in decoded if t]
    except cv2.error:
        texts = []
    if not texts:   # second try: single-code decoder on a grey, enlarged copy
        grey = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
        grey = cv2.resize(grey, None, fx=2, fy=2, interpolation=cv2.INTER_NEAREST)
        text, _, _ = detector.detectAndDecode(grey)
        if text:
            texts = [text]
    return texts
