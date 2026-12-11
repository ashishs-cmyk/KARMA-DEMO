"""Heuristic AI-image analysis engine for KARMA.

Performs five families of forensic checks on an image:
  1. Metadata & provenance  - EXIF, XMP, PNG text chunks, C2PA manifests
  2. Noise fingerprint      - sensor grain vs synthetic noise patterns
  3. Frequency spectrum     - FFT energy distribution & upscaling artifacts
  4. File structure         - container layout, canvas size, encoding tables
  5. Color & entropy        - palette size, tonal entropy, saturation

IMPORTANT: This is a screening tool based on file forensics and signal
heuristics. It is NOT a definitive detector. Always combine with human
judgment and, for critical decisions, a dedicated detection API.
"""

import io
import struct
import zlib

import numpy as np
from PIL import Image, ImageFilter, ImageOps

MAX_BYTES = 20 * 1024 * 1024  # 20 MB

# Only matched against *text* metadata segments (XMP, COM, PNG chunks, EXIF
# Software) — never against compressed pixel data, where short strings can
# occur by chance.
AI_KEYWORDS = [
    "stable diffusion", "midjourney", "dall-e", "dall·e", "dalle", "firefly",
    "leonardo", "comfyui", "automatic1111", "a1111", "invokeai", "diffusion",
    "imagen", "ideogram", "recraft", "flux.1", "sdxl", "nightcafe",
    "bing image creator", "image creator", "chatgpt", "openai", "gemini",
    "nano banana", "grok", "krea", "playground", "tensor.art",
    "civitai", "dreamstudio", "stability ai", "adobe firefly",
]

GEN_PARAM_KEYWORDS = [
    "negative prompt", "steps:", "sampler:", "cfg scale",
    "seed:", "model:", "prompt:", "size:", "denoising strength",
]


def _safe_decode(b: bytes) -> str:
    return b.decode("utf-8", errors="ignore")


def _clamp(v, lo, hi):
    return max(lo, min(hi, v))


# ---------------------------------------------------------------------------
# Container parsing helpers
# ---------------------------------------------------------------------------

def parse_png_chunks(data: bytes):
    """Return list of (chunk_type, chunk_data) for a PNG byte stream."""
    chunks = []
    if data[:8] != b"\x89PNG\r\n\x1a\n":
        return chunks
    pos = 8
    while pos + 8 <= len(data):
        length = struct.unpack(">I", data[pos:pos + 4])[0]
        ctype = data[pos + 4:pos + 8].decode("latin1")
        cdata = data[pos + 8:pos + 8 + length]
        chunks.append((ctype, cdata))
        pos += 12 + length
        if ctype == "IEND" or length > 50_000_000:
            break
    return chunks


def parse_jpeg_segments(data: bytes):
    """Return list of (marker_byte, segment_data) up to the start of scan."""
    segs = []
    if data[:2] != b"\xff\xd8":
        return segs
    pos = 2
    while pos + 4 <= len(data):
        if data[pos] != 0xFF:
            break
        marker = data[pos + 1]
        if marker in (0xD8, 0xD9) or 0xD0 <= marker <= 0xD7:
            pos += 2
            continue
        if marker == 0xDA:  # start of scan — compressed data follows
            break
        length = struct.unpack(">H", data[pos + 2:pos + 4])[0]
        if length < 2:
            break
        segs.append((marker, data[pos + 4:pos + 2 + length]))
        pos += 2 + length
    return segs


def _downscale(img: Image.Image, max_side: int) -> Image.Image:
    w, h = img.size
    if max(w, h) <= max_side:
        return img
    r = max_side / max(w, h)
    return img.resize((max(1, int(w * r)), max(1, int(h * r))))


# ---------------------------------------------------------------------------
# Signal 1 — Metadata & provenance
# ---------------------------------------------------------------------------

def metadata_signal(data: bytes, fmt: str, img: Image.Image) -> dict:
    findings = []
    score = 50.0

    # --- PNG text chunks (Stable Diffusion / A1111 / ComfyUI embed params) ---
    if fmt == "PNG":
        for ctype, cdata in parse_png_chunks(data):
            if ctype in ("tEXt", "iTXt", "zTXt"):
                try:
                    raw = zlib.decompress(cdata.split(b"\x00", 1)[1]) if ctype == "zTXt" else cdata
                except Exception:
                    raw = cdata
                text = _safe_decode(raw)
                low = text.lower()
                if any(k in low for k in GEN_PARAM_KEYWORDS):
                    findings.append(
                        "PNG text chunk contains generation parameters (prompt / sampler / seed). "
                        "This is a strong provenance indicator, but metadata can be edited or copied."
                    )
                    score = max(score, 96.0)
                elif any(k in low for k in AI_KEYWORDS):
                    findings.append("PNG text metadata references a known AI tool; metadata is not tamper-proof.")
                    score = max(score, 88.0)
                else:
                    findings.append(f"PNG {ctype} text metadata present; it does not identify an AI generator.")

    # --- JPEG APP segments (text segments only — never compressed data) ---
    if fmt == "JPEG":
        for marker, seg in parse_jpeg_segments(data):
            if marker == 0xE1:  # APP1: EXIF or XMP
                text = _safe_decode(seg)
                low = text.lower()
                if "xmp" in low or "rdf" in low:
                    if any(k in low for k in AI_KEYWORDS):
                        findings.append("XMP packet references an AI generation tool.")
                        score = max(score, 85.0)
                    else:
                        findings.append("XMP metadata packet present.")
            elif marker == 0xE0:  # APP0: JFIF
                if "jfif" in _safe_decode(seg).lower():
                    findings.append("JFIF header present (standard JPEG encoding).")
            elif marker == 0xFE:  # COM: pure text comment
                low = _safe_decode(seg).lower()
                if any(k in low for k in AI_KEYWORDS):
                    findings.append("JPEG comment references an AI generation tool.")
                    score = max(score, 85.0)

    # --- C2PA / content credentials: inspect metadata containers, not pixels ---
    c2pa_parts = []
    if fmt == "JPEG":
        c2pa_parts.extend(seg for marker, seg in parse_jpeg_segments(data) if marker == 0xEB)
    elif fmt == "PNG":
        c2pa_parts.extend(cdata for ctype, cdata in parse_png_chunks(data) if ctype in ("caBX", "iTXt", "tEXt"))
    if any(b"c2pa" in part.lower() or b"jumbf" in part.lower() for part in c2pa_parts):
        findings.append(
            "C2PA/content-credentials metadata detected. It records provenance; "
            "by itself it does not establish that an image is AI-generated."
        )

    # --- EXIF ---
    exif = None
    try:
        exif = img.getexif()
    except Exception:
        exif = None
    if exif:
        tags = {}
        for tag_id, val in exif.items():
            try:
                tags[Image.ExifTags.TAGS.get(tag_id, str(tag_id))] = str(val)
            except Exception:
                pass
        software = tags.get("Software", "")
        make = tags.get("Make", "")
        model = tags.get("Model", "")
        if software:
            findings.append(f"EXIF Software tag: “{software[:80]}”.")
            if any(k in software.lower() for k in AI_KEYWORDS):
                score = max(score, 85.0)
        if make or model:
            findings.append(f"EXIF camera info: {make} {model}".strip() + " (supporting provenance only; EXIF can be copied or changed).")
            score = min(score, 45.0)
        if not findings:
            findings.append(f"EXIF block present ({len(tags)} tags, no camera info).")
    else:
        if not findings:
            findings.append(
                "No EXIF metadata found. Messaging apps, editors, screenshots, and privacy settings "
                "often remove it; missing EXIF is not evidence of AI by itself."
            )
            score = 50.0

    return {"score": round(score, 1), "findings": findings}


# ---------------------------------------------------------------------------
# Signal 2 — Noise fingerprint (flat-region analysis)
# ---------------------------------------------------------------------------

def noise_signal(img: Image.Image) -> dict:
    gray = _downscale(img.convert("L"), 1024)
    arr = np.asarray(gray, dtype=np.float64)
    img_std = float(arr.std()) or 1.0

    # Overall residual vs median filter (informational)
    smooth = np.asarray(gray.filter(ImageFilter.MedianFilter(3)), dtype=np.float64)
    ratio_old = float((arr - smooth).std() / img_std)

    # Flat-region noise: 16x16 blocks, flattest quartile
    bs = 16
    H, W = arr.shape
    blocks = []
    for y in range(0, H - bs + 1, bs):
        for x in range(0, W - bs + 1, bs):
            b = arr[y:y + bs, x:x + bs]
            blocks.append((float(b.std()), b))
    if not blocks:  # tiny image fallback
        blocks = [(float(arr.std()), arr)]
    blocks.sort(key=lambda t: t[0])
    flat = blocks[:max(4, len(blocks) // 4)]
    ratio_flat = float(np.mean([s for s, _ in flat])) / img_std

    acs = []
    for _, b in flat:
        r = b - b.mean()
        d = float((r * r).sum()) or 1.0
        acs.append(float((r[:, :-1] * r[:, 1:]).sum() / d))
    ac_flat = float(np.mean(acs))

    findings = [
        f"Overall noise ratio = {ratio_old:.3f}",
        f"Flat-region noise ratio = {ratio_flat:.3f}",
        f"Flat-region noise autocorrelation = {ac_flat:.3f}",
    ]
    score = 50.0
    if ac_flat > 0.6 and ratio_flat > 0.055:
        findings.append("Noise present in flat areas is spatially correlated — a synthetic pattern, not sensor grain.")
        score += 18
    elif ac_flat < 0.35:
        findings.append("Noise looks like uncorrelated sensor grain.")
        score -= 12
    if ratio_flat < 0.025:
        findings.append("Flat areas are suspiciously clean (plastic / rendered look).")
        score += 10
    elif ratio_flat > 0.09:
        findings.append("Heavy natural grain in flat areas.")
        score -= 8

    return {"score": round(_clamp(score, 5.0, 95.0), 1), "findings": findings}


# ---------------------------------------------------------------------------
# Signal 3 — Frequency spectrum
# ---------------------------------------------------------------------------

def frequency_signal(img: Image.Image) -> dict:
    gray = _downscale(img.convert("L"), 1024)
    arr = np.asarray(gray, dtype=np.float64)
    arr = arr - arr.mean()
    F = np.abs(np.fft.fftshift(np.fft.fft2(arr)))
    h, w = F.shape
    cy, cx = h // 2, w // 2
    y, x = np.ogrid[:h, :w]
    r = np.sqrt((y - cy) ** 2 + (x - cx) ** 2).astype(int)
    radial = np.bincount(r.ravel(), F.ravel())
    radial = radial / (np.arange(len(radial)) + 1)  # normalize by ring size
    total = radial.sum() or 1.0
    n = len(radial)

    high_band = float(radial[int(n * 0.6):int(n * 0.85)].sum() / total)
    xs = np.log(np.arange(1, n + 1))
    ys = np.log(radial + 1e-9)
    slope = float(np.polyfit(xs, ys, 1)[0])

    findings = [
        f"Spectral falloff slope = {slope:.2f}",
        f"High-frequency band share = {high_band:.3f}",
    ]
    score = 50.0

    # Diffusion outputs typically show a steeper spectral falloff than photos.
    slope_contrib = _clamp((-1.42 - slope) * 70.0, -16.0, 20.0)
    score += slope_contrib
    if slope_contrib >= 8:
        findings.append("Steep spectral falloff — typical of diffusion outputs.")
    elif slope_contrib <= -8:
        findings.append("Natural spectral falloff — typical of real photos.")

    if high_band < 0.0075:
        findings.append("Very little fine detail at high frequencies.")
        score += 10
    elif high_band > 0.014:
        findings.append("Rich high-frequency detail — typical of real photos.")
        score -= 10

    # Periodic spike check (upscaler checkerboard artifacts)
    if n > 40:
        kernel = np.ones(5) / 5
        smooth_r = np.convolve(radial, kernel, mode="same")
        outer = slice(n // 2, None)
        spikes = int((radial[outer] > smooth_r[outer] * 1.6).sum())
        findings.append(f"Periodic spectral spikes detected: {spikes}")
        if spikes >= 3:
            findings.append("Periodic spikes suggest upscaling artifacts.")
            score += 10

    return {"score": round(_clamp(score, 5.0, 95.0), 1), "findings": findings}


# ---------------------------------------------------------------------------
# Signal 4 — File structure
# ---------------------------------------------------------------------------

def structure_signal(data: bytes, fmt: str, img: Image.Image) -> dict:
    findings = []
    score = 50.0
    w, h = img.size
    findings.append(
        f"Format: {fmt} · {w}×{h}px · mode {img.mode} · {len(data) / 1024:.0f} KB"
    )

    ai_sizes = {
        (512, 512), (768, 768), (1024, 1024), (1024, 576), (576, 1024),
        (1216, 832), (832, 1216), (1536, 1024), (1024, 1536), (1344, 768),
        (768, 1344), (1792, 1024), (1024, 1792), (2048, 2048), (1024, 768),
        (768, 1024),
    }
    if (w, h) in ai_sizes:
        findings.append("Canvas size is also used by some AI tools; ordinary cameras and editors can produce it too.")
        score += 2

    if fmt == "PNG":
        types = [c[0] for c in parse_png_chunks(data)]
        shown = ", ".join(types[:8]) + ("…" if len(types) > 8 else "")
        findings.append(f"PNG chunk layout: {shown}")
        if "tEXt" in types or "iTXt" in types:
            score += 4
        if img.mode == "P":
            findings.append("Indexed-color (palette) PNG.")
    elif fmt == "JPEG":
        markers = {m for m, _ in parse_jpeg_segments(data)}
        if 0xDB in markers:
            findings.append("Custom JPEG quantization tables present.")
        if 0xC2 in markers:
            findings.append("Progressive JPEG encoding (rare in AI exports).")
            score -= 4
    elif fmt == "WEBP":
        findings.append("WebP container (common for web/AI exports).")
        score += 3
    elif fmt == "GIF":
        findings.append("GIF container.")

    return {"score": round(_clamp(score, 5.0, 95.0), 1), "findings": findings}


# ---------------------------------------------------------------------------
# Signal 5 — Color & entropy
# ---------------------------------------------------------------------------

def color_signal(img: Image.Image) -> dict:
    rgb = _downscale(img.convert("RGB"), 512)
    arr = np.asarray(rgb)
    flat = arr.reshape(-1, 3)
    if len(flat) > 200_000:
        flat = flat[:: len(flat) // 200_000]
    uniq = len(np.unique(flat, axis=0))

    hist, _ = np.histogram(arr, bins=64, range=(0, 255))
    p = hist / hist.sum()
    entropy = float(-(p[p > 0] * np.log2(p[p > 0])).sum())

    hsv = np.asarray(rgb.convert("HSV"), dtype=np.float64)
    sat_mean = float(hsv[:, :, 1].mean())

    findings = [
        f"Unique colors (sampled): {uniq:,}",
        f"Channel entropy: {entropy:.2f} bits",
        f"Mean saturation: {sat_mean:.0f}/255",
    ]
    score = 50.0
    if uniq < 5000:
        findings.append("Limited palette — more typical of illustrations/graphics than photos.")
        score += 8
    if entropy < 4.5:
        findings.append("Low tonal entropy (flat look).")
        score += 6
    elif entropy > 5.5:
        findings.append("Rich tonal range.")
        score -= 4

    return {"score": round(_clamp(score, 5.0, 95.0), 1), "findings": findings}


# ---------------------------------------------------------------------------
# Pairwise reference comparison — detects visible differences, not AI authorship
# ---------------------------------------------------------------------------

def _pair_analysis(reference_bytes: bytes, candidate_bytes: bytes):
    def load_rgb(data):
        with Image.open(io.BytesIO(data)) as source:
            image = ImageOps.exif_transpose(source).convert("RGB")
            image.load()
            return image

    reference = load_rgb(reference_bytes)
    candidate = load_rgb(candidate_bytes)
    rw, rh = reference.size
    cw, ch = candidate.size
    r_aspect = rw / max(1, rh)
    c_aspect = cw / max(1, ch)
    aspect_delta = abs(r_aspect - c_aspect) / max(1e-9, (r_aspect + c_aspect) / 2) * 100
    base = {
        "reference_dimensions": [rw, rh],
        "candidate_dimensions": [cw, ch],
        "dimensions_match": [rw, rh] == [cw, ch],
        "aspect_ratio_difference_pct": round(aspect_delta, 2),
        "is_ai_detection": False,
        "explanation": (
            "This compares visible pixels only. It cannot identify the editing tool or prove AI use; "
            "camera movement, crop, lighting, resizing, and compression also create differences."
        ),
    }
    if aspect_delta > 2.0:
        return {
            **base,
            "comparable": False,
            "reason": "Aspect ratios differ by more than 2%; cropping or reframing may make pixel localization misleading.",
        }, None, None, None

    aspect = (r_aspect + c_aspect) / 2
    target_w = 512
    target_h = max(64, int(round(target_w / max(aspect, 1e-6))))
    if target_h > 768:
        target_h = 768
        target_w = max(64, int(round(target_h * aspect)))
    target_size = (target_w, target_h)
    resampling = getattr(Image, "Resampling", Image).LANCZOS
    ref_small = reference.resize(target_size, resampling)
    cand_small = candidate.resize(target_size, resampling)
    ref_blur = np.asarray(ref_small.filter(ImageFilter.GaussianBlur(radius=0.8)), dtype=np.float32)
    cand_blur = np.asarray(cand_small.filter(ImageFilter.GaussianBlur(radius=0.8)), dtype=np.float32)
    diff = np.abs(ref_blur - cand_blur).mean(axis=2)

    tile = 16
    rows = (target_h + tile - 1) // tile
    cols = (target_w + tile - 1) // tile
    tile_scores = np.zeros((rows, cols), dtype=np.float32)
    hot_pixels = np.zeros((target_h, target_w), dtype=bool)
    hot_threshold = 18.0
    for ty in range(rows):
        for tx in range(cols):
            y0, y1 = ty * tile, min((ty + 1) * tile, target_h)
            x0, x1 = tx * tile, min((tx + 1) * tile, target_w)
            tile_scores[ty, tx] = float(diff[y0:y1, x0:x1].mean())
            if tile_scores[ty, tx] >= hot_threshold:
                hot_pixels[y0:y1, x0:x1] = True

    ys, xs = np.where(hot_pixels)
    bbox = None
    if len(xs):
        bbox = [
            round(float(xs.min()) / target_w, 4),
            round(float(ys.min()) / target_h, 4),
            round(float(xs.max() + 1) / target_w, 4),
            round(float(ys.max() + 1) / target_h, 4),
        ]
    stats = {
        **base,
        "comparable": True,
        "analysis_dimensions": [target_w, target_h],
        "mean_absolute_pixel_difference": round(float(diff.mean()), 2),
        "median_absolute_pixel_difference": round(float(np.median(diff)), 2),
        "p95_absolute_pixel_difference": round(float(np.percentile(diff, 95)), 2),
        "pixels_over_12_difference_pct": round(float((diff > 12).mean() * 100), 2),
        "pixels_over_24_difference_pct": round(float((diff > 24).mean() * 100), 2),
        "hotspot_tile_threshold": hot_threshold,
        "hotspot_area_pct": round(float(hot_pixels.mean() * 100), 2),
        "hotspot_bbox_relative": bbox,
        "map_explanation": "Red overlay in the difference map marks stronger pixel differences after mild blur and resize; it is not an AI-generated-region mask.",
    }
    return stats, diff, cand_small, tile_scores


def compare_image_pair(reference_bytes: bytes, candidate_bytes: bytes) -> dict:
    """Summarize pixel-level changes between a reference and candidate image."""
    stats, _, _, _ = _pair_analysis(reference_bytes, candidate_bytes)
    return stats


def difference_heatmap(reference_bytes: bytes, candidate_bytes: bytes) -> bytes:
    """Return a PNG with red overlay on high-difference pixels."""
    stats, diff, candidate, _ = _pair_analysis(reference_bytes, candidate_bytes)
    if not stats.get("comparable") or diff is None or candidate is None:
        raise ValueError(stats.get("reason", "Images could not be compared"))
    base = np.asarray(candidate, dtype=np.float32)
    alpha = np.clip((diff - 6.0) / 42.0, 0.0, 0.78)[..., None]
    red = np.zeros_like(base)
    red[:, :, 0] = 255.0
    red[:, :, 1] = 35.0
    red[:, :, 2] = 50.0
    overlay = np.clip(base * (1.0 - alpha) + red * alpha, 0, 255).astype(np.uint8)
    output = io.BytesIO()
    Image.fromarray(overlay, "RGB").save(output, format="PNG")
    return output.getvalue()


# ---------------------------------------------------------------------------
# Orchestration
# ---------------------------------------------------------------------------

def analyze_image(data: bytes, filename: str = "") -> dict:
    if len(data) > MAX_BYTES:
        raise ValueError("File exceeds the 20 MB limit")
    img = Image.open(io.BytesIO(data))
    img.load()
    fmt = (img.format or "UNKNOWN").upper()
    if fmt == "MPO":
        fmt = "JPEG"

    signals = []

    def add(name, weight, res, blurb):
        signals.append({
            "name": name,
            "weight": weight,
            "score": res["score"],
            "findings": res["findings"],
            "blurb": blurb,
        })

    add("Metadata & provenance", 0.35, metadata_signal(data, fmt, img),
        "EXIF, XMP, PNG text chunks, C2PA manifests")
    add("Noise fingerprint", 0.20, noise_signal(img),
        "Sensor grain vs synthetic noise patterns")
    add("Frequency spectrum", 0.20, frequency_signal(img),
        "FFT energy distribution & upscaling artifacts")
    add("File structure", 0.15, structure_signal(data, fmt, img),
        "Container layout, canvas size, encoding tables")
    add("Color & entropy", 0.10, color_signal(img),
        "Palette size, tonal entropy, saturation")

    total_w = sum(s["weight"] for s in signals)
    score = sum(s["score"] * s["weight"] for s in signals) / total_w

    # Embedded generation parameters are a strong provenance indicator, not proof.
    if any(s["score"] >= 95 for s in signals):
        score = max(score, 88.0)

    if score >= 57:
        verdict, tone = "Possible AI indicators — review", "danger"
    elif score <= 43:
        verdict, tone = "No strong AI indicators", "success"
    else:
        verdict, tone = "Inconclusive — human review", "warning"

    return {
        "file": {
            "name": filename,
            "size_bytes": len(data),
            "format": fmt,
            "width": img.size[0],
            "height": img.size[1],
            "mode": img.mode,
        },
        # Keep the old field as a compatibility alias only; neither field is calibrated.
        "screening_score": round(score, 1),
        "ai_probability": round(score, 1),
        "score_semantics": "Uncalibrated heuristic indicator; not a probability, proof of authorship, or fraud finding.",
        "verdict": verdict,
        "tone": tone,
        "signals": signals,
        "disclaimer": (
            "Local heuristic screening only — the score is not a calibrated probability or proof of AI authorship. "
            "Partial edits, re-encoding, screenshots, and WhatsApp/social-app compression can evade or confuse "
            "pixel checks. Do not use this result alone to deny a refund or accuse a customer; preserve source "
            "files and have a trained reviewer assess the full case."
        ),
    }
