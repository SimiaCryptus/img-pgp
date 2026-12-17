// Client-side 512x512 square crop & canonical RGBA extraction helper.

export const CANONICAL_SIZE = 512;

/**
 * Inspect whether raw bytes are a PNG and extract IHDR width/height without decoding pixels.
 */
export function inspectPngHeader(bytes) {
  if (bytes.length < 24) return null;
  const sig = [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a];
  for (let i = 0; i < 8; i++) {
    if (bytes[i] !== sig[i]) return null;
  }
  // IHDR chunk starts at byte 8: length(4), "IHDR"(4), width(4), height(4)
  if (
    bytes[12] !== 0x49 ||
    bytes[13] !== 0x48 ||
    bytes[14] !== 0x44 ||
    bytes[15] !== 0x52
  ) {
    return null;
  }
  const view = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
  return {
    width: view.getUint32(16, false),
    height: view.getUint32(20, false),
  };
}

/**
 * Load a File/Blob into an HTMLImageElement.
 */
export function loadImageFromBlob(blob) {
  return new Promise((resolve, reject) => {
    const url = URL.createObjectURL(blob);
    const img = new Image();
    img.onload = () => {
      URL.revokeObjectURL(url);
      resolve(img);
    };
    img.onerror = () => {
      URL.revokeObjectURL(url);
      reject(new Error('Failed to decode image in browser'));
    };
    img.src = url;
  });
}

/**
 * Render a center-cropped (with zoom and offset) 512x512 RGBA pixel buffer onto a canvas.
 */
export function renderCropToCanvas(img, canvas, { zoom = 1, offsetX = 0, offsetY = 0 } = {}) {
  canvas.width = CANONICAL_SIZE;
  canvas.height = CANONICAL_SIZE;
  const ctx = canvas.getContext('2d', { willReadFrequently: true });
  ctx.clearRect(0, 0, CANONICAL_SIZE, CANONICAL_SIZE);

  const minDim = Math.min(img.naturalWidth, img.naturalHeight);
  const cropSize = minDim / Math.max(1, zoom);
  const maxShiftX = Math.max(0, (img.naturalWidth - cropSize) / 2);
  const maxShiftY = Math.max(0, (img.naturalHeight - cropSize) / 2);

  const sx = (img.naturalWidth - cropSize) / 2 + offsetX * maxShiftX;
  const sy = (img.naturalHeight - cropSize) / 2 + offsetY * maxShiftY;

  ctx.imageSmoothingEnabled = true;
  ctx.imageSmoothingQuality = 'high';
  ctx.drawImage(img, sx, sy, cropSize, cropSize, 0, 0, CANONICAL_SIZE, CANONICAL_SIZE);

  return ctx.getImageData(0, 0, CANONICAL_SIZE, CANONICAL_SIZE).data;
}
