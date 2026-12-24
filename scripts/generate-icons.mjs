import { mkdir, writeFile } from 'node:fs/promises';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { deflateSync } from 'node:zlib';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);
const buildDir = path.resolve(__dirname, '..', 'build');

function crc32(buffer) {
  let crc = 0xffffffff;
  for (let i = 0; i < buffer.length; i += 1) {
    crc ^= buffer[i];
    for (let j = 0; j < 8; j += 1) {
      const mask = -(crc & 1);
      crc = (crc >>> 1) ^ (0xedb88320 & mask);
    }
  }
  return (crc ^ 0xffffffff) >>> 0;
}

function pngChunk(type, data) {
  const typeBuffer = Buffer.from(type, 'ascii');
  const lenBuffer = Buffer.alloc(4);
  lenBuffer.writeUInt32BE(data.length, 0);
  const crcBuffer = Buffer.alloc(4);
  crcBuffer.writeUInt32BE(crc32(Buffer.concat([typeBuffer, data])), 0);
  return Buffer.concat([lenBuffer, typeBuffer, data, crcBuffer]);
}

function clamp(v, min = 0, max = 1) {
  return Math.max(min, Math.min(max, v));
}

function mixColor(bg, fg, alpha) {
  const a = clamp(alpha);
  return [
    Math.round(bg[0] * (1 - a) + fg[0] * a),
    Math.round(bg[1] * (1 - a) + fg[1] * a),
    Math.round(bg[2] * (1 - a) + fg[2] * a),
    255,
  ];
}

function renderIconRgba(size) {
  const data = Buffer.alloc(size * size * 4);
  const bg = [11, 15, 20, 255]; // #0B0F14
  const surface = [19, 25, 34, 255]; // #131922
  const border = [42, 54, 71, 255]; // #2A3647
  const accent = [96, 165, 250, 255]; // #60A5FA
  const light = [226, 232, 240, 255]; // #E2E8F0

  const pad = size * 0.08;
  const radius = size * 0.18;
  const half = size / 2;

  const distToSegment = (px, py, x1, y1, x2, y2) => {
    const dx = x2 - x1;
    const dy = y2 - y1;
    const lenSq = dx * dx + dy * dy;
    const t = lenSq === 0 ? 0 : clamp(((px - x1) * dx + (py - y1) * dy) / lenSq);
    const nx = x1 + t * dx;
    const ny = y1 + t * dy;
    return Math.hypot(px - nx, py - ny);
  };

  for (let y = 0; y < size; y += 1) {
    for (let x = 0; x < size; x += 1) {
      const px = x + 0.5;
      const py = y + 0.5;

      const rx = Math.max(0, Math.abs(px - half) - (half - pad - radius));
      const ry = Math.max(0, Math.abs(py - half) - (half - pad - radius));
      const roundedDist = Math.hypot(rx, ry) - radius;

      const idx = (y * size + x) * 4;
      if (roundedDist > 0.7) {
        data[idx] = 0;
        data[idx + 1] = 0;
        data[idx + 2] = 0;
        data[idx + 3] = 0;
        continue;
      }

      let color = roundedDist > -Math.max(1, size * 0.028) ? border : surface;

      // Subtle outer inner-bevel edge
      if (roundedDist > 0) {
        const edgeAlpha = clamp(1 - roundedDist / 0.7);
        color = [color[0], color[1], color[2], Math.round(edgeAlpha * 255)];
      } else {
        // Subtle geometric inner diamond frame
        const diamond = Math.abs(px - half) + Math.abs(py - half);
        const frameTarget = size * 0.31;
        const frameThick = Math.max(1.0, size * 0.022);
        if (Math.abs(diamond - frameTarget) < frameThick) {
          const alpha = clamp(1 - (Math.abs(diamond - frameTarget) - frameThick * 0.35) / (frameThick * 0.65));
          color = mixColor(color, bg, alpha * 0.55);
          color = mixColor(color, border, alpha * 0.9);
        }

        // Crisp stylized 'K' architectural mark
        const stroke = Math.max(1.3, size * 0.055);
        const dStem = distToSegment(px, py, size * 0.36, size * 0.27, size * 0.36, size * 0.73);
        const dUpper = distToSegment(px, py, size * 0.39, size * 0.5, size * 0.64, size * 0.27);
        const dLower = distToSegment(px, py, size * 0.42, size * 0.47, size * 0.65, size * 0.73);

        if (dStem < stroke) {
          color = mixColor(color, light, clamp(stroke - dStem + 0.5));
        }
        if (dUpper < stroke * 0.92) {
          color = mixColor(color, accent, clamp(stroke * 0.92 - dUpper + 0.5));
        }
        if (dLower < stroke * 0.92) {
          color = mixColor(color, light, clamp(stroke * 0.92 - dLower + 0.5));
        }
      }

      data[idx] = color[0];
      data[idx + 1] = color[1];
      data[idx + 2] = color[2];
      data[idx + 3] = color[3];
    }
  }

  return data;
}

function encodePng(size, rgba) {
  const signature = Buffer.from([137, 80, 78, 71, 13, 10, 26, 10]);
  const ihdr = Buffer.alloc(13);
  ihdr.writeUInt32BE(size, 0);
  ihdr.writeUInt32BE(size, 4);
  ihdr[8] = 8; // bit depth
  ihdr[9] = 6; // RGBA
  ihdr[10] = 0;
  ihdr[11] = 0;
  ihdr[12] = 0;

  const stride = size * 4;
  const raw = Buffer.alloc((stride + 1) * size);
  for (let y = 0; y < size; y += 1) {
    raw[y * (stride + 1)] = 0; // filter type 0
    rgba.copy(raw, y * (stride + 1) + 1, y * stride, (y + 1) * stride);
  }

  const idat = deflateSync(raw, { level: 9 });
  return Buffer.concat([signature, pngChunk('IHDR', ihdr), pngChunk('IDAT', idat), pngChunk('IEND', Buffer.alloc(0))]);
}

function encodeIco(pngEntries) {
  const header = Buffer.alloc(6);
  header.writeUInt16LE(0, 0); // reserved
  header.writeUInt16LE(1, 2); // icon type
  header.writeUInt16LE(pngEntries.length, 4);

  const dirSize = 16 * pngEntries.length;
  let offset = 6 + dirSize;
  const directory = [];

  for (const entry of pngEntries) {
    const dir = Buffer.alloc(16);
    dir[0] = entry.size >= 256 ? 0 : entry.size;
    dir[1] = entry.size >= 256 ? 0 : entry.size;
    dir[2] = 0;
    dir[3] = 0;
    dir.writeUInt16LE(1, 4); // planes
    dir.writeUInt16LE(32, 6); // bpp
    dir.writeUInt32LE(entry.png.length, 8);
    dir.writeUInt32LE(offset, 12);
    offset += entry.png.length;
    directory.push(dir);
  }

  return Buffer.concat([header, ...directory, ...pngEntries.map((e) => e.png)]);
}

async function generateIcons() {
  await mkdir(buildDir, { recursive: true });
  const sizes = [16, 32, 48, 256];
  const entries = sizes.map((size) => ({
    size,
    png: encodePng(size, renderIconRgba(size)),
  }));

  const png256 = entries.find((e) => e.size === 256).png;
  const ico = encodeIco(entries);

  await writeFile(path.join(buildDir, 'icon.png'), png256);
  await writeFile(path.join(buildDir, 'icon.ico'), ico);
  console.log('[icons:generate] Generated build/icon.png (256x256) and build/icon.ico (16/32/48/256).');
}

generateIcons().catch((error) => {
  console.error('[icons:generate] Failed:', error);
  process.exitCode = 1;
});
