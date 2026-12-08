import fs from "node:fs";
import path from "node:path";

const W = 32;
const H = 32;
const outPath = path.resolve("desktop", "token-lab.ico");
fs.mkdirSync(path.dirname(outPath), { recursive: true });

// 6-byte ICONDIR + 16-byte ICONDIRENTRY + 40-byte BITMAPINFOHEADER + 32x32 BGRA + 128-byte AND mask
const xorSize = W * H * 4;
const andSize = (W / 8) * H;
const dibSize = 40 + xorSize + andSize;
const buf = Buffer.alloc(6 + 16 + dibSize, 0);

// ICONDIR
buf.writeUInt16LE(0, 0);
buf.writeUInt16LE(1, 2);
buf.writeUInt16LE(1, 4);

// ICONDIRENTRY
buf[6] = W;
buf[7] = H;
buf[8] = 0;
buf[9] = 0;
buf.writeUInt16LE(1, 10);
buf.writeUInt16LE(32, 12);
buf.writeUInt32LE(dibSize, 14);
buf.writeUInt32LE(22, 18);

// BITMAPINFOHEADER (biHeight is 2 * H for ICO XOR+AND)
buf.writeUInt32LE(40, 22);
buf.writeInt32LE(W, 26);
buf.writeInt32LE(H * 2, 30);
buf.writeUInt16LE(1, 34);
buf.writeUInt16LE(32, 36);
buf.writeUInt32LE(0, 38);
buf.writeUInt32LE(xorSize + andSize, 42);

function setPx(x, y, hex) {
  const row = H - 1 - y; // BMP is bottom-up
  const off = 62 + (row * W + x) * 4;
  buf[off] = hex & 0xff;          // B
  buf[off + 1] = (hex >> 8) & 0xff;  // G
  buf[off + 2] = (hex >> 16) & 0xff; // R
  buf[off + 3] = 255;                // A
}

const OBSIDIAN = 0x131211;
const TITANIUM = 0xeae4dc;
const CINNABAR = 0xce5e32;

for (let y = 0; y < H; y++) {
  for (let x = 0; x < W; x++) {
    let col = OBSIDIAN;
    if (x === 1 || x === W - 2 || y === 1 || y === H - 2) {
      col = TITANIUM;
    }
    // Geometric key bow (left ring) + shaft + teeth in Cinnabar Orange
    const inOuterRing = x >= 6 && x <= 14 && y >= 11 && y <= 20;
    const inInnerHole = x >= 9 && x <= 11 && y >= 14 && y <= 17;
    const inShaft = x >= 14 && x <= 25 && y >= 14 && y <= 17;
    const inTooth1 = x >= 19 && x <= 21 && y >= 18 && y <= 21;
    const inTooth2 = x >= 23 && x <= 25 && y >= 18 && y <= 22;
    if ((inOuterRing && !inInnerHole) || inShaft || inTooth1 || inTooth2) {
      col = CINNABAR;
    }
    setPx(x, y, col);
  }
}

fs.writeFileSync(outPath, buf);
console.log(`Generated ${outPath} (${buf.length} bytes)`);
