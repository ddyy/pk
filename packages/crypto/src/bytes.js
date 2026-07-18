const BASE64 = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
const BASE64_VALUE = new Int16Array(128).fill(-1);
for (let i = 0; i < BASE64.length; i++) BASE64_VALUE[BASE64.charCodeAt(i)] = i;

export const EMPTY = new Uint8Array(0);
export const utf8 = (value) => new TextEncoder().encode(value);

export function bytes(value, length, name = "value") {
  if (!(value instanceof Uint8Array)) throw new TypeError(`${name} must be a Uint8Array`);
  if (length !== undefined && value.length !== length) throw new TypeError(`${name} must be ${length} bytes`);
  return value;
}

export function concat(...parts) {
  const length = parts.reduce((sum, part) => sum + bytes(part).length, 0);
  const out = new Uint8Array(length);
  let offset = 0;
  for (const part of parts) {
    out.set(part, offset);
    offset += part.length;
  }
  return out;
}

export function equal(a, b) {
  if (!(a instanceof Uint8Array) || !(b instanceof Uint8Array) || a.length !== b.length) return false;
  let diff = 0;
  for (let i = 0; i < a.length; i++) diff |= a[i] ^ b[i];
  return diff === 0;
}

export function allZero(value) {
  let acc = 0;
  for (const byte of value) acc |= byte;
  return acc === 0;
}

export function u32(value) {
  if (!Number.isInteger(value) || value < 0 || value > 0xffffffff) throw new RangeError("value is not a uint32");
  const out = new Uint8Array(4);
  new DataView(out.buffer).setUint32(0, value, false);
  return out;
}

export function u64(value) {
  if (!Number.isSafeInteger(value) || value < 0) throw new RangeError("value is not a non-negative safe integer");
  const out = new Uint8Array(8);
  const view = new DataView(out.buffer);
  const big = BigInt(value);
  view.setUint32(0, Number(big >> 32n), false);
  view.setUint32(4, Number(big & 0xffffffffn), false);
  return out;
}

export function readU32(value, offset) {
  if (offset < 0 || offset + 4 > value.length) throw new RangeError("truncated uint32");
  return new DataView(value.buffer, value.byteOffset + offset, 4).getUint32(0, false);
}

export function readU64(value, offset) {
  if (offset < 0 || offset + 8 > value.length) throw new RangeError("truncated uint64");
  const view = new DataView(value.buffer, value.byteOffset + offset, 8);
  const big = (BigInt(view.getUint32(0, false)) << 32n) | BigInt(view.getUint32(4, false));
  if (big > BigInt(Number.MAX_SAFE_INTEGER)) throw new RangeError("uint64 exceeds JavaScript safe integer range");
  return Number(big);
}

export function encodeBase64(value, { padding = false } = {}) {
  bytes(value);
  let out = "";
  for (let i = 0; i < value.length; i += 3) {
    const a = value[i];
    const haveB = i + 1 < value.length;
    const haveC = i + 2 < value.length;
    const b = haveB ? value[i + 1] : 0;
    const c = haveC ? value[i + 2] : 0;
    out += BASE64[a >>> 2];
    out += BASE64[((a & 3) << 4) | (b >>> 4)];
    if (haveB) out += BASE64[((b & 15) << 2) | (c >>> 6)];
    else if (padding) out += "=";
    if (haveC) out += BASE64[c & 63];
    else if (padding) out += "=";
  }
  return out;
}

export function decodeBase64(value, { padding = false } = {}) {
  if (typeof value !== "string") return null;
  if (padding) {
    if (!/^[A-Za-z0-9+/]*={0,2}$/.test(value) || value.length % 4 !== 0) return null;
  } else if (!/^[A-Za-z0-9+/]*$/.test(value) || value.length % 4 === 1) return null;

  const stripped = padding ? value.replace(/=+$/, "") : value;
  const outputLength = Math.floor((stripped.length * 6) / 8);
  const out = new Uint8Array(outputLength);
  let accumulator = 0;
  let bits = 0;
  let offset = 0;
  for (let i = 0; i < stripped.length; i++) {
    const code = stripped.charCodeAt(i);
    if (code >= BASE64_VALUE.length || BASE64_VALUE[code] < 0) return null;
    accumulator = (accumulator << 6) | BASE64_VALUE[code];
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out[offset++] = (accumulator >>> bits) & 0xff;
    }
  }
  if (bits > 0 && (accumulator & ((1 << bits) - 1)) !== 0) return null;
  if (encodeBase64(out, { padding }) !== value) return null;
  return out;
}
