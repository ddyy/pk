const CHARSET = "qpzry9x8gf2tvdw0s3jn54khce6mua7l";
const GENERATORS = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];

function polymod(values) {
  let checksum = 1;
  for (const value of values) {
    const top = checksum >>> 25;
    checksum = ((checksum & 0x1ffffff) << 5) ^ value;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) checksum ^= GENERATORS[i];
  }
  return checksum >>> 0;
}

function expandHrp(hrp) {
  const out = [];
  for (const char of hrp) out.push(char.charCodeAt(0) >>> 5);
  out.push(0);
  for (const char of hrp) out.push(char.charCodeAt(0) & 31);
  return out;
}

function convertBits(data, from, to, pad) {
  let accumulator = 0;
  let bits = 0;
  const out = [];
  const maximum = (1 << to) - 1;
  for (const value of data) {
    if (value < 0 || value >>> from) return null;
    accumulator = (accumulator << from) | value;
    bits += from;
    while (bits >= to) {
      bits -= to;
      out.push((accumulator >>> bits) & maximum);
    }
  }
  if (pad && bits) out.push((accumulator << (to - bits)) & maximum);
  else if (!pad && (bits >= from || ((accumulator << (to - bits)) & maximum))) return null;
  return out;
}

export function encodeBech32(hrp, data) {
  const words = convertBits(data, 8, 5, true);
  const values = [...expandHrp(hrp), ...words];
  const mod = polymod([...values, 0, 0, 0, 0, 0, 0]) ^ 1;
  const checksum = [];
  for (let i = 0; i < 6; i++) checksum.push((mod >>> (5 * (5 - i))) & 31);
  return hrp + "1" + [...words, ...checksum].map((word) => CHARSET[word]).join("");
}

export function decodeBech32(value) {
  if (typeof value !== "string" || (value !== value.toLowerCase() && value !== value.toUpperCase())) return null;
  const normalized = value.toLowerCase();
  const separator = normalized.lastIndexOf("1");
  if (separator < 1 || separator + 7 > normalized.length) return null;
  const hrp = normalized.slice(0, separator);
  const words = [];
  for (const char of normalized.slice(separator + 1)) {
    const word = CHARSET.indexOf(char);
    if (word === -1) return null;
    words.push(word);
  }
  if (polymod([...expandHrp(hrp), ...words]) !== 1) return null;
  const data = convertBits(words.slice(0, -6), 5, 8, false);
  return data === null ? null : { hrp, data: new Uint8Array(data) };
}
