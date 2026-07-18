export class PkCryptoError extends Error {
  constructor(code, message) {
    super(`${code}: ${message}`);
    this.name = "PkCryptoError";
    this.code = code;
  }
}

export const fail = (code, message) => {
  throw new PkCryptoError(code, message);
};
