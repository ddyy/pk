export class PkCryptoError extends Error {
  readonly code: string;
}

export interface RecipientIdentity {
  identity: string;
  recipient: string;
}

export interface FileMetadata {
  name: string;
  mediaType?: string;
  lastModified?: number | null;
}

export interface FileEnvelopeState {
  readonly kind: "encryption" | "decryption";
  readonly version: 1;
  readonly header: Uint8Array;
  readonly metadata?: Required<FileMetadata>;
  readonly plaintextSize: number;
  readonly chunkSize: number;
  readonly chunkCount: number;
}

export interface FinalizedEnvelope {
  readonly version: 1;
  readonly header: Uint8Array;
  readonly metadata?: Required<FileMetadata>;
  readonly plaintextSize: number;
  readonly chunkSize: number;
  readonly chunkCount: number;
}

export function createRecipientIdentity(): RecipientIdentity;
export function createRecipientIdentityFromSecret(secretKey: Uint8Array): RecipientIdentity;
export function formatIdentity(secretKey: Uint8Array): string;
export function formatRecipient(publicKey: Uint8Array): string;
export function parseIdentity(identity: string): Uint8Array;
export function parseRecipient(recipient: string): Uint8Array;
export function publicKeyFromSecretKey(secretKey: Uint8Array): Uint8Array;
export function recipientFromIdentity(identity: string): string;

export interface PrfIdentityWrap {
  readonly type: "prf";
  readonly credentialId: Uint8Array;
  readonly rpId: string;
  readonly prfSalt: Uint8Array;
  readonly nonce: Uint8Array;
  readonly ciphertext: Uint8Array;
}

export interface RecoveryIdentityWrap {
  readonly type: "recovery";
  readonly scryptSalt: Uint8Array;
  readonly logN: number;
  readonly nonce: Uint8Array;
  readonly ciphertext: Uint8Array;
}

export interface UnknownIdentityWrap {
  readonly type: "unknown";
  readonly wrapType: string;
  readonly raw: string;
}

export interface WrappedIdentity {
  readonly version: 1;
  readonly label: string;
  readonly recipient: string;
  readonly publicKey: Uint8Array;
  readonly wraps: Array<PrfIdentityWrap | RecoveryIdentityWrap | UnknownIdentityWrap>;
}

export function parseWrappedIdentity(blob: Uint8Array): WrappedIdentity;
export function unwrapWrappedIdentityWithPrf(options: {
  blob: Uint8Array;
  credentialId: Uint8Array;
  prfOutput: Uint8Array;
}): { readonly version: 1; readonly label: string; readonly recipient: string; readonly secretKey: Uint8Array };

export const ageHeader: Readonly<{
  seal(fileKey: Uint8Array, recipients: Array<string | Uint8Array>): Uint8Array;
  /** The caller owns the returned secret key bytes and should overwrite them after use. */
  open(header: Uint8Array, identity: string | Uint8Array): Uint8Array;
}>;

export function createFileEncryption(options: {
  recipient?: string;
  recipients?: string[];
  metadata: FileMetadata;
  plaintextSize: number;
  chunkSize?: number;
}): FileEnvelopeState;

export function encryptChunk(options: {
  state: FileEnvelopeState;
  index: number;
  plaintext: Uint8Array;
}): Uint8Array;

/**
 * Strictly parses a complete PKFILE1 header and returns a detached copy of its
 * public age recipient header. This supports asynchronous or batched external
 * file-key holders without duplicating the PKFILE1 parser.
 */
export function extractFileEnvelopeAgeHeader(header: Uint8Array): Uint8Array;

export function openFileEnvelope(options: {
  /** age identity string or 32-byte X25519 scalar. Provide exactly one of identity or unwrapFileKey. */
  identity?: string | Uint8Array;
  /**
   * Alternative for holders that never release the identity scalar (e.g. an
   * agent): receives a copy of the envelope's age header and must return the
   * 16-byte file key. The package copies the result; the callback may wipe
   * its own buffer afterwards.
   */
  unwrapFileKey?: (ageHeader: Uint8Array) => Uint8Array;
  header: Uint8Array;
}): FileEnvelopeState & { readonly kind: "decryption"; readonly metadata: Required<FileMetadata> };

export function decryptChunk(options: {
  state: FileEnvelopeState;
  index: number;
  ciphertext: Uint8Array;
}): Uint8Array;

/** Best-effort zeroization for an incomplete or abandoned envelope state. */
export function disposeEnvelope(state: FileEnvelopeState): void;

export function finalizeEnvelope(state: FileEnvelopeState): FinalizedEnvelope;
