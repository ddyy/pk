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

export function openFileEnvelope(options: {
  identity: string | Uint8Array;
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
