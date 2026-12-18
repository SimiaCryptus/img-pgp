export interface HashPngResult {
  image_sha256: string;
  width: number;
  height: number;
}

export interface KeygenOptions {
  pngBytes: Uint8Array;
  userId: string;
  passphrase?: string;
  seedBytes?: Uint8Array | null;
  timestamp?: number | null;
}

export interface KeygenResult {
  fingerprint: string;
  key_id: string;
  user_id: string;
  created_at: number;
  suite: string;
  image_sha256: string;
  base_public_key: string;
  tweak_scalar: string;
  public_key: string;
  public_cert_armored: string;
  secret_cert_armored: string;
  bundle_base64: string;
  bundleBytes: Uint8Array;
  jpeg_base64?: string;
}

export interface VerificationCheck {
  name: string;
  passed: boolean;
  detail: string;
}

export interface VerificationReport {
  valid: boolean;
  tier: 'tier1_full_png' | 'tier2_cert_only' | string;
  png_verified: boolean;
  fingerprint?: string;
  key_id?: string;
  user_id?: string;
  image_sha256_hex?: string;
  base_public_key_hex?: string;
  public_key_hex?: string;
  checks: VerificationCheck[];
}

export interface VerifyResult {
  report: VerificationReport;
  jpeg_base64?: string | null;
  png_base64?: string | null;
}

export interface SignOptions {
  secretCertBytes: Uint8Array | string;
  passphrase?: string;
  messageBytes: Uint8Array | string;
  cleartext?: boolean;
  timestamp?: number | null;
}

export interface VerifySigOptions {
  certOrBundleBytes: Uint8Array | string;
  messageBytes?: Uint8Array | string | null;
  sigBytes: Uint8Array | string;
}

export interface VerifySigResult {
  valid: boolean;
  signature_valid: boolean;
  extracted_text?: string | null;
  identity: VerificationReport;
  jpeg_base64?: string | null;
}

export class VkpClient {
  hashPng(pngBytes: Uint8Array): HashPngResult;
  canonicalizeRgba(rgbaBytes: Uint8Array): Uint8Array;
  syntheticPng(tag?: number): Uint8Array;
  keygen(options: KeygenOptions): KeygenResult;
  verifyCert(certBytes: Uint8Array | string, pngBytes?: Uint8Array | null): VerifyResult;
  verifyBundle(bundleBytes: Uint8Array): VerifyResult;
  sign(options: SignOptions): string;
  verifySig(options: VerifySigOptions): VerifySigResult;
}

export function createVkpClient(options?: { wasmUrl?: string }): Promise<VkpClient>;
export function createVkpClientFromBytes(wasmBytes: Uint8Array | ArrayBuffer): Promise<VkpClient>;
