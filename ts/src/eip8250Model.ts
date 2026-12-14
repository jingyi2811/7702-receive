/**
 * EIP-8250 (Keyed Nonces for Frame Transactions) reference model, spec level. Covers what the authors were asked
 * for in https://ethereum-magicians.org/t/28437/11: full key set authorization for single-use keys, including a
 * later frame revert after payment approval. Same technique as src/eip7851Model.ts: small pure model, quoted
 * spec lines, deterministic vectors (scripts/export-8250-vectors.ts). It does not execute EIP-8141 frames in a
 * client; it pins the expected outcome so client tests can be checked against it.
 */
import { keccak_256 } from "@noble/hashes/sha3";

export type Hex = `0x${string}`;
export const MAX_NONCE_SEQ = 2n ** 64n - 1n;
export const MAX_NONCE_KEYS = 16;
export const NONCE_MANAGER = "0x8250968C12e01A19d6F667b9B2F3b3A4d0e51cB7" as Hex;

/** A VERIFY frame that may call APPROVE with payment scope, or a SENDER frame (the transaction body). */
export type Frame =
  | { mode: "verify"; approvePayment: boolean; reverts: boolean }
  | { mode: "sender"; reverts: boolean };

export interface Tx { sender: Hex; nonceKeys: bigint[]; nonceSeq: bigint; frames: Frame[] }

/**
 * What the account's VERIFY code authenticates (signed by the key holder):
 * - fullSet: (sender, nonce_keys_hash, nonce_seq == MAX_NONCE_SEQ), the spec's MUST for single-use applications
 * - firstKeyOnly: TXPARAM_NONCE_KEY_0 only (spec: unsafe when TXPARAM_NONCE_KEY_COUNT > 1)
 * - maxSeqOnly: nonce_seq == MAX_NONCE_SEQ only (spec: unsafe)
 */
export type Verifier =
  | { kind: "fullSet"; sender: Hex; keysHash: Hex }
  | { kind: "firstKeyOnly"; key0: bigint }
  | { kind: "maxSeqOnly" };

export type State = Map<string, bigint>; // slot hex -> value (absent = 0)

const b32 = (x: bigint): Uint8Array => {
  const out = new Uint8Array(32);
  let v = x;
  for (let i = 31; i >= 0; i--) { out[i] = Number(v & 0xffn); v >>= 8n; }
  return out;
};
const hex = (u: Uint8Array): Hex => ("0x" + Array.from(u, (b) => b.toString(16).padStart(2, "0")).join("")) as Hex;
const cat = (...a: Uint8Array[]) => { const o = new Uint8Array(a.reduce((n, x) => n + x.length, 0)); let i = 0; for (const x of a) { o.set(x, i); i += x.length; } return o; };

/** keccak256(uint256_to_bytes32(len) || concat(uint256_to_bytes32(k))) */
export function nonceKeysHash(keys: bigint[]): Hex {
  return hex(keccak_256(cat(b32(BigInt(keys.length)), ...keys.map(b32))));
}

/** slot(sender, nonce_key) = keccak256(left_pad_32(sender) || uint256_to_bytes32(nonce_key)) */
export function slot(sender: Hex, key: bigint): Hex {
  return hex(keccak_256(cat(b32(BigInt(sender)), b32(key))));
}

/** Decoder rejections (payload level). Empty list = decodes. */
export function decodeErrors(tx: Tx): string[] {
  const e: string[] = [];
  if (tx.nonceKeys.length > MAX_NONCE_KEYS) e.push("len(nonce_keys) > MAX_NONCE_KEYS");
  if (tx.nonceKeys.some((k) => k < 0n || k >= 2n ** 256n)) e.push("nonce key out of range");
  if (tx.nonceSeq < 0n || tx.nonceSeq > MAX_NONCE_SEQ) e.push("nonce_seq > MAX_NONCE_SEQ");
  if (tx.nonceKeys.length === 0 && tx.nonceSeq === MAX_NONCE_SEQ) e.push("nonce_keys == [] and nonce_seq == MAX_NONCE_SEQ");
  for (let i = 1; i < tx.nonceKeys.length; i++) if (tx.nonceKeys[i]! <= tx.nonceKeys[i - 1]!) { e.push("nonce_keys not strictly increasing"); break; }
  return e;
}

const read = (s: State, sl: Hex) => s.get(sl) ?? 0n;

/** Stateful validity for keyed transactions (legacy nonce path is out of scope here). */
export function statefulError(s: State, tx: Tx): string | null {
  for (const k of tx.nonceKeys) {
    const cur = read(s, slot(tx.sender, k));
    if (tx.nonceSeq === MAX_NONCE_SEQ ? cur !== 0n : cur !== tx.nonceSeq) return "nonce key " + k.toString() + " at " + cur.toString();
  }
  return null;
}

export function verifierAccepts(v: Verifier, tx: Tx): boolean {
  switch (v.kind) {
    case "fullSet": return v.sender.toLowerCase() === tx.sender.toLowerCase() && v.keysHash === nonceKeysHash(tx.nonceKeys) && tx.nonceSeq === MAX_NONCE_SEQ;
    case "firstKeyOnly": return (tx.nonceKeys[0] ?? 0n) === v.key0;
    case "maxSeqOnly": return tx.nonceSeq === MAX_NONCE_SEQ;
  }
}

export interface Outcome {
  decodes: boolean;
  statefullyValid: boolean;
  verifierAccepts: boolean;
  /** EIP-8141: a transaction without a successful payment approval is invalid and has no effects. */
  txValid: boolean;
  /** Index of the VERIFY frame whose payment APPROVE committed, or -1. */
  approvedInFrame: number;
  /** Slots written by consume_nonce_set, in key order. */
  consumed: { key: Hex; slot: Hex; value: Hex }[];
  /** Indices of frames that reverted. */
  revertedFrames: number[];
  reason?: string;
}

/** Runs one transaction against state s; mutates s only when the transaction is valid. */
export function runTx(s: State, tx: Tx, v: Verifier): Outcome {
  const base: Outcome = { decodes: true, statefullyValid: true, verifierAccepts: verifierAccepts(v, tx), txValid: false, approvedInFrame: -1, consumed: [], revertedFrames: [] };
  const de = decodeErrors(tx);
  if (de.length) return { ...base, decodes: false, statefullyValid: false, reason: de[0] };
  const se = statefulError(s, tx);
  if (se) return { ...base, statefullyValid: false, reason: se };
  let approved = -1;
  const reverted: number[] = [];
  tx.frames.forEach((f, i) => {
    if (f.reverts) reverted.push(i);
    // "an approval whose enclosing frame reverts is discarded with that frame's approval context, and a later frame may approve again"
    if (f.mode === "verify" && f.approvePayment && !f.reverts && approved < 0 && verifierAccepts(v, tx)) approved = i;
  });
  if (approved < 0) return { ...base, revertedFrames: reverted, reason: "no payment approval" };
  // consume_nonce_set: persists through later frame reverts once the approving frame succeeded.
  const consumed = tx.nonceKeys.map((k) => {
    const sl = slot(tx.sender, k);
    const value = tx.nonceSeq === MAX_NONCE_SEQ ? MAX_NONCE_SEQ : tx.nonceSeq + 1n;
    s.set(sl, value);
    return { key: hex(b32(k)), slot: sl, value: hex(b32(value)) };
  });
  return { ...base, txValid: true, approvedInFrame: approved, consumed, revertedFrames: reverted };
}
