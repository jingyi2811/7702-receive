/**
 * Deterministic EIP-8250 test-vector exporter: full key set authorization for single-use nonce keys,
 * including a later frame revert after payment approval (asked for in https://ethereum-magicians.org/t/28437/11).
 * Same technique as export-7851-vectors.ts: canonical JSON (sorted keys, 2-space indent, trailing newline,
 * no timestamps), so two runs are byte-identical.  Usage: tsx scripts/export-8250-vectors.ts [outDir]
 */
import { mkdirSync, writeFileSync } from "node:fs";
import { dirname, join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { MAX_NONCE_SEQ, nonceKeysHash, runTx, slot, type Frame, type Hex, type State, type Tx, type Verifier } from "../src/eip8250Model.ts";

export const SENDER = "0x5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e" as Hex;
// Per-use identifiers, domain separated as the spec recommends: key = keccak256("app.nullifier" || id) mod 2^256 stand-ins.
export const K1 = 0x1111n, K2 = 0x2222n, K3 = 0x3333n, K4 = 0x4444n;
const S = MAX_NONCE_SEQ;

const verify = (approvePayment = true, reverts = false): Frame => ({ mode: "verify", approvePayment, reverts });
const body = (reverts = false): Frame => ({ mode: "sender", reverts });

const SPEC = {
  auth: "Single-use-key applications, such as nullifiers, MUST authenticate at least (sender, nonce_keys_hash, nonce_seq == MAX_NONCE_SEQ) in VERIFY and SHOULD bind the canonical signature hash via TXPARAM(0x08).",
  key0: "Authenticating only TXPARAM_NONCE_KEY_0 is also unsafe when TXPARAM_NONCE_KEY_COUNT > 1, because an attacker could add unauthorized keys that would be consumed by payment approval.",
  seqOnly: "Treating nonce_seq == MAX_NONCE_SEQ alone as authorization is unsafe.",
  persist: "Once that frame succeeds, a later frame failure, an atomic batch rollback, or a validation-prefix state restore that discards the transaction body MUST NOT revert it unless the transaction is invalid under EIP-8141.",
  discard: "As in EIP-8141, an approval whose enclosing frame reverts is discarded with that frame's approval context, and a later frame may approve again.",
  single: "nonce_seq == MAX_NONCE_SEQ is the single-use form: it requires every selected key to be unused, and consumption exhausts each key.",
  decode: "Decoders MUST reject ... nonce_keys is not strictly increasing by numeric value; nonce_keys == [] and nonce_seq == MAX_NONCE_SEQ; len(nonce_keys) > MAX_NONCE_KEYS.",
  overlap: "Two frame transactions whose selected key sets overlap for the same sender are valid in one block only if each transaction passes this check against every selected key at its position in block execution order.",
};

interface Step { tx: Tx; verifier: Verifier }
interface CaseDef { id: string; group: string; description: string; spec: string; pre?: [bigint, bigint][]; steps: Step[] }

const tx = (keys: bigint[], frames: Frame[], seq = S): Tx => ({ sender: SENDER, nonceKeys: keys, nonceSeq: seq, frames });
const full = (keys: bigint[]): Verifier => ({ kind: "fullSet", sender: SENDER, keysHash: nonceKeysHash(keys) });

export const CASES: CaseDef[] = [
  { id: "a1_fullSet_oneKey_ok", group: "auth", description: "Signer authorizes {K1}; VERIFY approves payment; body succeeds. K1 exhausted.", spec: SPEC.auth, steps: [{ tx: tx([K1], [verify(), body()]), verifier: full([K1]) }] },
  { id: "a2_fullSet_twoKeys_ok", group: "auth", description: "Signer authorizes {K1,K2}; both keys exhausted by one payment approval.", spec: SPEC.auth, steps: [{ tx: tx([K1, K2], [verify(), body()]), verifier: full([K1, K2]) }] },
  { id: "a3_fullSet_rejectsAddedKey", group: "auth", description: "Signer authorized {K1}. Attacker resubmits with {K1,K3} (K3 = a victim nullifier). nonce_keys_hash differs, VERIFY refuses, no payment approval, tx invalid, nothing consumed.", spec: SPEC.auth, steps: [{ tx: tx([K1, K3], [verify(), body()]), verifier: full([K1]) }] },
  { id: "a4_firstKeyOnly_consumesAddedKey_UNSAFE", group: "unsafe", description: "Same attack against a verifier that checks only TXPARAM_NONCE_KEY_0 == K1: accepted, and K3 is burned without authorization.", spec: SPEC.key0, steps: [{ tx: tx([K1, K3], [verify(), body()]), verifier: { kind: "firstKeyOnly", key0: K1 } }] },
  { id: "a5_maxSeqOnly_acceptsAnySet_UNSAFE", group: "unsafe", description: "Verifier treats nonce_seq == MAX_NONCE_SEQ as authorization: an attacker-chosen {K3,K4} is accepted and burned.", spec: SPEC.seqOnly, steps: [{ tx: tx([K3, K4], [verify(), body()]), verifier: { kind: "maxSeqOnly" } }] },
  { id: "a6_fullSet_rejectsSequentialForm", group: "auth", description: "Same key set signed as single-use, submitted with nonce_seq = 0 (sequential form). Full-set verifier binds nonce_seq == MAX_NONCE_SEQ, so it refuses.", spec: SPEC.auth, steps: [{ tx: tx([K1], [verify(), body()], 0n), verifier: full([K1]) }] },
  { id: "r1_bodyRevertsAfterApproval_keysStayConsumed", group: "revert", description: "VERIFY approves payment, then the sender frame reverts. The tx is valid, K1 and K2 stay exhausted, and a replay of the same tx is statefully invalid.", spec: SPEC.persist, steps: [{ tx: tx([K1, K2], [verify(), body(true)]), verifier: full([K1, K2]) }, { tx: tx([K1, K2], [verify(), body()]), verifier: full([K1, K2]) }] },
  { id: "r2_verifyFrameReverts_noConsumption", group: "revert", description: "The only VERIFY frame approves and then reverts: approval discarded, tx invalid, keys untouched.", spec: SPEC.discard, steps: [{ tx: tx([K1], [verify(true, true), body()]), verifier: full([K1]) }] },
  { id: "r3_secondVerifyApprovesAfterRevert", group: "revert", description: "First VERIFY frame reverts, a later VERIFY frame approves: consumption happens once, at frame 1.", spec: SPEC.discard, steps: [{ tx: tx([K1], [verify(true, true), verify(), body()]), verifier: full([K1]) }] },
  { id: "s1_preUsedKey_statefullyInvalid", group: "single-use", description: "K2 already exhausted in pre-state; single-use {K1,K2} is invalid before any frame runs.", spec: SPEC.single, pre: [[K2, S]], steps: [{ tx: tx([K1, K2], [verify(), body()]), verifier: full([K1, K2]) }] },
  { id: "s2_overlapInOneBlock", group: "single-use", description: "Tx A {K1,K2} then tx B {K2,K4} from the same sender in one block: A valid, B invalid at its position (K2 exhausted), K4 untouched.", spec: SPEC.overlap, steps: [{ tx: tx([K1, K2], [verify(), body()]), verifier: full([K1, K2]) }, { tx: tx([K2, K4], [verify(), body()]), verifier: full([K2, K4]) }] },
  { id: "d1_unsortedKeys_rejected", group: "decode", description: "{K2,K1} is not strictly increasing: rejected by the decoder.", spec: SPEC.decode, steps: [{ tx: tx([K2, K1], [verify(), body()]), verifier: full([K2, K1]) }] },
  { id: "d2_duplicateKey_rejected", group: "decode", description: "{K1,K1} is not strictly increasing: rejected by the decoder (a key cannot be counted twice).", spec: SPEC.decode, steps: [{ tx: tx([K1, K1], [verify(), body()]), verifier: full([K1, K1]) }] },
  { id: "d3_emptyKeysSingleUse_rejected", group: "decode", description: "nonce_keys == [] with nonce_seq == MAX_NONCE_SEQ: rejected by the decoder.", spec: SPEC.decode, steps: [{ tx: tx([], [verify(), body()]), verifier: { kind: "maxSeqOnly" } }] },
  { id: "d4_seventeenKeys_rejected", group: "decode", description: "17 keys > MAX_NONCE_KEYS: rejected by the decoder.", spec: SPEC.decode, steps: [{ tx: tx(Array.from({ length: 17 }, (_, i) => BigInt(i + 1)), [verify(), body()]), verifier: { kind: "maxSeqOnly" } }] },
];

function canonical(v: unknown): unknown {
  if (typeof v === "bigint") return "0x" + v.toString(16);
  if (Array.isArray(v)) return v.map(canonical);
  if (v && typeof v === "object") {
    const o: Record<string, unknown> = {};
    for (const k of Object.keys(v as object).sort()) {
      const x = (v as Record<string, unknown>)[k];
      if (x !== undefined) o[k] = canonical(x);
    }
    return o;
  }
  return v;
}

export function buildVectors(): string {
  const cases: Record<string, unknown> = {};
  for (const c of CASES) {
    const st: State = new Map((c.pre ?? []).map(([k, v]) => [slot(SENDER, k), v]));
    const pre = Object.fromEntries([...st.entries()].map(([k, v]) => [k, v]));
    const steps = c.steps.map((s) => ({
      tx: { sender: s.tx.sender, nonce_keys: s.tx.nonceKeys, nonce_seq: s.tx.nonceSeq, nonce_keys_hash: nonceKeysHash(s.tx.nonceKeys), frames: s.tx.frames },
      verifier: s.verifier,
      expected: runTx(st, s.tx, s.verifier),
    }));
    cases[c.id] = { group: c.group, description: c.description, spec: c.spec, pre: { nonceManagerStorage: pre }, steps, post: { nonceManagerStorage: Object.fromEntries(st.entries()) } };
  }
  const doc = {
    eip: 8250,
    specSource: "https://github.com/ethereum/EIPs/blob/master/EIPS/eip-8250.md",
    request: "https://ethereum-magicians.org/t/28437/11",
    version: 1,
    model: "ts/src/eip8250Model.ts (reference model of decode, stateful validity, VERIFY authorization and consume_nonce_set; not a client)",
    note: "Gas and the legacy nonce path are out of scope. A verifier of kind fullSet stands for VERIFY code that checks a signature over (sender, TXPARAM(0x0E), nonce_seq == MAX_NONCE_SEQ); binding TXPARAM(0x08) as well is recommended and implies it.",
    cases,
  };
  return JSON.stringify(canonical(doc), null, 2) + "\n";
}

const isMain = process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  const here = dirname(fileURLToPath(import.meta.url));
  const outDir = resolve(process.argv[2] ?? join(here, "../../vectors/eip-8250"));
  mkdirSync(outDir, { recursive: true });
  writeFileSync(join(outDir, "cases.json"), buildVectors());
  console.log("wrote", join(outDir, "cases.json"));
}
