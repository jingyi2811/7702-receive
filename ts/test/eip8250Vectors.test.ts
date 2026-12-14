import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { buildVectors, CASES } from "../scripts/export-8250-vectors.ts";
import { MAX_NONCE_SEQ, nonceKeysHash, slot } from "../src/eip8250Model.ts";

const doc = JSON.parse(buildVectors());
const c = (id: string) => doc.cases[id];
const last = (id: string) => c(id).steps[c(id).steps.length - 1].expected;

test("8250 vectors: deterministic and equal to the committed file", () => {
  assert.equal(buildVectors(), buildVectors());
  assert.equal(readFileSync(new URL("../../vectors/eip-8250/cases.json", import.meta.url), "utf8"), buildVectors());
  assert.equal(Object.keys(doc.cases).length, CASES.length);
});

test("8250 encodings: nonce_keys_hash and slot follow the spec formulas", () => {
  // keccak256(bytes32(0)) for the empty set
  assert.equal(nonceKeysHash([]), "0x290decd9548b62a8d60345a988386fc84ba6bc95484008f6362f93160ef3e563");
  assert.notEqual(nonceKeysHash([1n, 2n]), nonceKeysHash([1n]));
  assert.match(slot("0x5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e5e", 1n), /^0x[0-9a-f]{64}$/);
});

test("8250 full set authorization: added key refused, unsafe verifiers burn it", () => {
  assert.equal(last("a2_fullSet_twoKeys_ok").txValid, true);
  assert.equal(last("a2_fullSet_twoKeys_ok").consumed.length, 2);
  const a3 = last("a3_fullSet_rejectsAddedKey");
  assert.equal(a3.verifierAccepts, false); assert.equal(a3.txValid, false); assert.deepEqual(a3.consumed, []);
  const a4 = last("a4_firstKeyOnly_consumesAddedKey_UNSAFE");
  assert.equal(a4.txValid, true); assert.equal(a4.consumed.length, 2);
  assert.equal(last("a5_maxSeqOnly_acceptsAnySet_UNSAFE").txValid, true);
  assert.equal(last("a6_fullSet_rejectsSequentialForm").verifierAccepts, false);
});

test("8250 later frame revert after approval: consumption persists, replay invalid", () => {
  const [first, replay] = c("r1_bodyRevertsAfterApproval_keysStayConsumed").steps.map((s: any) => s.expected);
  assert.equal(first.txValid, true); assert.deepEqual(first.revertedFrames, [1]); assert.equal(first.approvedInFrame, 0);
  assert.equal(first.consumed[0].value, "0x" + MAX_NONCE_SEQ.toString(16).padStart(64, "0"));
  assert.equal(replay.statefullyValid, false); assert.equal(replay.txValid, false);
  assert.equal(last("r2_verifyFrameReverts_noConsumption").txValid, false);
  assert.equal(last("r3_secondVerifyApprovesAfterRevert").approvedInFrame, 1);
});

test("8250 single use, overlap and decode rejections", () => {
  assert.equal(last("s1_preUsedKey_statefullyInvalid").statefullyValid, false);
  const [a, b] = c("s2_overlapInOneBlock").steps.map((s: any) => s.expected);
  assert.equal(a.txValid, true); assert.equal(b.statefullyValid, false);
  assert.equal(Object.keys(c("s2_overlapInOneBlock").post.nonceManagerStorage).length, 2);
  for (const id of ["d1_unsortedKeys_rejected", "d2_duplicateKey_rejected", "d3_emptyKeysSingleUse_rejected", "d4_seventeenKeys_rejected"]) assert.equal(last(id).decodes, false, id);
});
