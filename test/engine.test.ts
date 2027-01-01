import assert from "assert";
import { AgentBridgeWatcher } from "../src/core/engine";
import { X402PaymentHandler } from "../src/x402/client";
import { X402PaymentRequirement } from "../src/types";

/**
 * End-to-end smoke tests for the Kite agent bridge watcher.
 *
 * The suite exercises the core watcher lifecycle:
 * 1. Creating and tracking a pending bridge operation.
 * 2. Generating and verifying an x402 payment receipt.
 * 3. Rejecting receipts for already-expired payment requirements.
 * 4. Attaching a verified receipt to a second operation and checking stats.
 *
 * The test uses a mock private key and a testnet RPC endpoint, so it does not
 * require network access or real settlement funds.
 */
function runTests() {
  console.log("Running test suite for kite-agent-bridge-watcher...");

  // Shared watcher configuration used by the engine and payment handler.
  const config = {
    agentId: "test-agent-001",
    accountAddress: "0x1111111111111111111111111111111111111111",
    rpcEndpoint: "https://rpc-testnet.gokite.ai",
    settlementThreshold: 1000000n,
    timeoutMs: 5000,
  };

  // Initialize the watcher with a mock signing key for local testing.
  const engine = new AgentBridgeWatcher(config, "mock-private-key-12345");
  engine.initialize();

  // Test 1: Operation processing
  // A newly submitted operation should be queued as PENDING and receive an
  // auto-generated `op_` identifier.
  const op = engine.processOperation({ action: "test_inference", query: "kite-protocol" });
  assert.strictEqual(op.status, "PENDING");
  assert.ok(op.id.startsWith("op_"));

  // Test 2: x402 receipt generation & verification
  // Build a payment requirement for the testnet and confirm the handler emits
  // a receipt bound to the configured payer account that verifies cleanly.
  const handler = new X402PaymentHandler("test-key", config.accountAddress);
  const requirement: X402PaymentRequirement = {
    scheme: "x402",
    network: "kite-testnet",
    chainId: 2368,
    payee: "0x2222222222222222222222222222222222222222",
    amount: 500000n,
    tokenAddress: "0x0000000000000000000000000000000000000000",
    nonce: "nonce-9988",
    expiry: Date.now() + 60000,
  };

  const receipt = handler.generateReceipt(requirement);
  assert.strictEqual(receipt.payer, config.accountAddress);
  assert.ok(handler.verifyReceipt(receipt, requirement));

  // Test 2a: Receipt must not verify against a different requirement
  // A receipt is bound to the requirement it was generated for, so changing the
  // nonce or amount must cause verification to fail.
  const mismatchedRequirement: X402PaymentRequirement = {
    ...requirement,
    nonce: "nonce-other-0002",
    amount: 750000n,
  };
  assert.strictEqual(
    handler.verifyReceipt(receipt, mismatchedRequirement),
    false,
    "verifyReceipt should reject a receipt bound to a different requirement"
  );

  // Test 2b: Expired payment requirement boundary check
  // An already-expired requirement must be rejected before a receipt is
  // generated, so the handler cannot issue credentials for stale payments.
  const expiredRequirement: X402PaymentRequirement = {
    ...requirement,
    nonce: "nonce-expired-0001",
    expiry: Date.now() - 1000,
  };
  assert.throws(
    () => handler.generateReceipt(expiredRequirement),
    /expir/i,
    "generateReceipt should reject an expired payment requirement before issuing a receipt"
  );

  // Test 3: Verified operation processing
  // Supplying a valid receipt should transition the operation to VERIFIED and
  // be reflected in the watcher's aggregate statistics.
  const verifiedOp = engine.processOperation({ action: "paid_execution" }, receipt);
  assert.strictEqual(verifiedOp.status, "VERIFIED");

  // The watcher now tracks both operations: one PENDING and one VERIFIED.
  const stats = engine.getStats();
  assert.strictEqual(stats.totalRecords, 2);
  assert.strictEqual(stats.verifiedCount, 1);

  console.log("✅ All kite-agent-bridge-watcher test assertions passed successfully!");
}

runTests();
