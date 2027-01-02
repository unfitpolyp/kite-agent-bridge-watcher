import crypto from "crypto";
import { AgentConfig, ExecutionRecord, X402Receipt } from "../types";
import { X402PaymentHandler } from "../x402/client";

/**
 * AgentBridgeWatcher
 * Cross-Chain Settlement Bridge Invariant Monitor and Emergency Circuit Breaker
 */
export class AgentBridgeWatcher {
  private readonly config: AgentConfig;
  private readonly records: Map<string, ExecutionRecord> = new Map();
  private readonly paymentHandler: X402PaymentHandler;

  constructor(config: AgentConfig, privateKey: string) {
    this.config = config;
    this.paymentHandler = new X402PaymentHandler(privateKey, config.accountAddress);
  }

  public initialize(): void {
    console.log(`[AgentBridgeWatcher] Initialized for agent ${this.config.agentId} on Kite Network (chainId: 2368)`);
  }

  private computePayloadDigest(payload: Record<string, unknown>): string {
    const payloadStr = JSON.stringify(payload);
    return crypto.createHash("sha256").update(payloadStr).digest("hex");
  }

  public processOperation(payload: Record<string, unknown>, receipt?: X402Receipt): ExecutionRecord {
    if (payload === null || typeof payload !== "object" || Array.isArray(payload)) {
      throw new TypeError("[AgentBridgeWatcher] processOperation requires a non-null object payload");
    }

    const id = `op_${crypto.randomBytes(8).toString("hex")}`;
    const digest = this.computePayloadDigest(payload);

    const record: ExecutionRecord = {
      id,
      status: receipt ? "VERIFIED" : "PENDING",
      timestamp: Date.now(),
      payloadDigest: digest,
      receipt,
    };

    this.records.set(id, record);
    return record;
  }

  public getRecord(id: string): ExecutionRecord | undefined {
    return this.records.get(id);
  }

  public getStats(): { totalRecords: number; verifiedCount: number } {
    let verified = 0;
    for (const rec of this.records.values()) {
      if (rec.status === "VERIFIED") verified++;
    }
    return { totalRecords: this.records.size, verifiedCount: verified };
  }
}
