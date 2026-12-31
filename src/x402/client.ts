import crypto from "crypto";
import { X402PaymentRequirement, X402Receipt } from "../types";

export class X402PaymentHandler {
  private readonly privateKey: string;
  public readonly accountAddress: string;

  constructor(privateKey: string, accountAddress: string) {
    this.privateKey = privateKey;
    this.accountAddress = accountAddress;
  }

  /**
   * Parse a `WWW-Authenticate` header from an HTTP 402 Payment Required response
   * into an {@link X402PaymentRequirement}.
   *
   * The header is expected to be a comma-separated list of `key=value` pairs
   * (for example `x402 payee="0xabc",amount="1000",token="0xdef",nonce="n1",expiry="1700000000000"`).
   * Surrounding quotes on values are stripped. Fields that are absent or malformed
   * (non-numeric `amount`, non-integer `expiry`) are skipped rather than throwing.
   *
   * Defaults applied when not supplied by the header: `scheme: "x402"`,
   * `chainId: 2368`, and `network: "kite-testnet"`.
   *
   * @param headerValue Raw `WWW-Authenticate` header value.
   * @returns The parsed payment requirement. Callers should validate that the
   *          required fields (`payee`, `amount`, `nonce`, `expiry`) are present.
   * @throws Error when `headerValue` is empty or whitespace-only.
   */
  public parseChallenge(headerValue: string): X402PaymentRequirement {
    if (!headerValue || headerValue.trim().length === 0) {
      throw new Error("x402 challenge header is empty");
    }

    const parts = headerValue.split(",").map((s) => s.trim());
    const result: Partial<X402PaymentRequirement> = {
      scheme: "x402",
      chainId: 2368,
      network: "kite-testnet",
    };

    for (const part of parts) {
      const [key, val] = this.parseHeaderPair(part);
      if (!key || val === undefined || val.length === 0) continue;
      if (key === "payee") result.payee = val;
      if (key === "amount") {
        const amount = this.parseAmount(val);
        if (amount === undefined) continue;
        result.amount = amount;
      }
      if (key === "token") result.tokenAddress = val;
      if (key === "nonce") result.nonce = val;
      if (key === "expiry") {
        const parsed = parseInt(val, 10);
        if (Number.isNaN(parsed)) continue;
        result.expiry = parsed;
      }
    }

    return result as X402PaymentRequirement;
  }

  /**
   * Split a single header segment into a key/value pair, trimming whitespace and
   * stripping surrounding double quotes from both sides.
   *
   * @param part A single comma-delimited segment such as `payee="0xabc"`.
   * @returns A `[key, value]` tuple; either element may be `undefined` when the
   *          segment does not contain a `=` separator.
   */
  private parseHeaderPair(part: string): [string | undefined, string | undefined] {
    const [key, val] = part.split("=").map((v) => v.trim().replace(/^"|"$/g, ""));
    return [key, val];
  }

  /**
   * Parse a numeric amount value as a non-negative integer.
   *
   * @param val Raw amount string from the challenge header.
   * @returns The parsed `bigint`, or `undefined` when `val` is not a plain
   *          sequence of decimal digits (negative values, decimals, and
   *          non-numeric input are rejected).
   */
  private parseAmount(val: string): bigint | undefined {
    if (!/^\d+$/.test(val)) return undefined;
    return BigInt(val);
  }

  /**
   * Generate a signed receipt satisfying an x402 challenge.
   *
   * The signature is an HMAC-SHA256 over
   * `${receiptId}:${accountAddress}:${payee}:${amount}:${nonce}:${timestamp}`
   * keyed with the handler's private key, binding the receipt to the payer,
   * payee, amount, nonce, and issuance time.
   *
   * @param req The payment requirement obtained from {@link parseChallenge}.
   * @returns A receipt containing the generated id, payer/payee addresses,
   *          amount, signature, and issuance timestamp.
   */
  public generateReceipt(req: X402PaymentRequirement): X402Receipt {
    const receiptId = `rcpt_${crypto.randomBytes(12).toString("hex")}`;
    const timestamp = Date.now();
    const digestPayload = `${receiptId}:${this.accountAddress}:${req.payee}:${req.amount}:${req.nonce}:${timestamp}`;
    const signature = crypto.createHmac("sha256", this.privateKey).update(digestPayload).digest("hex");

    return {
      receiptId,
      payer: this.accountAddress,
      payee: req.payee,
      amount: req.amount,
      signature,
      timestamp,
    };
  }

  /**
   * Verify receipt authenticity on the payee side.
   *
   * Checks that the receipt targets the same payee (case-insensitive), covers
   * at least the requested amount, has not passed the challenge expiry, and
   * carries a non-empty signature. Note that this does not re-derive the HMAC
   * signature; it is a structural/expiry check performed against the challenge.
   *
   * @param receipt Receipt produced by {@link generateReceipt}.
   * @param req The original payment requirement.
   * @returns `true` when all checks pass, otherwise `false`.
   */
  public verifyReceipt(receipt: X402Receipt, req: X402PaymentRequirement): boolean {
    if (receipt.payee.toLowerCase() !== req.payee.toLowerCase()) return false;
    if (receipt.amount < req.amount) return false;
    if (Date.now() > req.expiry) return false;
    return Boolean(receipt.signature && receipt.signature.length > 0);
  }
}
