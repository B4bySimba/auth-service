/**
 * base64url (RFC 4648 §5) - base64 with a URL-safe alphabet and no padding. This is the
 * encoding JWT uses for every segment, so getting it exactly right (especially *rejecting*
 * malformed input rather than silently coercing) matters for token verification.
 */

export function encodeBase64Url(data: Buffer | string): string {
  const buf = typeof data === "string" ? Buffer.from(data, "utf8") : data;
  return buf.toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function decodeBase64Url(input: string): Buffer {
  if (!/^[A-Za-z0-9_-]*$/.test(input)) {
    throw new TypeError("Invalid base64url: contains characters outside the alphabet");
  }
  // Restore standard alphabet and re-pad to a multiple of 4.
  const b64 = input.replace(/-/g, "+").replace(/_/g, "/");
  const padded = b64 + "=".repeat((4 - (b64.length % 4)) % 4);
  return Buffer.from(padded, "base64");
}

export function encodeJson(value: unknown): string {
  return encodeBase64Url(Buffer.from(JSON.stringify(value), "utf8"));
}

export function decodeJson(segment: string): unknown {
  const text = decodeBase64Url(segment).toString("utf8");
  return JSON.parse(text);
}
