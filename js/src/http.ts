/**
 * What the JWKS cache, the permission-set cache and the revocation list share:
 * the fetcher, the URL check, the clock and the check on numeric settings.
 */

/** `(url, timeoutSeconds, maxBytes) => body`. Throws for anything but a 200 within the limits. */
export type Fetcher = (url: string, timeoutSeconds: number, maxBytes: number) => Promise<Uint8Array>;
export type Clock = () => number;

export const systemClock: Clock = () => Date.now() / 1000;

/** A finite, positive number (or zero, with `zero`): NaN or Infinity would switch a check off. */
export function positive(name: string, value: number, zero = false): number {
  if (typeof value !== "number" || !Number.isFinite(value) || value < 0 || (!zero && value === 0)) {
    throw new RangeError(`${name} must be a finite${zero ? "" : ", positive"} number`);
  }
  return value;
}

export function isLoopback(host: string): boolean {
  const h = host.toLowerCase();
  if (h === "localhost" || h.endsWith(".localhost") || h === "[::1]" || h === "::1") return true;
  const v4 = /^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})$/.exec(h);
  return v4 !== null && v4.slice(1).every((part) => Number(part) <= 255) && v4[1] === "127";
}

/** https, or http to a loopback host for development. Anything else throws. */
export function checkFetchUrl(url: string): string {
  let parts: URL;
  try {
    parts = new URL(url);
  } catch {
    throw new TypeError("key URLs must be https (or http to localhost)");
  }
  if (parts.protocol === "https:" && parts.hostname) return url;
  if (parts.protocol === "http:" && parts.hostname && isLoopback(parts.hostname)) return url;
  throw new TypeError("key URLs must be https (or http to localhost)");
}

/** A URL under the issuer: `issuerUrl("https://a.example/", "/x")` is `https://a.example/x`. */
export function issuerUrl(issuer: string, path: string): string {
  return issuer.replace(/\/+$/, "") + path;
}

/** The default fetcher: no redirects, a size cap, and a deadline for the whole fetch. */
export async function defaultFetch(url: string, timeoutSeconds: number, maxBytes: number, accept = "application/json"): Promise<Uint8Array> {
  const response = await fetch(url, {
    redirect: "manual",
    signal: AbortSignal.timeout(timeoutSeconds * 1000),
    headers: { Accept: accept },
  });
  if (response.status !== 200 || response.body === null) {
    await response.body?.cancel().catch(() => undefined);
    throw new Error(`fetch returned ${response.status}`);
  }
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > maxBytes) {
      await reader.cancel().catch(() => undefined);
      throw new Error("response too large");
    }
    chunks.push(value);
  }
  const body = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    body.set(chunk, offset);
    offset += chunk.length;
  }
  return body;
}
