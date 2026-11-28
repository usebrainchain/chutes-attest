// What every request here keeps to: it runs under a timeout, a body it does not read is cancelled so the connection is
// let go, and an id that goes into a later path or header is one of the plain ones Chutes issues.

/** Chute ids, instance ids and nonces as Chutes issues them. Anything else is refused before it reaches a path or a header. */
export const ID = /^[\w-]{1,64}$/;

export const reason = (error: unknown): string => (error instanceof Error ? error.message : String(error));

/** The JSON a service answered, or an error naming the service and the status. */
export async function read<T>(get: typeof fetch, url: string, init: RequestInit, what: string, within: number): Promise<T> {
  const response = await get(url, { ...init, signal: AbortSignal.timeout(within) });
  if (!response.ok) {
    await response.body?.cancel().catch(() => undefined);
    throw new Error(`${what} answered ${response.status}`);
  }
  return (await response.json()) as T;
}

/** What Chutes says of a request it refused: a stale signature, a spent nonce and a wrong key all come as one status. */
export async function refusal(response: Response): Promise<string> {
  const text = await response.text().catch(() => "");
  let detail: unknown = text;
  try {
    ({ detail } = JSON.parse(text) as { detail?: unknown });
  } catch {
    // Not JSON, such as a proxy's error page: its first 160 characters say enough.
  }
  return `answered ${response.status}${typeof detail === "string" && detail ? `: ${detail.slice(0, 160)}` : ""}`;
}
