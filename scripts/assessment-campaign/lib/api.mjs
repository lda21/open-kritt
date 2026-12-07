// HTTP client for the open-kritt API. It talks to one base URL only: every request path is
// resolved against it and anything that would leave it is refused. A bearer token, when the
// campaign names an environment variable, is sent on every request and never logged.
export class ApiError extends Error {
  constructor(message, { status = null, method, path, body = null, network = false } = {}) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.method = method;
    this.path = path;
    this.body = body;
    this.network = network;
  }
}

const RETRYABLE_STATUS = new Set([502, 503, 504]);

function sleep(ms) {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

function errorSummary(body) {
  if (!body || typeof body !== 'object') return '';
  const details = Array.isArray(body.errors)
    ? body.errors
        .slice(0, 10)
        .map((item) => `${item?.field ?? '?'}: ${item?.message ?? ''}`)
        .join('; ')
    : '';
  return `${body.error ? `: ${String(body.error).slice(0, 500)}` : ''}${details ? ` (${details.slice(0, 1000)})` : ''}`;
}

export function createApiClient({
  baseUrl,
  token = null,
  timeoutMs = 60_000,
  fetchImpl = fetch,
  retries = 4,
  retryDelayMs = 500,
}) {
  const base = new URL(baseUrl.endsWith('/') ? baseUrl : `${baseUrl}/`);

  function resolve(pathname, query) {
    if (typeof pathname !== 'string' || !pathname.startsWith('/api/')) {
      throw new ApiError(`Refusing request outside the API: ${pathname}`, { path: pathname });
    }
    const url = new URL(pathname.slice(1), base);
    if (url.origin !== base.origin || !url.pathname.startsWith(`${base.pathname}api/`)) {
      throw new ApiError(`Refusing request outside the API base URL: ${pathname}`, { path: pathname });
    }
    for (const [key, value] of Object.entries(query || {})) {
      if (value !== undefined && value !== null && value !== '') url.searchParams.set(key, String(value));
    }
    return url;
  }

  async function request(method, pathname, { query, body, accept = 'json', retry = method !== 'POST' } = {}) {
    const url = resolve(pathname, query);
    const headers = { Accept: accept === 'json' ? 'application/json' : 'text/markdown, text/plain' };
    if (body !== undefined) headers['Content-Type'] = 'application/json';
    if (token) headers.Authorization = `Bearer ${token}`;
    const attempts = retry ? retries + 1 : 1;
    let lastError = null;
    for (let attempt = 1; attempt <= attempts; attempt += 1) {
      let response;
      try {
        response = await fetchImpl(url, {
          method,
          headers,
          body: body === undefined ? undefined : JSON.stringify(body),
          redirect: 'error',
          signal: AbortSignal.timeout(timeoutMs),
        });
      } catch (error) {
        lastError = new ApiError(
          `${method} ${pathname} failed: ${error?.name === 'TimeoutError' ? 'request timed out' : 'network error'}`,
          { method, path: pathname, network: true }
        );
        if (attempt < attempts) {
          await sleep(retryDelayMs * 2 ** (attempt - 1));
          continue;
        }
        throw lastError;
      }
      if (RETRYABLE_STATUS.has(response.status) && attempt < attempts) {
        await response.arrayBuffer().catch(() => null);
        await sleep(retryDelayMs * 2 ** (attempt - 1));
        continue;
      }
      if (response.status === 204) return null;
      if (!response.ok) {
        let parsed;
        try {
          parsed = await response.json();
        } catch {
          parsed = null;
        }
        throw new ApiError(`${method} ${pathname} returned HTTP ${response.status}${errorSummary(parsed)}`, {
          status: response.status,
          method,
          path: pathname,
          body: parsed,
        });
      }
      if (accept === 'text') return response.text();
      try {
        return await response.json();
      } catch {
        throw new ApiError(`${method} ${pathname} returned a response that is not JSON`, {
          status: response.status,
          method,
          path: pathname,
        });
      }
    }
    throw lastError;
  }

  return {
    baseUrl: base.href.replace(/\/$/, ''),
    get: (pathname, query) => request('GET', pathname, { query }),
    getText: (pathname, query) => request('GET', pathname, { query, accept: 'text' }),
    post: (pathname, body) => request('POST', pathname, { body }),
    patch: (pathname, body) => request('PATCH', pathname, { body }),
    /** A fetch that only reaches the API base URL and carries the token; for reused upload helpers. */
    scopedFetch: (input, init = {}) => {
      const url = new URL(String(input));
      if (url.origin !== base.origin || !url.pathname.startsWith(`${base.pathname}api/`)) {
        return Promise.reject(new ApiError(`Refusing request outside the API base URL: ${url.pathname}`));
      }
      const headers = { ...(init.headers || {}) };
      if (token) headers.Authorization = `Bearer ${token}`;
      return fetchImpl(url, { ...init, headers, redirect: 'error' });
    },
  };
}

/** Read every page of an `{ items, totalPages }` list endpoint. */
export async function getAllPages(api, pathname, query = {}, { pageSize = 200, maxPages = 1000 } = {}) {
  const items = [];
  for (let page = 1; page <= maxPages; page += 1) {
    const result = await api.get(pathname, { ...query, page, pageSize });
    const pageItems = Array.isArray(result?.items) ? result.items : [];
    items.push(...pageItems);
    const totalPages = Number(result?.totalPages) || 1;
    if (page >= totalPages || pageItems.length === 0) break;
  }
  return items;
}

/** Read every page of a cursor-paginated audit-events endpoint. */
export async function getAllAuditEvents(api, pathname, query = {}, { limit = 500, maxPages = 2000 } = {}) {
  const items = [];
  let cursor;
  for (let page = 0; page < maxPages; page += 1) {
    const result = await api.get(pathname, { ...query, limit, ...(cursor ? { cursor } : {}) });
    items.push(...(Array.isArray(result?.items) ? result.items : []));
    if (!result?.nextCursor) break;
    cursor = result.nextCursor;
  }
  return items;
}
