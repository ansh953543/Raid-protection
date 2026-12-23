import type { LookupAddress } from 'node:dns';
import dns from 'node:dns/promises';
import https from 'node:https';
import net from 'node:net';
import { z } from 'zod';
import { env } from '../config/env.js';
import type {
  AdvisoryLookupReport,
  AdvisoryLookupSourceResult,
  AdvisorySignals,
  SearchResultItem,
} from '../types/raid.js';
import { logger } from '../utils/logger.js';
import { sanitizeDiscordText } from './safetyChecks.js';

const REQUEST_TIMEOUT_MS = 3500;
const MAX_RESPONSE_BYTES = 262_144; // 256 KB hard cap
const MAX_REDIRECT_HOPS = 5;
const MAX_RESULT_PAGES_TO_FETCH = 5;
const NEW_BOT_THRESHOLD_DAYS = 30;
const DISCORD_EPOCH_MS = 1420070400000n;
const PROXIMITY_WINDOW_CHARS = 160;

const KNOWN_BOT_DIRECTORIES: Array<{ label: string; hostSuffix: string }> = [
  { label: 'top.gg', hostSuffix: 'top.gg' },
  { label: 'discord.bots.gg', hostSuffix: 'discord.bots.gg' },
  { label: 'discordbotlist.com', hostSuffix: 'discordbotlist.com' },
  { label: 'bots.ondiscord.xyz', hostSuffix: 'bots.ondiscord.xyz' },
  { label: 'discord.me', hostSuffix: 'discord.me' },
  { label: 'disboard.org', hostSuffix: 'disboard.org' },
  { label: 'discordlist.gg', hostSuffix: 'discordlist.gg' },
  { label: 'botlist.me', hostSuffix: 'botlist.me' },
  { label: 'discord.place', hostSuffix: 'discord.place' },
  { label: 'discords.com', hostSuffix: 'discords.com' },
];

const RISK_KEYWORDS = [
  'token grabber',
  'webhook spam',
  'malicious',
  'compromised',
  'obliterator',
  'destroyer',
  'backdoor',
  'phishing',
  'stealer',
  'grabber',
  'malware',
  'exploit',
  'trojan',
  'raider',
  'nuker',
  'spammer',
  'scam',
  'nuke',
  'raid',
];

export interface ResolvedAddress {
  address: string;
  family: number;
}

export type DnsLookupFn = (hostname: string) => Promise<ResolvedAddress[]>;

export interface SafeHttpResponse {
  status: number;
  finalUrl: string;
  contentType: string;
  bodyText: string;
  headers: Record<string, string | string[] | undefined>;
}

export type RawHttpsRequestFn = (params: {
  url: URL;
  headers: Record<string, string>;
  timeoutMs: number;
  maxBytes: number;
  requireTextContentType: boolean;
  dnsLookup: DnsLookupFn;
}) => Promise<SafeHttpResponse>;

export interface SafeFetchOptions {
  headers?: Record<string, string>;
  timeoutMs?: number;
  maxBytes?: number;
  maxRedirects?: number;
  requireTextContentType?: boolean;
  dnsLookup?: DnsLookupFn;
  rawRequest?: RawHttpsRequestFn;
}

export interface SearchProvider {
  readonly name: string;
  isConfigured(): boolean;
  search(query: string, opts?: SafeFetchOptions): Promise<SearchResultItem[]>;
}

export interface AdvisoryLookupOptions {
  providers?: SearchProvider[];
  fetchOptions?: SafeFetchOptions;
  skipDirectApis?: boolean;
  skipPageFetches?: boolean;
}

export function getSnowflakeCreatedAt(snowflakeId: string): Date {
  const id = BigInt(snowflakeId);
  const timestampMs = (id >> 22n) + DISCORD_EPOCH_MS;
  return new Date(Number(timestampMs));
}

export function isPrivateOrInternalIp(ip: string): boolean {
  const cleaned = ip.trim().replace(/^\[|\]$/g, '');
  const zoneIdx = cleaned.indexOf('%');
  const normalizedIp = zoneIdx >= 0 ? cleaned.slice(0, zoneIdx) : cleaned;

  if (net.isIPv4(normalizedIp)) {
    const parts = normalizedIp.split('.').map((p) => Number(p));
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) {
      return true;
    }
    const [a, b] = parts as [number, number, number, number];
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8 RFC1918
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
    if (a === 127) return true; // 127.0.0.0/8 loopback
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12 RFC1918
    if (a === 192 && b === 168) return true; // 192.168.0.0/16 RFC1918
    if (a === 192 && b === 0) return true; // 192.0.0.0/24 & 192.0.2.0/24
    if (a === 198 && (b === 18 || b === 19 || b === 51)) return true; // benchmark / TEST-NET-2
    if (a === 203 && b === 0) return true; // TEST-NET-3
    if (a >= 224) return true; // multicast + reserved
    return false;
  }

  if (net.isIPv6(normalizedIp)) {
    const lower = normalizedIp.toLowerCase();
    if (lower === '::1' || lower === '::' || lower === '0:0:0:0:0:0:0:1' || lower === '0:0:0:0:0:0:0:0') {
      return true;
    }
    if (lower.startsWith('::ffff:')) {
      const mapped = lower.slice('::ffff:'.length);
      if (net.isIPv4(mapped)) {
        return isPrivateOrInternalIp(mapped);
      }
      // Hex form e.g. ::ffff:7f00:1
      const hexParts = mapped.split(':');
      if (hexParts.length === 2) {
        const hi = Number.parseInt(hexParts[0] ?? '', 16);
        const lo = Number.parseInt(hexParts[1] ?? '', 16);
        if (!Number.isNaN(hi) && !Number.isNaN(lo)) {
          const v4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
          return isPrivateOrInternalIp(v4);
        }
      }
      return true;
    }
    if (lower.startsWith('fe80:') || lower.startsWith('fe8') || lower.startsWith('fe9') || lower.startsWith('fea') || lower.startsWith('feb')) {
      return true; // fe80::/10 link-local
    }
    if (lower.startsWith('fc') || lower.startsWith('fd')) return true; // fc00::/7 ULA
    if (lower.startsWith('ff')) return true; // multicast
    if (lower.startsWith('2001:db8:')) return true; // documentation
    return false;
  }

  return true;
}

export function isTextContentType(contentType: string): boolean {
  const mime = (contentType.split(';')[0] ?? '').trim().toLowerCase();
  if (mime.length === 0) {
    return false;
  }
  if (mime.startsWith('text/')) return true;
  if (mime === 'application/json') return true;
  if (mime === 'application/xhtml+xml') return true;
  if (mime === 'application/xml') return true;
  if (mime.endsWith('+json') || mime.endsWith('+xml')) return true;
  return false;
}

const defaultDnsLookup: DnsLookupFn = async (hostname: string) => {
  const records = await dns.lookup(hostname, { all: true, verbatim: true });
  return records.map((r) => ({ address: r.address, family: r.family }));
};

function isBlockedHostname(hostname: string): boolean {
  const lower = hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (
    lower === 'localhost' ||
    lower.endsWith('.localhost') ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal') ||
    lower === 'metadata.google.internal' ||
    lower === 'metadata'
  ) {
    return true;
  }
  return false;
}

export async function validateSafeHttpsUrl(
  rawUrl: string,
  dnsLookup: DnsLookupFn = defaultDnsLookup,
): Promise<URL> {
  const parsed = new URL(rawUrl);
  if (parsed.protocol !== 'https:') {
    throw new Error(`Blocked non-HTTPS URL scheme: ${parsed.protocol}`);
  }
  if (parsed.username || parsed.password) {
    throw new Error('Blocked URL containing embedded credentials');
  }

  const hostname = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!hostname || isBlockedHostname(hostname)) {
    throw new Error(`Blocked internal/local hostname: ${hostname || 'empty'}`);
  }
  if (net.isIP(hostname)) {
    if (isPrivateOrInternalIp(hostname)) {
      throw new Error(`Blocked private/internal IP host: ${hostname}`);
    }
    return parsed;
  }

  const resolved = await dnsLookup(hostname);
  if (resolved.length === 0) {
    throw new Error(`DNS resolution returned no addresses for ${hostname}`);
  }
  for (const record of resolved) {
    if (isPrivateOrInternalIp(record.address)) {
      throw new Error(`Blocked private/internal resolved IP (${record.address}) for ${hostname}`);
    }
  }
  return parsed;
}

function defaultRawHttpsRequest(params: {
  url: URL;
  headers: Record<string, string>;
  timeoutMs: number;
  maxBytes: number;
  requireTextContentType: boolean;
  dnsLookup: DnsLookupFn;
}): Promise<SafeHttpResponse> {
  return new Promise((resolve, reject) => {
    let settled = false;
    const finishError = (err: Error) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    };

    const bareHost = params.url.hostname.replace(/^\[|\]$/g, '');
    const req = https.request(
      {
        protocol: 'https:',
        hostname: bareHost,
        port: params.url.port ? Number(params.url.port) : 443,
        path: `${params.url.pathname}${params.url.search}`,
        method: 'GET',
        headers: params.headers,
        timeout: params.timeoutMs,
        // Connection-time DNS resolution & IP validation (prevents DNS rebinding / TOCTOU)
        lookup: (hostname, options, callback) => {
          const wantAll = typeof options === 'object' && options !== null && Boolean(options.all);
          params
            .dnsLookup(hostname)
            .then((records) => {
              if (records.length === 0) {
                callback(new Error(`DNS returned no addresses for ${hostname}`), '', 4);
                return;
              }
              for (const r of records) {
                if (isPrivateOrInternalIp(r.address)) {
                  callback(
                    new Error(`Blocked private/internal IP at connect time (${r.address}) for ${hostname}`),
                    '',
                    4,
                  );
                  return;
                }
              }
              if (wantAll) {
                (callback as (err: NodeJS.ErrnoException | null, addresses: LookupAddress[]) => void)(
                  null,
                  records.map((r) => ({ address: r.address, family: r.family })),
                );
              } else {
                const first = records[0]!;
                callback(null, first.address, first.family);
              }
            })
            .catch((err) => {
              callback(err instanceof Error ? err : new Error(String(err)), '', 4);
            });
        },
      },
      (res) => {
        const status = res.statusCode ?? 0;
        const rawCt = res.headers['content-type'];
        const contentType = Array.isArray(rawCt) ? (rawCt[0] ?? '') : (rawCt ?? '');

        // Validate Content-Type for non-redirect responses when required
        if (
          params.requireTextContentType &&
          status >= 200 &&
          status < 300 &&
          !isTextContentType(contentType)
        ) {
          res.destroy();
          finishError(new Error(`Blocked non-text Content-Type: ${contentType || 'missing'}`));
          return;
        }

        const contentLengthHeader = res.headers['content-length'];
        const declaredLength =
          typeof contentLengthHeader === 'string' ? Number.parseInt(contentLengthHeader, 10) : NaN;
        if (!Number.isNaN(declaredLength) && declaredLength > params.maxBytes) {
          res.destroy();
          finishError(new Error(`Response exceeded ${params.maxBytes} byte limit (content-length)`));
          return;
        }

        const chunks: Buffer[] = [];
        let totalBytes = 0;

        res.on('data', (chunk: Buffer) => {
          totalBytes += chunk.byteLength;
          if (totalBytes > params.maxBytes) {
            res.destroy();
            finishError(new Error(`Response exceeded ${params.maxBytes} byte limit`));
            return;
          }
          chunks.push(chunk);
        });

        res.on('end', () => {
          if (settled) return;
          settled = true;
          resolve({
            status,
            finalUrl: params.url.toString(),
            contentType,
            bodyText: Buffer.concat(chunks).toString('utf8'),
            headers: res.headers,
          });
        });

        res.on('error', (err) => finishError(err));
      },
    );

    req.on('timeout', () => {
      req.destroy(new Error(`Request timed out after ${params.timeoutMs}ms`));
    });
    req.on('error', (err) => finishError(err));
    req.end();
  });
}

export async function safeHttpsGet(
  rawUrl: string,
  opts: SafeFetchOptions = {},
): Promise<SafeHttpResponse> {
  const timeoutMs = opts.timeoutMs ?? REQUEST_TIMEOUT_MS;
  const maxBytes = opts.maxBytes ?? MAX_RESPONSE_BYTES;
  const maxRedirects = opts.maxRedirects ?? MAX_REDIRECT_HOPS;
  const requireTextContentType = opts.requireTextContentType ?? true;
  const dnsLookup = opts.dnsLookup ?? defaultDnsLookup;
  const rawRequest = opts.rawRequest ?? defaultRawHttpsRequest;
  const baseHeaders: Record<string, string> = {
    'User-Agent': 'BRAF-RP-SecurityCheck/1.0',
    Accept: 'text/html,application/json,text/plain;q=0.9,*/*;q=0.1',
    ...(opts.headers ?? {}),
  };

  let currentUrl = rawUrl;
  const visited = new Set<string>();

  for (let hop = 0; hop <= maxRedirects; hop += 1) {
    // Pre-validate scheme, credentials, blocked hostnames, and DNS (connection-time lookup also runs inside rawRequest)
    const validatedUrl = await validateSafeHttpsUrl(currentUrl, dnsLookup);
    const normalized = validatedUrl.toString();
    if (visited.has(normalized)) {
      throw new Error(`Redirect loop detected at ${normalized}`);
    }
    visited.add(normalized);

    const response = await rawRequest({
      url: validatedUrl,
      headers: baseHeaders,
      timeoutMs,
      maxBytes,
      requireTextContentType,
      dnsLookup,
    });

    const isRedirect =
      response.status === 301 ||
      response.status === 302 ||
      response.status === 303 ||
      response.status === 307 ||
      response.status === 308;

    if (!isRedirect) {
      return {
        ...response,
        finalUrl: normalized,
      };
    }

    if (hop === maxRedirects) {
      throw new Error(`Exceeded maximum redirect hops (${maxRedirects})`);
    }

    const rawLoc = response.headers['location'];
    const locationHeader = Array.isArray(rawLoc) ? rawLoc[0] : rawLoc;
    if (!locationHeader || locationHeader.trim().length === 0) {
      throw new Error(`Redirect HTTP ${response.status} missing Location header`);
    }

    // Resolve relative redirect targets against current validated URL; next loop iteration validates scheme + DNS + IP
    const nextUrl = new URL(locationHeader.trim(), validatedUrl);
    if (nextUrl.protocol !== 'https:') {
      throw new Error(`Blocked redirect to non-HTTPS URL: ${nextUrl.protocol}`);
    }
    // Never forward Authorization / API key headers across redirect hops
    delete baseHeaders['Authorization'];
    delete baseHeaders['authorization'];
    delete baseHeaders['X-Subscription-Token'];

    currentUrl = nextUrl.toString();
  }

  throw new Error('Unexpected redirect exit');
}

// -------------------- HTML Stripping & Simple Untrusted Signal Extraction --------------------

export function stripHtmlToPlainText(raw: string): string {
  return raw
    .replace(/<script[\s\S]*?<\/script>/gi, ' ')
    .replace(/<style[\s\S]*?<\/style>/gi, ' ')
    .replace(/<noscript[\s\S]*?<\/noscript>/gi, ' ')
    .replace(/<!--[\s\S]*?-->/g, ' ')
    .replace(/<[^>]+>/g, ' ')
    .replace(/&nbsp;/gi, ' ')
    .replace(/&amp;/gi, '&')
    .replace(/&lt;/gi, '<')
    .replace(/&gt;/gi, '>')
    .replace(/&quot;/gi, '"')
    .replace(/&#39;/gi, "'")
    .replace(/\s+/g, ' ')
    .trim();
}

export function matchKnownDirectory(rawUrl: string): string | null {
  try {
    const host = new URL(rawUrl).hostname.toLowerCase();
    for (const dir of KNOWN_BOT_DIRECTORIES) {
      if (host === dir.hostSuffix || host.endsWith(`.${dir.hostSuffix}`)) {
        return dir.label;
      }
    }
  } catch {
    return null;
  }
  return null;
}

export function findRiskKeywordsNearTarget(
  plainText: string,
  botId: string,
  botUsername: string,
): { mentionsTarget: boolean; keywords: string[] } {
  const lower = plainText.toLowerCase();
  const targets = [botId.toLowerCase(), botUsername.trim().toLowerCase()].filter(
    (t) => t.length >= 2,
  );

  const windows: string[] = [];
  for (const target of targets) {
    let idx = lower.indexOf(target);
    let matches = 0;
    while (idx !== -1 && matches < 25) {
      const start = Math.max(0, idx - PROXIMITY_WINDOW_CHARS);
      const end = Math.min(lower.length, idx + target.length + PROXIMITY_WINDOW_CHARS);
      windows.push(lower.slice(start, end));
      matches += 1;
      idx = lower.indexOf(target, idx + target.length);
    }
  }

  if (windows.length === 0) {
    return { mentionsTarget: false, keywords: [] };
  }

  const found = new Set<string>();
  for (const win of windows) {
    for (const kw of RISK_KEYWORDS) {
      if (win.includes(kw)) {
        found.add(kw);
      }
    }
  }

  return { mentionsTarget: true, keywords: [...found] };
}

// -------------------- Search Provider Interface & Implementations --------------------

const braveSearchSchema = z.object({
  web: z
    .object({
      results: z
        .array(
          z.object({
            title: z.string().optional(),
            url: z.string().optional(),
            description: z.string().optional(),
          }),
        )
        .optional(),
    })
    .optional(),
});

const googleCseSchema = z.object({
  items: z
    .array(
      z.object({
        title: z.string().optional(),
        link: z.string().optional(),
        snippet: z.string().optional(),
      }),
    )
    .optional(),
});

const ddgSchema = z.object({
  Heading: z.string().optional(),
  AbstractText: z.string().optional(),
  AbstractURL: z.string().optional(),
  RelatedTopics: z
    .array(
      z.object({
        Text: z.string().optional(),
        FirstURL: z.string().optional(),
      }),
    )
    .optional(),
});

export class BraveSearchProvider implements SearchProvider {
  public readonly name = 'Brave Search API';

  constructor(private readonly apiKey: string = env.BRAVE_SEARCH_API_KEY) {}

  public isConfigured(): boolean {
    return this.apiKey.length > 0;
  }

  public async search(query: string, opts: SafeFetchOptions = {}): Promise<SearchResultItem[]> {
    if (!this.isConfigured()) {
      return [];
    }
    const url = `https://api.search.brave.com/res/v1/web/search?q=${encodeURIComponent(query)}&count=8`;
    const res = await safeHttpsGet(url, {
      ...opts,
      requireTextContentType: true,
      headers: {
        ...(opts.headers ?? {}),
        Accept: 'application/json',
        'X-Subscription-Token': this.apiKey,
      },
    });
    if (res.status !== 200) {
      throw new Error(`Brave Search HTTP ${res.status}`);
    }
    const parsed = braveSearchSchema.safeParse(JSON.parse(res.bodyText));
    if (!parsed.success) {
      throw new Error('Brave Search returned unexpected JSON format');
    }
    return (parsed.data.web?.results ?? [])
      .filter((r): r is { title?: string; url: string; description?: string } => Boolean(r.url))
      .map((r) => ({
        title: sanitizeDiscordText(r.title ?? '', 120),
        url: r.url,
        snippet: sanitizeDiscordText(stripHtmlToPlainText(r.description ?? ''), 240),
        provider: this.name,
      }));
  }
}

export class GoogleCseSearchProvider implements SearchProvider {
  public readonly name = 'Google Programmable Search';

  constructor(
    private readonly apiKey: string = env.GOOGLE_CSE_API_KEY,
    private readonly cseId: string = env.GOOGLE_CSE_ID,
  ) {}

  public isConfigured(): boolean {
    return this.apiKey.length > 0 && this.cseId.length > 0;
  }

  public async search(query: string, opts: SafeFetchOptions = {}): Promise<SearchResultItem[]> {
    if (!this.isConfigured()) {
      return [];
    }
    const url =
      `https://www.googleapis.com/customsearch/v1?key=${encodeURIComponent(this.apiKey)}` +
      `&cx=${encodeURIComponent(this.cseId)}&q=${encodeURIComponent(query)}&num=8`;
    const res = await safeHttpsGet(url, {
      ...opts,
      requireTextContentType: true,
      headers: {
        ...(opts.headers ?? {}),
        Accept: 'application/json',
      },
    });
    if (res.status !== 200) {
      throw new Error(`Google CSE HTTP ${res.status}`);
    }
    const parsed = googleCseSchema.safeParse(JSON.parse(res.bodyText));
    if (!parsed.success) {
      throw new Error('Google CSE returned unexpected JSON format');
    }
    return (parsed.data.items ?? [])
      .filter((r): r is { title?: string; link: string; snippet?: string } => Boolean(r.link))
      .map((r) => ({
        title: sanitizeDiscordText(r.title ?? '', 120),
        url: r.link,
        snippet: sanitizeDiscordText(stripHtmlToPlainText(r.snippet ?? ''), 240),
        provider: this.name,
      }));
  }
}

export class DuckDuckGoSearchProvider implements SearchProvider {
  public readonly name = 'DuckDuckGo Instant Answers';

  public isConfigured(): boolean {
    return true;
  }

  public async search(query: string, opts: SafeFetchOptions = {}): Promise<SearchResultItem[]> {
    const url = `https://api.duckduckgo.com/?q=${encodeURIComponent(query)}&format=json&no_redirect=1&no_html=1`;
    const res = await safeHttpsGet(url, {
      ...opts,
      requireTextContentType: true,
      headers: {
        ...(opts.headers ?? {}),
        Accept: 'application/json',
      },
    });
    if (res.status !== 200) {
      throw new Error(`DuckDuckGo HTTP ${res.status}`);
    }
    const parsed = ddgSchema.safeParse(JSON.parse(res.bodyText));
    if (!parsed.success) {
      throw new Error('DuckDuckGo returned unexpected JSON format');
    }

    const items: SearchResultItem[] = [];
    if (parsed.data.AbstractURL && parsed.data.AbstractText) {
      items.push({
        title: sanitizeDiscordText(parsed.data.Heading ?? 'Instant Answer', 120),
        url: parsed.data.AbstractURL,
        snippet: sanitizeDiscordText(stripHtmlToPlainText(parsed.data.AbstractText), 240),
        provider: this.name,
      });
    }
    for (const topic of (parsed.data.RelatedTopics ?? []).slice(0, 6)) {
      if (topic.FirstURL && topic.Text) {
        items.push({
          title: sanitizeDiscordText(topic.Text.slice(0, 80), 120),
          url: topic.FirstURL,
          snippet: sanitizeDiscordText(stripHtmlToPlainText(topic.Text), 240),
          provider: this.name,
        });
      }
    }
    return items;
  }
}

export function createDefaultSearchProviders(): SearchProvider[] {
  const providers: SearchProvider[] = [];
  const brave = new BraveSearchProvider();
  if (brave.isConfigured()) {
    providers.push(brave);
  }
  const google = new GoogleCseSearchProvider();
  if (google.isConfigured()) {
    providers.push(google);
  }
  // DuckDuckGo keyless instant answers fallback is always available
  providers.push(new DuckDuckGoSearchProvider());
  return providers;
}

// -------------------- Direct Discord & Bot Directory Endpoints --------------------

const discordPublicAppSchema = z.object({
  id: z.string(),
  name: z.string().optional(),
  description: z.string().optional(),
  bot_public: z.boolean().optional(),
  flags: z.number().optional(),
});

const topggBotSchema = z.object({
  id: z.string().optional(),
  username: z.string().optional(),
  shortdesc: z.string().optional(),
  server_count: z.number().optional(),
  certifiedBot: z.boolean().optional(),
});

async function queryDiscordPublicApp(
  botId: string,
  fetchOptions: SafeFetchOptions,
): Promise<AdvisoryLookupSourceResult> {
  try {
    const res = await safeHttpsGet(`https://discord.com/api/v10/applications/${botId}/rpc`, {
      ...fetchOptions,
      requireTextContentType: true,
      headers: { ...(fetchOptions.headers ?? {}), Accept: 'application/json' },
    });
    if (res.status === 404) {
      return {
        source: 'Discord Public App RPC',
        ok: true,
        found: false,
        summary: 'No public application RPC listing returned (404).',
      };
    }
    if (res.status !== 200) {
      return {
        source: 'Discord Public App RPC',
        ok: false,
        found: false,
        summary: `HTTP ${res.status}`,
      };
    }
    const parsed = discordPublicAppSchema.safeParse(JSON.parse(res.bodyText));
    if (!parsed.success) {
      return {
        source: 'Discord Public App RPC',
        ok: false,
        found: false,
        summary: 'Unrecognized JSON schema.',
      };
    }
    const d = parsed.data;
    const desc = d.description ? sanitizeDiscordText(d.description, 120) : 'none';
    return {
      source: 'Discord Public App RPC',
      ok: true,
      found: true,
      summary: `App "${sanitizeDiscordText(d.name ?? 'unknown', 60)}", bot_public=${String(d.bot_public ?? 'unknown')}, flags=${String(d.flags ?? 'none')}, desc="${desc}"`,
      metadata: {
        botPublic: d.bot_public ?? null,
        flags: d.flags ?? null,
      },
    };
  } catch (error) {
    return {
      source: 'Discord Public App RPC',
      ok: false,
      found: false,
      summary: 'Lookup failed',
      error: sanitizeDiscordText(error instanceof Error ? error.message : String(error), 140),
    };
  }
}

async function queryTopGg(
  botId: string,
  fetchOptions: SafeFetchOptions,
): Promise<AdvisoryLookupSourceResult> {
  try {
    const headers: Record<string, string> = {
      ...(fetchOptions.headers ?? {}),
      Accept: 'application/json',
    };
    if (env.TOPGG_API_TOKEN.length > 0) {
      headers['Authorization'] = env.TOPGG_API_TOKEN;
    }
    const res = await safeHttpsGet(`https://top.gg/api/bots/${botId}`, {
      ...fetchOptions,
      requireTextContentType: true,
      headers,
    });
    if (res.status === 404) {
      return {
        source: 'Top.gg Directory',
        ok: true,
        found: false,
        summary: 'Not listed on Top.gg (404).',
      };
    }
    if (res.status === 401 || res.status === 403) {
      return {
        source: 'Top.gg Directory',
        ok: false,
        found: false,
        summary: 'Top.gg API token not configured or unauthorized (HTTP 401/403).',
      };
    }
    if (res.status !== 200) {
      return {
        source: 'Top.gg Directory',
        ok: false,
        found: false,
        summary: `HTTP ${res.status}`,
      };
    }
    const parsed = topggBotSchema.safeParse(JSON.parse(res.bodyText));
    if (!parsed.success) {
      return {
        source: 'Top.gg Directory',
        ok: false,
        found: false,
        summary: 'Unexpected Top.gg payload.',
      };
    }
    const d = parsed.data;
    return {
      source: 'Top.gg Directory',
      ok: true,
      found: true,
      summary: `Listed as "${sanitizeDiscordText(d.username ?? 'unknown', 50)}", servers=${String(d.server_count ?? 'unknown')}, certified=${String(Boolean(d.certifiedBot))}`,
    };
  } catch (error) {
    return {
      source: 'Top.gg Directory',
      ok: false,
      found: false,
      summary: 'Lookup failed',
      error: sanitizeDiscordText(error instanceof Error ? error.message : String(error), 140),
    };
  }
}

export async function runAdvisoryBotLookup(
  params: {
    botId: string;
    botUsername: string;
    discordVerifiedFlag: boolean;
    inTrustedBotsList: boolean;
  },
  options: AdvisoryLookupOptions = {},
): Promise<AdvisoryLookupReport> {
  const createdAt = getSnowflakeCreatedAt(params.botId);
  const ageDays = Math.max(0, Math.floor((Date.now() - createdAt.getTime()) / 86_400_000));
  const isNewBot = ageDays < NEW_BOT_THRESHOLD_DAYS;

  const fetchOptions: SafeFetchOptions = options.fetchOptions ?? {};
  const providers = options.providers ?? createDefaultSearchProviders();
  const sources: AdvisoryLookupSourceResult[] = [];

  const directoryMatches = new Set<string>();
  const mentionSources = new Set<string>();
  const riskKeywords = new Set<string>();
  let pagesFetched = 0;
  let pagesBlockedOrFailed = 0;

  // 1. Direct Discord public app RPC & Top.gg API
  if (!options.skipDirectApis) {
    const [rpcRes, topggRes] = await Promise.all([
      queryDiscordPublicApp(params.botId, fetchOptions),
      queryTopGg(params.botId, fetchOptions),
    ]);
    sources.push(rpcRes, topggRes);

    if (rpcRes.found) {
      mentionSources.add('discord.com/api/v10/applications');
      const kw = findRiskKeywordsNearTarget(
        `${params.botUsername} ${rpcRes.summary}`,
        params.botId,
        params.botUsername,
      );
      for (const k of kw.keywords) riskKeywords.add(k);
    }
    if (topggRes.found) {
      directoryMatches.add('top.gg');
      mentionSources.add('top.gg/api');
    }
  }

  // 2. Whole-internet search via configured providers (Brave -> Google CSE -> DuckDuckGo fallback)
  const queries = [
    `"${params.botId}" discord bot`,
    `"${sanitizeDiscordText(params.botUsername, 64)}" discord bot`,
  ];

  const collectedResults: SearchResultItem[] = [];
  const seenUrls = new Set<string>();

  for (const provider of providers) {
    if (!provider.isConfigured()) {
      continue;
    }

    let providerOk = false;
    let providerCount = 0;
    const providerErrors: string[] = [];

    for (const q of queries) {
      try {
        const items = await provider.search(q, fetchOptions);
        providerOk = true;
        for (const item of items) {
          if (seenUrls.has(item.url)) continue;
          seenUrls.add(item.url);
          collectedResults.push(item);
          providerCount += 1;

          const dir = matchKnownDirectory(item.url);
          if (dir) {
            directoryMatches.add(dir);
          }

          const snippetAnalysis = findRiskKeywordsNearTarget(
            `${item.title} ${item.snippet}`,
            params.botId,
            params.botUsername,
          );
          if (snippetAnalysis.mentionsTarget) {
            mentionSources.add(safeHostLabel(item.url));
            for (const k of snippetAnalysis.keywords) {
              riskKeywords.add(k);
            }
          }
        }
      } catch (error) {
        providerErrors.push(
          sanitizeDiscordText(error instanceof Error ? error.message : String(error), 120),
        );
      }
    }

    sources.push({
      source: `Web Search (${provider.name})`,
      ok: providerOk,
      found: providerCount > 0,
      summary: providerOk
        ? `${providerCount} result(s) retrieved.`
        : `Failed (${providerErrors.join('; ') || 'unavailable'})`,
      error: providerErrors.length > 0 && !providerOk ? providerErrors[0] : undefined,
    });
  }

  // 3. Fetch top search result pages from ANY public HTTPS host with strict SSRF & size/content-type limits
  if (!options.skipPageFetches && collectedResults.length > 0) {
    const pagesToInspect = collectedResults.slice(0, MAX_RESULT_PAGES_TO_FETCH);
    const pageSettled = await Promise.allSettled(
      pagesToInspect.map((item) =>
        safeHttpsGet(item.url, {
          ...fetchOptions,
          requireTextContentType: true,
          timeoutMs: fetchOptions.timeoutMs ?? REQUEST_TIMEOUT_MS,
          maxBytes: fetchOptions.maxBytes ?? MAX_RESPONSE_BYTES,
        }),
      ),
    );

    for (let i = 0; i < pageSettled.length; i += 1) {
      const outcome = pageSettled[i]!;
      const item = pagesToInspect[i]!;
      const hostLabel = safeHostLabel(item.url);

      if (outcome.status === 'fulfilled' && outcome.value.status >= 200 && outcome.value.status < 300) {
        pagesFetched += 1;
        const plainText = stripHtmlToPlainText(outcome.value.bodyText);
        const analysis = findRiskKeywordsNearTarget(plainText, params.botId, params.botUsername);
        if (analysis.mentionsTarget) {
          mentionSources.add(hostLabel);
          for (const kw of analysis.keywords) {
            riskKeywords.add(kw);
          }
        }
      } else {
        pagesBlockedOrFailed += 1;
        const errMsg =
          outcome.status === 'rejected'
            ? outcome.reason instanceof Error
              ? outcome.reason.message
              : String(outcome.reason)
            : `HTTP ${outcome.value.status}`;
        logger.debug(
          { urlHost: hostLabel, err: sanitizeDiscordText(errMsg, 120) },
          'Skipped advisory search result page',
        );
      }
    }
  }

  const signals: AdvisorySignals = {
    directoryMatches: [...directoryMatches].map((d) => sanitizeDiscordText(d, 40)),
    mentionSourcesCount: mentionSources.size,
    riskKeywordsNearTarget: [...riskKeywords].map((k) => sanitizeDiscordText(k, 32)),
    pagesFetched,
    pagesBlockedOrFailed,
  };

  logger.info(
    {
      botId: params.botId,
      botUsername: sanitizeDiscordText(params.botUsername, 64),
      discordVerifiedFlag: params.discordVerifiedFlag,
      inTrustedBotsList: params.inTrustedBotsList,
      ageDays,
      sourcesOk: sources.filter((s) => s.ok).length,
      mentionSourcesCount: signals.mentionSourcesCount,
      directoryMatches: signals.directoryMatches,
      riskKeywordsCount: signals.riskKeywordsNearTarget.length,
    },
    'Completed whole-internet advisory bot lookup',
  );

  return {
    botId: params.botId,
    botUsername: params.botUsername,
    accountCreatedAt: createdAt.toISOString(),
    accountAgeDays: ageDays,
    isNewBot,
    discordVerifiedFlag: params.discordVerifiedFlag,
    inTrustedBotsList: params.inTrustedBotsList,
    advisoryOnlyNotice:
      'ADVISORY ONLY: External internet results are untrusted data (no AI summary) and NEVER auto-trust a bot.',
    signals,
    sources,
  };
}

function safeHostLabel(rawUrl: string): string {
  try {
    return sanitizeDiscordText(new URL(rawUrl).hostname.toLowerCase(), 80);
  } catch {
    return 'unknown-host';
  }
}
