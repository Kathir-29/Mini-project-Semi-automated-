import express from 'express';
import dns from 'dns/promises';
import net from 'net';
import path from 'path';
import { fileURLToPath } from 'url';
import dotenv from 'dotenv';
import { GoogleGenAI } from '@google/genai';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const DEFENSIVE_SYSTEM_INSTRUCTION =
  'You are a defensive web application security expert. Explain the vulnerability in simple words, describe the business risk, give step-by-step fixes with secure code examples (PHP, Node.js, Python, Java), and explain how to verify the fix. Never provide attack or exploit instructions or payloads.';

const EXECUTIVE_SUMMARY_INSTRUCTION =
  'You are a senior application security advisor writing a concise, plain-language executive summary for a non-technical client leadership team. Summarize the security score and risk posture, explain the top business risks clearly, and provide a prioritized 3-step remediation plan. Never include attack payloads, exploit instructions, or sensitive credentials.';

// Newest Flash model available in AI Studio
const GEMINI_MODEL = 'gemini-4-hydrogen';

function createGeminiClientLazily(): GoogleGenAI | null {
  const apiKey = process.env.GEMINI_API_KEY?.trim();
  if (!apiKey || apiKey === 'MY_GEMINI_API_KEY') {
    return null;
  }
  return new GoogleGenAI({
    apiKey,
    httpOptions: {
      headers: {
        'User-Agent': 'aistudio-build',
      },
    },
  });
}

type ErrorCause =
  | 'missing_key'
  | 'invalid_key'
  | 'quota_exceeded'
  | 'model_not_found'
  | 'network'
  | 'unknown';

function classifyGeminiError(err: unknown): {
  status: number;
  cause: ErrorCause;
  message: string;
  detail: string;
} {
  const raw = err instanceof Error ? err.message : String(err);
  const lower = raw.toLowerCase();

  if (
    lower.includes('api_key_invalid') ||
    lower.includes('permission_denied') ||
    lower.includes('api key not valid') ||
    lower.includes('401') ||
    lower.includes('403')
  ) {
    return {
      status: 403,
      cause: 'invalid_key',
      message: 'Gemini API key is invalid or unauthorized. Verify GEMINI_API_KEY in Settings > Secrets.',
      detail: raw,
    };
  }

  if (lower.includes('resource_exhausted') || lower.includes('429') || lower.includes('quota')) {
    return {
      status: 429,
      cause: 'quota_exceeded',
      message: 'Gemini API quota exceeded (HTTP 429). Wait a moment or check your API quota.',
      detail: raw,
    };
  }

  if (lower.includes('not_found') || lower.includes('404') || lower.includes('is not found')) {
    return {
      status: 404,
      cause: 'model_not_found',
      message: `Gemini model "${GEMINI_MODEL}" was not found (HTTP 404).`,
      detail: raw,
    };
  }

  if (
    lower.includes('fetch failed') ||
    lower.includes('enotfound') ||
    lower.includes('econnrefused') ||
    lower.includes('etimedout') ||
    lower.includes('network')
  ) {
    return {
      status: 503,
      cause: 'network',
      message: 'Network error while reaching the Gemini API.',
      detail: raw,
    };
  }

  return {
    status: 502,
    cause: 'unknown',
    message: `Gemini API request failed: ${raw.slice(0, 220)}`,
    detail: raw,
  };
}

// Strict IP/host checks to block private, loopback, link-local, and cloud metadata targets
const BLOCKED_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'metadata.google.internal',
  'metadata',
  '169.254.169.254',
]);

function isPrivateOrReservedIp(ip: string): boolean {
  const normalized = ip.toLowerCase().replace(/^::ffff:/, '');
  if (net.isIPv4(normalized)) {
    const parts = normalized.split('.').map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n))) return true;
    const [a, b] = parts;
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 127) return true; // 127.0.0.0/8 loopback
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / cloud metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
    if (a >= 224) return true; // multicast / reserved
    return false;
  }

  if (net.isIPv6(normalized)) {
    if (normalized === '::1' || normalized === '::') return true;
    if (normalized.startsWith('fc') || normalized.startsWith('fd')) return true; // ULA fc00::/7
    if (normalized.startsWith('fe8') || normalized.startsWith('fe9') || normalized.startsWith('fea') || normalized.startsWith('feb')) {
      return true; // link-local fe80::/10
    }
    return false;
  }

  return true;
}

// Strictly allow only SecAssess FastAPI contract endpoints
const ALLOWED_FASTAPI_PATH_PATTERNS: RegExp[] = [
  /^\/api\/health$/,
  /^\/api\/scans$/,
  /^\/api\/scans\/[a-zA-Z0-9._-]+$/,
  /^\/api\/scans\/[a-zA-Z0-9._-]+\/stop$/,
  /^\/api\/scans\/[a-zA-Z0-9._-]+\/events$/,
  /^\/api\/scans\/[a-zA-Z0-9._-]+\/findings\/[a-zA-Z0-9._-]+$/,
  /^\/api\/ai\/chat$/,
];

async function validateFastApiProxyTarget(
  rawBaseUrl: string,
  subPath: string
): Promise<{ ok: true; url: string } | { ok: false; status: number; detail: string }> {
  if (!rawBaseUrl || typeof rawBaseUrl !== 'string') {
    return { ok: false, status: 400, detail: 'Missing FastAPI backend URL.' };
  }

  let parsedBase: URL;
  try {
    parsedBase = new URL(rawBaseUrl.trim());
  } catch {
    return { ok: false, status: 400, detail: 'Invalid FastAPI backend URL format.' };
  }

  if (parsedBase.protocol !== 'https:') {
    return {
      ok: false,
      status: 400,
      detail:
        'Only public HTTPS FastAPI backend URLs can be relayed through the server proxy. For localhost, connect directly from a local browser or expose FastAPI over HTTPS with cloudflared or ngrok.',
    };
  }

  if (parsedBase.username || parsedBase.password) {
    return { ok: false, status: 400, detail: 'Credentials in FastAPI backend URL are not permitted.' };
  }

  const host = parsedBase.hostname.toLowerCase();
  if (BLOCKED_HOSTNAMES.has(host) || host.endsWith('.local') || host.endsWith('.internal')) {
    return { ok: false, status: 403, detail: 'Private or local network targets are not permitted via proxy.' };
  }

  if (net.isIP(host)) {
    if (isPrivateOrReservedIp(host)) {
      return { ok: false, status: 403, detail: 'Private or reserved IP addresses are not permitted via proxy.' };
    }
  } else {
    try {
      const addresses = await dns.lookup(host, { all: true });
      if (!addresses.length || addresses.some((a) => isPrivateOrReservedIp(a.address))) {
        return {
          ok: false,
          status: 403,
          detail: 'Resolved FastAPI host points to a private or reserved network address.',
        };
      }
    } catch {
      return {
        ok: false,
        status: 502,
        detail: `Could not resolve FastAPI host "${host}". Check that your tunnel URL is active.`,
      };
    }
  }

  const cleanSubPath = subPath.startsWith('/') ? subPath : `/${subPath}`;
  if (!ALLOWED_FASTAPI_PATH_PATTERNS.some((re) => re.test(cleanSubPath))) {
    return { ok: false, status: 400, detail: `Unsupported FastAPI endpoint path: ${cleanSubPath}` };
  }

  const basePath = parsedBase.pathname.replace(/\/+$/, '').replace(/\/api$/i, '');
  return { ok: true, url: `${parsedBase.origin}${basePath}${cleanSubPath}` };
}

interface IncomingMessage {
  role: 'user' | 'model';
  text: string;
}

async function startServer() {
  const app = express();
  const PORT = Number(process.env.PORT) || 3000;

  app.use(express.json({ limit: '512kb' }));

  app.get('/api/server-status', (_req, res) => {
    res.json({
      ok: true,
      model: GEMINI_MODEL,
      geminiConfigured: Boolean(createGeminiClientLazily()),
    });
  });

  // Server-side relay for public HTTPS FastAPI backends (resolves CORS & ngrok browser-warning interstitials for REST + SSE)
  app.use('/api/fastapi-proxy', async (req, res) => {
    const rawSub = req.path || '/';
    const headerTarget = req.header('x-fastapi-base-url');
    const queryTarget = typeof req.query.target === 'string' ? req.query.target : '';
    const baseTarget = (headerTarget || queryTarget).trim();

    const validation = await validateFastApiProxyTarget(baseTarget, rawSub);
    if (!validation.ok) {
      res.status(validation.status).json({ detail: validation.detail });
      return;
    }

    const isSse = rawSub.endsWith('/events');
    const controller = new AbortController();
    const timeoutId = isSse ? null : setTimeout(() => controller.abort(), 25000);

    req.on('close', () => {
      controller.abort();
    });

    const upstreamHeaders: Record<string, string> = {
      Accept: isSse ? 'text/event-stream' : 'application/json',
      'ngrok-skip-browser-warning': 'true',
      'Bypass-Tunnel-Reminder': 'true',
      'User-Agent': 'SecAssess-Dashboard-Proxy/1.0',
    };

    const hasBody = req.method === 'POST' || req.method === 'PATCH' || req.method === 'PUT';
    if (hasBody && req.body !== undefined) {
      upstreamHeaders['Content-Type'] = 'application/json';
    }

    try {
      const upstream = await fetch(validation.url, {
        method: req.method,
        headers: upstreamHeaders,
        body: hasBody ? JSON.stringify(req.body ?? {}) : undefined,
        redirect: 'manual',
        signal: controller.signal,
      });

      if (timeoutId) clearTimeout(timeoutId);

      if (upstream.status >= 300 && upstream.status < 400) {
        res.status(502).json({
          detail: `FastAPI backend responded with redirect (${upstream.status}). Check that your backend URL is the final HTTPS endpoint.`,
        });
        return;
      }

      if (isSse && upstream.ok && upstream.body) {
        res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
        res.setHeader('Cache-Control', 'no-cache, no-transform');
        res.setHeader('Connection', 'keep-alive');
        res.setHeader('X-Accel-Buffering', 'no');

        const reader = upstream.body.getReader();
        const decoder = new TextDecoder();
        try {
          while (true) {
            const { done, value } = await reader.read();
            if (done) break;
            res.write(decoder.decode(value, { stream: true }));
          }
        } catch {
          // Client closed or upstream stream ended
        } finally {
          res.end();
        }
        return;
      }

      const contentType = upstream.headers.get('content-type') || '';
      const rawText = await upstream.text();

      if (contentType.includes('application/json')) {
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.status(upstream.status).type('application/json').send(rawText);
        return;
      }

      if (/^<!doctype html|^<html/i.test(rawText.trim())) {
        res.status(502).json({
          detail: `FastAPI endpoint at ${validation.url} returned an HTML page instead of JSON (HTTP ${upstream.status}). Verify your tunnel is forwarding to FastAPI and the URL is correct.`,
        });
        return;
      }

      res.status(upstream.status).json({
        detail: rawText.trim().slice(0, 300) || `FastAPI backend returned HTTP ${upstream.status}.`,
      });
    } catch (err) {
      if (timeoutId) clearTimeout(timeoutId);
      if (controller.signal.aborted && req.destroyed) {
        return;
      }
      const isAbort = err instanceof Error && err.name === 'AbortError';
      const detail = isAbort
        ? `FastAPI backend at ${baseTarget} timed out.`
        : `Could not reach FastAPI backend at ${baseTarget}. Ensure your FastAPI server and HTTPS tunnel (cloudflared or ngrok) are running.`;
      if (!res.headersSent) {
        res.status(502).json({ detail });
      }
    }
  });

  app.post('/api/ai/stream', async (req, res) => {
    const ai = createGeminiClientLazily();
    if (!ai) {
      res.status(503).json({
        cause: 'missing_key',
        error:
          'Missing Gemini API key: GEMINI_API_KEY is not configured in Settings > Secrets.',
      });
      return;
    }

    const body = req.body as { messages?: unknown };
    if (!Array.isArray(body?.messages) || body.messages.length === 0) {
      res.status(400).json({ cause: 'unknown', error: 'At least one message is required.' });
      return;
    }

    const sanitized: IncomingMessage[] = [];
    for (const item of body.messages.slice(-24)) {
      if (
        item &&
        typeof item === 'object' &&
        'role' in item &&
        'text' in item &&
        (item.role === 'user' || item.role === 'model') &&
        typeof item.text === 'string' &&
        item.text.trim().length > 0
      ) {
        sanitized.push({
          role: item.role,
          text: item.text.slice(0, 8000),
        });
      }
    }

    if (sanitized.length === 0) {
      res.status(400).json({ cause: 'unknown', error: 'No valid messages provided.' });
      return;
    }

    const contents = sanitized.map((m) => ({
      role: m.role,
      parts: [{ text: m.text }],
    }));

    try {
      const stream = await ai.models.generateContentStream({
        model: GEMINI_MODEL,
        contents,
        config: {
          systemInstruction: DEFENSIVE_SYSTEM_INSTRUCTION,
        },
      });

      res.setHeader('Content-Type', 'text/event-stream; charset=utf-8');
      res.setHeader('Cache-Control', 'no-cache, no-transform');
      res.setHeader('Connection', 'keep-alive');

      let emittedAny = false;
      for await (const chunk of stream) {
        const delta = chunk.text;
        if (delta) {
          emittedAny = true;
          res.write(`data: ${JSON.stringify({ delta })}\n\n`);
        }
      }

      if (!emittedAny) {
        res.write(
          `data: ${JSON.stringify({
            error: 'Gemini returned an empty response.',
            cause: 'unknown',
          })}\n\n`
        );
      } else {
        res.write(`data: ${JSON.stringify({ done: true })}\n\n`);
      }
      res.end();
    } catch (err) {
      console.error('[SecAssess Gemini Stream Error]', err);
      const mapped = classifyGeminiError(err);
      if (!res.headersSent) {
        res.status(mapped.status).json({
          cause: mapped.cause,
          error: mapped.message,
          detail: mapped.detail,
        });
      } else {
        res.write(
          `data: ${JSON.stringify({
            error: mapped.message,
            cause: mapped.cause,
            detail: mapped.detail,
          })}\n\n`
        );
        res.end();
      }
    }
  });

  app.post('/api/ai/executive-summary', async (req, res) => {
    const ai = createGeminiClientLazily();
    if (!ai) {
      res.status(503).json({
        cause: 'missing_key',
        error:
          'Missing Gemini API key: GEMINI_API_KEY is not configured in Settings > Secrets.',
      });
      return;
    }

    const body = req.body as {
      client?: unknown;
      url?: unknown;
      mode?: unknown;
      summary?: Record<string, unknown>;
      topFindings?: unknown;
    };

    const client = typeof body?.client === 'string' ? body.client.slice(0, 120) : 'Client';
    const url = typeof body?.url === 'string' ? body.url.slice(0, 240) : 'Target';
    const mode = body?.mode === 'full' ? 'Full (active)' : 'Safe (passive)';
    const summary = body?.summary ?? {};

    const findingsLines = Array.isArray(body?.topFindings)
      ? body.topFindings
          .slice(0, 8)
          .map((item: Record<string, unknown>) => {
            const title = typeof item?.title === 'string' ? item.title.slice(0, 160) : 'Finding';
            const severity = typeof item?.severity === 'string' ? item.severity.slice(0, 20) : 'Info';
            const tool = typeof item?.tool === 'string' ? item.tool.slice(0, 20) : '';
            const location = typeof item?.location === 'string' ? item.location.slice(0, 180) : '';
            return `- [${severity}] ${title} (${tool}, ${location})`;
          })
          .join('\n')
      : 'None';

    const prompt = `Write a short non-technical executive summary for this authorised web vulnerability scan:
Client: ${client}
Target: ${url}
Mode: ${mode}
Security Score: ${Number(summary.score ?? 0)}/100 (Grade ${String(summary.grade ?? 'F')})
Severity Counts (excluding false positives): Critical=${Number(summary.Critical ?? 0)}, High=${Number(summary.High ?? 0)}, Medium=${Number(summary.Medium ?? 0)}, Low=${Number(summary.Low ?? 0)}, Info=${Number(summary.Info ?? 0)}

Top Findings:
${findingsLines}

Provide 3 concise sections in Markdown:
1. Executive Assessment
2. Key Business Risks
3. Priority Remediation Roadmap`;

    try {
      const response = await ai.models.generateContent({
        model: GEMINI_MODEL,
        contents: prompt,
        config: {
          systemInstruction: EXECUTIVE_SUMMARY_INSTRUCTION,
        },
      });

      const text = response.text?.trim();
      if (!text) {
        res.status(502).json({
          cause: 'unknown',
          error: 'Gemini returned an empty executive summary.',
        });
        return;
      }

      res.json({ text });
    } catch (err) {
      console.error('[SecAssess Executive Summary Error]', err);
      const mapped = classifyGeminiError(err);
      res.status(mapped.status).json({
        cause: mapped.cause,
        error: mapped.message,
        detail: mapped.detail,
      });
    }
  });

  if (process.env.NODE_ENV !== 'production') {
    const { createServer: createViteServer } = await import('vite');
    const vite = await createViteServer({
      server: { middlewareMode: true },
      appType: 'spa',
    });
    app.use(vite.middlewares);
  } else {
    const distPath = path.resolve(__dirname, 'dist');
    app.use(express.static(distPath));
    app.use((_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`SecAssess server running on http://localhost:${PORT}`);
  });
}

startServer();
