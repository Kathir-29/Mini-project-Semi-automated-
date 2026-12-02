import express from 'express';
import path from 'path';
import { fileURLToPath } from 'url';
import dotenv from 'dotenv';
import { GoogleGenAI } from '@google/genai';

dotenv.config();

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const DEFENSIVE_SYSTEM_INSTRUCTION =
  'You are a defensive web application security expert. When given a vulnerability, explain it in simple words, explain the business risk, then give clear step-by-step fix instructions with secure code examples for common stacks (PHP, Node.js, Python, Java). Add how to verify the fix. Do not provide attack or exploit instructions.';

const EXECUTIVE_SUMMARY_INSTRUCTION =
  'You are a senior application security advisor writing an executive summary for a non-technical client leadership team. Summarize the overall security posture clearly in plain English, highlight the top business risks without jargon, and outline a practical 3-step prioritized remediation roadmap. Do not include attack payloads, exploit instructions, or fear-mongering. Keep it concise (3 short sections with Markdown headings, around 220-300 words).';

const GEMINI_MODEL = 'gemini-4-hydrogen';

function getGeminiClient(): GoogleGenAI | null {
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

function classifyGeminiError(err: unknown): { status: number; message: string } {
  const raw = err instanceof Error ? err.message : String(err);
  if (raw.includes('API_KEY_INVALID') || raw.includes('PERMISSION_DENIED') || raw.includes('403')) {
    return {
      status: 502,
      message:
        'The AI service rejected the API key. Please check your Gemini API key in Settings > Secrets.',
    };
  }
  if (raw.includes('RESOURCE_EXHAUSTED') || raw.includes('429')) {
    return {
      status: 429,
      message:
        'The AI service is temporarily rate-limited. Please wait a moment and try again.',
    };
  }
  return {
    status: 502,
    message: 'Unable to reach the Gemini AI advisor right now. Please try again in a moment.',
  };
}

interface ChatTurnInput {
  role: 'user' | 'assistant';
  content: string;
}

interface FindingContextInput {
  title?: string;
  severity?: string;
  tool?: string;
  location?: string;
  evidence?: string;
  description?: string;
}

async function startServer() {
  const app = express();
  const PORT = Number(process.env.PORT) || 3000;

  app.use(express.json({ limit: '512kb' }));

  app.get('/api/health', (_req, res) => {
    res.json({
      ok: true,
      aiConfigured: Boolean(getGeminiClient()),
    });
  });

  app.post('/api/ai/chat', async (req, res) => {
    const ai = getGeminiClient();
    if (!ai) {
      res.status(503).json({
        error:
          'Gemini AI is not configured on this server. Add GEMINI_API_KEY in Settings > Secrets to enable live remediation guidance.',
      });
      return;
    }

    const body = req.body as {
      messages?: unknown;
      finding?: FindingContextInput;
    };

    if (!Array.isArray(body?.messages) || body.messages.length === 0) {
      res.status(400).json({ error: 'Please provide at least one message.' });
      return;
    }

    const sanitizedMessages: ChatTurnInput[] = [];
    for (const item of body.messages.slice(-20)) {
      if (
        item &&
        typeof item === 'object' &&
        ('role' in item) &&
        ('content' in item) &&
        (item.role === 'user' || item.role === 'assistant') &&
        typeof item.content === 'string' &&
        item.content.trim().length > 0
      ) {
        sanitizedMessages.push({
          role: item.role,
          content: item.content.slice(0, 6000),
        });
      }
    }

    if (sanitizedMessages.length === 0) {
      res.status(400).json({ error: 'No valid messages were provided.' });
      return;
    }

    const contents = sanitizedMessages.map((msg) => ({
      role: msg.role === 'assistant' ? 'model' : 'user',
      parts: [{ text: msg.content }],
    }));

    let systemInstruction = DEFENSIVE_SYSTEM_INSTRUCTION;
    if (body.finding && typeof body.finding === 'object') {
      const f = body.finding;
      const contextLines = [
        f.title ? `Vulnerability Title: ${String(f.title).slice(0, 200)}` : '',
        f.severity ? `Severity: ${String(f.severity).slice(0, 40)}` : '',
        f.tool ? `Scanner Tool: ${String(f.tool).slice(0, 40)}` : '',
        f.location ? `Affected Location: ${String(f.location).slice(0, 300)}` : '',
        f.evidence ? `Observed Evidence: ${String(f.evidence).slice(0, 600)}` : '',
      ].filter(Boolean);

      if (contextLines.length > 0) {
        systemInstruction += `\n\nActive Vulnerability Context (defensive remediation only):\n${contextLines.join('\n')}`;
      }
    }

    try {
      const response = await ai.models.generateContent({
        model: GEMINI_MODEL,
        contents,
        config: {
          systemInstruction,
        },
      });

      const reply = response.text?.trim();
      if (!reply) {
        res.status(502).json({
          error: 'The AI advisor returned an empty response. Please try rephrasing your question.',
        });
        return;
      }

      res.json({ reply });
    } catch (err) {
      console.error('[SecAssess AI Chat Error]', err);
      const mapped = classifyGeminiError(err);
      res.status(mapped.status).json({ error: mapped.message });
    }
  });

  app.post('/api/ai/executive-summary', async (req, res) => {
    const ai = getGeminiClient();
    if (!ai) {
      res.status(503).json({
        error:
          'Gemini AI is not configured on this server. Add GEMINI_API_KEY in Settings > Secrets to generate AI executive summaries.',
      });
      return;
    }

    const body = req.body as {
      client?: unknown;
      url?: unknown;
      mode?: unknown;
      riskScore?: unknown;
      grade?: unknown;
      counts?: Record<string, unknown>;
      topFindings?: unknown;
    };

    const client = typeof body?.client === 'string' ? body.client.slice(0, 120) : 'Client';
    const url = typeof body?.url === 'string' ? body.url.slice(0, 240) : 'Target Website';
    const mode = body?.mode === 'full' ? 'Full (active)' : 'Safe (passive)';
    const riskScore = typeof body?.riskScore === 'number' ? body.riskScore : 0;
    const grade = typeof body?.grade === 'string' ? body.grade.slice(0, 4) : 'C';

    const counts = body?.counts ?? {};
    const topFindingsList = Array.isArray(body?.topFindings)
      ? body.topFindings
          .slice(0, 8)
          .map((item: Record<string, unknown>) => {
            const title = typeof item?.title === 'string' ? item.title.slice(0, 140) : 'Issue';
            const severity = typeof item?.severity === 'string' ? item.severity.slice(0, 20) : 'Info';
            const tool = typeof item?.tool === 'string' ? item.tool.slice(0, 20) : 'scanner';
            const location = typeof item?.location === 'string' ? item.location.slice(0, 160) : '';
            return `- [${severity}] ${title} (${tool}, ${location})`;
          })
          .join('\n')
      : 'None';

    const prompt = `Prepare an executive security assessment summary for the following authorized scan:
Client: ${client}
Target URL: ${url}
Scan Mode: ${mode}
Security Score: ${riskScore}/100 (Grade ${grade})
Issue Breakdown: Critical=${Number(counts.Critical ?? 0)}, High=${Number(counts.High ?? 0)}, Medium=${Number(counts.Medium ?? 0)}, Low=${Number(counts.Low ?? 0)}, Info=${Number(counts.Info ?? 0)}

Top Findings:
${topFindingsList}

Write a clear, business-focused executive summary for ${client} leadership with:
1. Overall Posture
2. Key Business Risks
3. Recommended Remediation Priorities`;

    try {
      const response = await ai.models.generateContent({
        model: GEMINI_MODEL,
        contents: prompt,
        config: {
          systemInstruction: EXECUTIVE_SUMMARY_INSTRUCTION,
        },
      });

      const summary = response.text?.trim();
      if (!summary) {
        res.status(502).json({ error: 'Unable to generate executive summary right now.' });
        return;
      }

      res.json({ summary });
    } catch (err) {
      console.error('[SecAssess Executive Summary Error]', err);
      const mapped = classifyGeminiError(err);
      res.status(mapped.status).json({ error: mapped.message });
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
    app.get('/{*splat}', (_req, res) => {
      res.sendFile(path.join(distPath, 'index.html'));
    });
  }

  app.listen(PORT, '0.0.0.0', () => {
    console.log(`SecAssess server running on http://localhost:${PORT}`);
  });
}

startServer();
