import test from 'node:test';
import assert from 'node:assert/strict';
import {
  isLoopbackBackendUrl,
  normalizeBackendUrl,
  normalizeHealthResponse,
  normalizeScanDetailResponse,
  normalizeScanListResponse,
  parseFastApiErrorDetail,
} from './fastapiNormalize.ts';

test('normalizeBackendUrl strips accidental endpoint paths and normalizes schemes', () => {
  assert.equal(normalizeBackendUrl('https://demo.trycloudflare.com/api/health/'), 'https://demo.trycloudflare.com');
  assert.equal(normalizeBackendUrl('https://abc.ngrok-free.app/api'), 'https://abc.ngrok-free.app');
  assert.equal(normalizeBackendUrl('https://abc.ngrok-free.app/docs'), 'https://abc.ngrok-free.app');
  assert.equal(normalizeBackendUrl('demo.trycloudflare.com'), 'https://demo.trycloudflare.com');
  assert.equal(normalizeBackendUrl('localhost:8000/'), 'http://localhost:8000');
  assert.equal(isLoopbackBackendUrl('http://localhost:8000'), true);
  assert.equal(isLoopbackBackendUrl('https://demo.trycloudflare.com'), false);
});

test('parseFastApiErrorDetail formats Pydantic 422 validation arrays and ignores HTML', () => {
  assert.equal(
    parseFastApiErrorDetail(
      {
        detail: [
          { loc: ['body', 'url'], msg: 'Input should be a valid URL' },
          { loc: ['body', 'authorised'], msg: 'Field required' },
        ],
      },
      'Validation error'
    ),
    'url: Input should be a valid URL · authorised: Field required'
  );
  assert.equal(parseFastApiErrorDetail({ detail: 'Target host is not allowlisted.' }, 'Fallback'), 'Target host is not allowlisted.');
  assert.equal(parseFastApiErrorDetail('<!DOCTYPE html><html><body>ngrok</body></html>', 'Fallback'), 'Fallback');
});

test('normalizeHealthResponse fills missing tools cleanly without crashing', () => {
  const normalized = normalizeHealthResponse({
    ok: true,
    tools: {
      nmap: { ok: true, version: 'Nmap 7.94' },
    },
  });
  assert.equal(normalized.ok, true);
  assert.equal(normalized.tools.nmap.ok, true);
  assert.equal(normalized.tools.nmap.version, 'Nmap 7.94');
  assert.equal(normalized.tools.zap.ok, false);
  assert.equal(normalized.tools.sqlmap.ok, false);
  assert.deepEqual(normalized.allowed_hosts, []);
});

test('normalizeScanListResponse and normalizeScanDetailResponse handle envelopes and compute missing summary', () => {
  const list = normalizeScanListResponse({
    scans: [
      {
        id: 'scan-1',
        created: '2026-12-01T10:00:00Z',
        request: { url: 'https://example.com', client: 'Acme', tester: 'Sam', tools: ['nmap'], mode: 'safe' },
        status: 'completed',
      },
    ],
  });
  assert.equal(list.length, 1);
  assert.equal(list[0].id, 'scan-1');
  assert.equal(list[0].summary.score, 100);

  const detail = normalizeScanDetailResponse({
    id: 'scan-2',
    created: '2026-12-02T10:00:00Z',
    request: { url: 'https://example.com', tools: ['zap'], mode: 'safe' },
    status: 'completed',
    findings: [
      {
        id: 'f1',
        tool: 'zap',
        title: 'Reflected XSS',
        severity: 'High',
        location: 'https://example.com/?q=1',
      },
    ],
  });
  assert.equal(detail.summary.High, 1);
  assert.equal(detail.summary.score, 90);
  assert.equal(detail.summary.per_tool.zap.total, 1);
});
