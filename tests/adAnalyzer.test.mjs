import test from 'node:test';
import assert from 'node:assert/strict';
import express from 'express';
import path from 'node:path';

import {
  AUDITOR_SYSTEM_PROMPT,
  STRATEGIST_SYSTEM_PROMPT,
  buildScraperRequest,
  callGeminiJson,
  callLlmJson,
  callOpenAiJson,
  fetchInlineImagePart,
  isSafePublicExternalUrl,
  normalizeAndRankAds,
  processAnalysisRun,
  scoreWinnerCandidate,
} from '../src/services/adAnalyzerService.js';
import { assertSafePublicHttpUrlDns, isBlockedIpAddress } from '../src/utils/ssrf.js';
import { createAdAnalyzerRouter } from '../src/routes/adAnalyzer.js';
import { requireAdminAuth } from '../src/middleware/auth.js';

const PUBLIC_DNS = async () => [{ address: '93.184.216.34', family: 4 }];

function createMockSupabase() {
  const runs = new Map();
  const ads = new Map();
  const partners = new Map([['partner-1', { id: 'partner-1', scans_used_this_month: 2 }]]);
  let seq = 1;

  const applyFilters = (rows, filters) =>
    rows.filter((row) => filters.every(([k, v]) => row[k] === v));

  return {
    runs,
    ads,
    partners,
    from(table) {
      const store = table === 'analysis_runs' ? runs : table === 'ads' ? ads : partners;
      const filters = [];
      const orders = [];
      let limitCount = null;
      let mode = 'select';
      let payload = null;

      const execute = () => {
        if (mode === 'insert') {
          const rows = (Array.isArray(payload) ? payload : [payload]).map((item) => {
            const id = item.id || `${table}_${seq++}`;
            const row = {
              analyzed_count: 0,
              total_cost_usd: 0,
              ...item,
              id,
            };
            store.set(id, row);
            return { ...row };
          });
          return Array.isArray(payload) ? rows : rows[0];
        }
        if (mode === 'upsert') {
          const rows = (Array.isArray(payload) ? payload : [payload]).map((item) => {
            const existing = Array.from(store.values()).find(
              (r) => r.run_id === item.run_id && r.ad_archive_id === item.ad_archive_id
            );
            const id = existing?.id || `${table}_${seq++}`;
            const row = { ...(existing || {}), ...item, id };
            store.set(id, row);
            return { ...row };
          });
          return rows;
        }
        if (mode === 'update') {
          const matched = applyFilters(Array.from(store.values()), filters);
          matched.forEach((row) => {
            const prevStatus = row.status;
            Object.assign(row, payload);
            // Simulate Postgres sync_run_progress trigger on status transition to 'analyzed'
            if (table === 'ads' && prevStatus !== 'analyzed' && row.status === 'analyzed') {
              const run = runs.get(row.run_id);
              if (run) {
                run.analyzed_count = Number(run.analyzed_count || 0) + 1;
                run.total_cost_usd = Number((Number(run.total_cost_usd || 0) + Number(row.cost_usd || 0)).toFixed(5));
              }
            }
          });
          return matched.map((r) => ({ ...r }));
        }
        let rows = applyFilters(Array.from(store.values()), filters).map((r) => ({ ...r }));
        if (orders.length) {
          rows.sort((a, b) => {
            for (const [col, asc] of orders) {
              const av = a[col] ?? -Infinity;
              const bv = b[col] ?? -Infinity;
              if (av !== bv) return asc ? (av > bv ? 1 : -1) : av < bv ? 1 : -1;
            }
            return 0;
          });
        }
        if (limitCount != null) rows = rows.slice(0, limitCount);
        return rows;
      };

      const chain = {
        select() { return chain; },
        insert(v) { mode = 'insert'; payload = v; return chain; },
        upsert(v) { mode = 'upsert'; payload = v; return chain; },
        update(v) { mode = 'update'; payload = v; return chain; },
        eq(k, v) { filters.push([k, v]); return chain; },
        order(col, opts = {}) { orders.push([col, opts.ascending !== false]); return chain; },
        limit(n) { limitCount = n; return chain; },
        async single() {
          const res = execute();
          const row = Array.isArray(res) ? res[0] : res;
          return row ? { data: row, error: null } : { data: null, error: { message: 'Not found' } };
        },
        then(resolve, reject) {
          try { resolve({ data: execute(), error: null }); } catch (err) { reject(err); }
        },
      };
      return chain;
    },
  };
}

test('buildScraperRequest formats Apify urls payload and hard caps <= 50 raw ads', () => {
  const req = buildScraperRequest(
    { query_brand: 'Apex HVAC', target_geo: 'Dallas, TX', max_raw_ads: 999 },
    {
      apifyToken: 'test-token',
      scraperApiUrl: 'https://api.apify.com/v2/acts/curious_coder~facebook-ads-library-scraper/run-sync-get-dataset-items',
    }
  );
  assert.equal(req.isApify, true);
  assert.equal(req.body.count, 50);
  assert.equal(req.cappedCount, 50);
  assert.ok(Array.isArray(req.body.urls) && req.body.urls.length === 1);
  assert.match(req.body.urls[0].url, /facebook\.com\/ads\/library/);
});

test('DNS-resolved SSRF blocks private/loopback/link-local IPv4, IPv6, mapped IPv4, and oversize image streams', async () => {
  for (const badIp of [
    '127.0.0.1',
    '10.2.3.4',
    '172.16.5.9',
    '192.168.1.50',
    '169.254.169.254',
    '::1',
    '::ffff:127.0.0.1',
    'fc00::1',
    'fd12:3456::1',
    'fe80::1',
  ]) {
    assert.equal(isBlockedIpAddress(badIp), true, `Expected blocked IP: ${badIp}`);
  }
  assert.equal(isBlockedIpAddress('93.184.216.34'), false);
  assert.equal(isSafePublicExternalUrl('file:///etc/passwd'), false);
  assert.equal(isSafePublicExternalUrl('http://localhost:3000'), false);

  await assert.rejects(() =>
    assertSafePublicHttpUrlDns('https://rebind.example.com/ad.png', async () => [
      { address: '169.254.169.254', family: 4 },
    ])
  );
  await assert.rejects(() =>
    assertSafePublicHttpUrlDns('https://rebind6.example.com/ad.png', async () => [
      { address: 'fe80::1', family: 6 },
    ])
  );

  // Oversize streaming body > 1.5 MB without Content-Length header must return null
  let fetchCalled = false;
  const blocked = await fetchInlineImagePart(
    'https://evil.example.com/x.png',
    async () => { fetchCalled = true; return new Response('nope'); },
    async () => [{ address: '127.0.0.1', family: 4 }]
  );
  assert.equal(blocked, null);
  assert.equal(fetchCalled, false);

  const bigBody = new ReadableStream({
    start(controller) {
      controller.enqueue(new Uint8Array(900_000));
      controller.enqueue(new Uint8Array(900_000));
      controller.close();
    },
  });
  const bigRes = new Response(bigBody, {
    status: 200,
    headers: { 'content-type': 'image/png' },
  });
  const oversize = await fetchInlineImagePart(
    'https://cdn.example.com/huge.png',
    async () => bigRes,
    PUBLIC_DNS
  );
  assert.equal(oversize, null);
});

test('Gate 1 drops hiring/holiday/broken/micro-tests, collapses clones, and Gate 2 scores winners accurately', () => {
  const raw = [
    {
      ad_archive_id: 'hire_1',
      advertiser_name: 'Hiring Co',
      headline: 'Now Hiring HVAC Techs',
      primary_text: 'Join our team with a $5,000 sign-on bonus and great benefits today!',
      media_url: 'https://cdn.example.com/hire.png',
      days_active: 60,
    },
    {
      ad_archive_id: 'hol_1',
      advertiser_name: 'Holiday Co',
      headline: 'Merry Christmas!',
      primary_text: 'Wishing all of our valued local families happy holidays from our crew.',
      media_url: 'https://cdn.example.com/hol.png',
      days_active: 40,
    },
    {
      ad_archive_id: 'brk_1',
      advertiser_name: 'Broken Co',
      headline: 'Short',
      primary_text: 'Too short.',
      days_active: 45,
    },
    {
      ad_archive_id: 'micro_1',
      advertiser_name: 'Micro Co',
      headline: 'Brand new test',
      primary_text: 'Testing this ad copy for the first time with over forty characters inside.',
      media_url: 'https://cdn.example.com/micro.png',
      days_active: 2,
    },
    {
      ad_archive_id: 'win_a',
      advertiser_name: 'Apex Comfort',
      headline: '$49 AC Tune-Up This Week',
      primary_text: 'Beat the heat in Dallas.\nSchedule your same-day 21-point inspection and save $100 off repairs today with transparent pricing.',
      media_url: 'https://cdn.example.com/win.png',
      media_type: 'video',
      cta_text: 'Book Now',
      days_active: 20,
    },
    {
      ad_archive_id: 'win_b',
      advertiser_name: 'Apex Comfort',
      headline: '$49 AC Tune-Up This Week',
      primary_text: 'Beat the heat in Dallas.\nSchedule your same-day 21-point inspection and save $100 off repairs today with transparent pricing.',
      media_url: 'https://cdn.example.com/win.png',
      media_type: 'video',
      cta_text: 'Book Now',
      days_active: 55,
    },
    {
      ad_archive_id: 'stale_1',
      advertiser_name: 'Old Boosted',
      headline: 'Serving the community',
      primary_text: 'We have been serving families across town since nineteen ninety five with pride.',
      media_url: 'https://cdn.example.com/stale.png',
      days_active: 250,
    },
  ];

  const ranked = normalizeAndRankAds(raw, 'run_1', 'Apex Comfort', 12);
  assert.equal(ranked.length, 2, 'Expected hiring, holiday, broken, and micro-test dropped and clones collapsed');
  assert.equal(ranked[0].ad_archive_id, 'win_a');
  assert.equal(ranked[0].variation_count, 2);
  assert.equal(ranked[0].days_active, 55);
  assert.ok(scoreWinnerCandidate(ranked[0]) > scoreWinnerCandidate(ranked[1]));
  assert.equal(scoreWinnerCandidate(ranked[1]), -25);
});

test('Prompts & UI contain zero self-promo, speed-to-lead, voicemail leak, or receptionist copy', async () => {
  const combinedPrompts = `${AUDITOR_SYSTEM_PROMPT}\n${STRATEGIST_SYSTEM_PROMPT}`.toLowerCase();
  for (const banned of ['speed-to-lead', 'voicemail leak', 'after-hours leak', 'ai receptionist', 'answering service']) {
    assert.equal(combinedPrompts.includes(banned), false, `Found banned phrase in prompts: ${banned}`);
  }
});

test('callGeminiJson, callOpenAiJson, and callLlmJson fallbacks work cleanly', async () => {
  const gemCalls = [];
  const gemRes = await callGeminiJson(
    { model: 'gemini-helium', fallbackModel: 'gemini-3-flash-preview', systemPrompt: 's', parts: [{ text: 'u' }] },
    {
      geminiApiKey: 'g-key',
      fetchImpl: async (url) => {
        gemCalls.push(url);
        if (url.includes('gemini-helium')) return new Response('rate limit', { status: 429 });
        return new Response(JSON.stringify({ candidates: [{ content: { parts: [{ text: '{"ok":true}' }] } }] }), { status: 200 });
      },
    }
  );
  assert.equal(gemRes.modelUsed, 'gemini-3-flash-preview');
  assert.equal(gemCalls.length, 2);

  const oaiBodies = [];
  const oaiRes = await callOpenAiJson(
    { model: 'gpt-5.6-sol', fallbackModel: 'gpt-5.4', systemPrompt: 's', parts: [{ text: 'u' }] },
    {
      openaiApiKey: 'o-key',
      fetchImpl: async (_url, init) => {
        const b = JSON.parse(init.body);
        oaiBodies.push(b);
        if (b.model === 'gpt-5.6-sol') return new Response('quota', { status: 429 });
        return new Response(JSON.stringify({ choices: [{ message: { content: '{"winner":true}' } }], usage: { prompt_tokens: 10, completion_tokens: 5 } }), { status: 200 });
      },
    }
  );
  assert.equal(oaiRes.modelUsed, 'gpt-5.4');
  assert.equal('temperature' in oaiBodies[0], false);

  const routed = await callLlmJson(
    { role: 'auditor', systemPrompt: 's', parts: [{ text: 'u' }] },
    {
      cfg: {
        llmProvider: 'openai',
        openaiApiKey: 'o-key',
        openaiAuditorModel: 'gpt-5.6-sol',
        openaiFallbackModel: 'gpt-5.4',
        geminiApiKey: 'g-key',
      },
      fetchImpl: async () => new Response(JSON.stringify({ choices: [{ message: { content: '{"r":1}' } }], usage: {} }), { status: 200 }),
    }
  );
  assert.equal(routed.provider, 'openai');
});

test('POST /api/ad-analyzer-run enforces auth, filters noise, stores overall_rating & playbook, and serves clean UI', async () => {
  const mockSupabase = createMockSupabase();
  let apifyCalled = false;

  const mockLlm = async ({ role, parts }) => {
    if (role === 'auditor') {
      const txt = parts.find((p) => p.text)?.text || '';
      const isWinner = txt.includes('Winner HVAC');
      return {
        parsed: {
          niche: 'hvac',
          overall_rating: isWinner ? 91 : 74,
          tier_label: isWinner ? 'ELITE_WINNER' : 'STRONG_PERFORMER',
          category_bucket: 'Tripwire Offer',
          creative_format: 'High-Contrast Offer Card',
          primary_angle: 'Price Anchor',
          confidence_pct: 93,
          scores: {
            hook_power: isWinner ? 9.2 : 7.3,
            visual_execution: isWinner ? 8.8 : 7.1,
            offer_clarity: isWinner ? 9.4 : 7.6,
            copy_persuasion: isWinner ? 8.9 : 7.2,
            replicability: 9.0,
          },
          why_it_works: {
            hook_formula: 'Direct price anchor stops summer scrollers.',
            visual_breakdown: 'Clear badge hierarchy on mobile feed.',
            offer_mechanic: 'Low-friction diagnostic entry offer.',
            copy_structure: 'Local callout -> Price -> Proof -> CTA.',
          },
          how_to_implement: {
            keep_this: 'Exact bold dollar anchor above the fold.',
            upgrade_this: 'Replace stock photo with local tech truck.',
            client_adaptation_tip: 'Swap city name and seasonal tune-up price.',
          },
        },
        usage: { promptTokenCount: 400, candidatesTokenCount: 200 },
      };
    }
    return {
      parsed: {
        executive_breakdown: 'Price-anchored seasonal offers dominate top active creatives.',
        top_winning_patterns: [{ pattern_name: 'Price Anchor', why_it_performs: 'Specificity builds click intent.', how_to_apply: 'Lead headline with exact entry price.' }],
        creative_gaps_to_beat: [{ weakness_spotted: 'Generic stock visuals', better_move: 'Use real technician driveway photos.' }],
        ready_to_launch_templates: [{
          template_name: 'Driveway Price Anchor',
          based_on_angle: 'Price Anchor',
          format: 'Local Offer Card',
          designer_or_shoot_brief: 'Photo of wrapped van with bold corner price badge.',
          hook_0_to_3s: '[CITY] AC Check - $49',
          primary_ad_copy: 'Keep [BRAND] cooling your home before peak summer heat hits [CITY]. Book your 21-point inspection today.',
          headline: '$49 [CITY] AC Tune-Up',
          cta_button: 'Book Now',
          testing_hypothesis: 'Lift CTR over generic stock offer cards.',
        }],
        seven_day_testing_sprint: ['Day 1-2: Shoot real tech photos', 'Day 3-4: Launch 3 hooks', 'Day 5-7: Cut bottom 2 by CPL'],
      },
      usage: { promptTokenCount: 600, candidatesTokenCount: 350 },
    };
  };

  const cfg = {
    llmProvider: 'openai',
    openaiApiKey: 'o-key',
    openaiAuditorModel: 'gpt-5.6-sol',
    openaiStrategistModel: 'gpt-5.5',
    openaiFallbackModel: 'gpt-5.4',
    apifyToken: '',
    scraperApiUrl: 'https://api.apify.com/v2/acts/curious_coder~facebook-ads-library-scraper/run-sync-get-dataset-items',
  };

  const router = createAdAnalyzerRouter({
    getSupabaseClient: () => mockSupabase,
    getConfig: () => cfg,
    processRun: (params) =>
      processAnalysisRun(params, {
        supabase: mockSupabase,
        cfg,
        fetchImpl: async (url) => {
          if (String(url).includes('apify.com')) apifyCalled = true;
          throw new Error('Offline test fetch mock');
        },
        lookupImpl: PUBLIC_DNS,
        callLlmJson: mockLlm,
      }),
  });

  const app = express();
  app.use(express.json());
  app.get(['/ad-intel', '/ad-intel.html'], requireAdminAuth, (_req, res) => {
    res.sendFile(path.join(process.cwd(), 'public', 'ad-intel.html'));
  });
  app.use('/api', requireAdminAuth, router);

  const server = await new Promise((resolve) => {
    const s = app.listen(0, () => resolve(s));
  });

  try {
    const { port } = server.address();
    const baseUrl = `http://127.0.0.1:${port}`;
    const adminKey = process.env.ADMIN_PASSWORD || 'test-admin-key';
    process.env.ADMIN_PASSWORD = adminKey;

    const unauth = await fetch(`${baseUrl}/api/ad-analyzer-run`, { method: 'POST' });
    assert.equal(unauth.status, 401);

    const runRes = await fetch(`${baseUrl}/api/ad-analyzer-run`, {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', 'x-admin-key': adminKey },
      body: JSON.stringify({
        query_brand: 'Winner Test',
        niche: 'hvac',
        target_geo: 'Dallas, TX',
        agency_id: 'partner-1',
        wait_for_completion: true,
        raw_ads: [
          { ad_archive_id: 'h1', advertiser_name: 'Noise', headline: 'We are hiring', primary_text: 'Apply today for our tech job opening in Dallas.', media_url: 'https://cdn.example.com/1.png', days_active: 30 },
          { ad_archive_id: 'hol1', advertiser_name: 'Noise', headline: 'Happy Holidays', primary_text: 'Happy Thanksgiving and Merry Christmas from our local staff.', media_url: 'https://cdn.example.com/2.png', days_active: 30 },
          { ad_archive_id: 'dup1', advertiser_name: 'Winner HVAC', headline: '$49 AC Check', primary_text: 'Fast Dallas AC tune-up with transparent upfront pricing and same-day slots.', media_url: 'https://cdn.example.com/3.png', days_active: 42 },
          { ad_archive_id: 'dup2', advertiser_name: 'Winner HVAC', headline: '$49 AC Check', primary_text: 'Fast Dallas AC tune-up with transparent upfront pricing and same-day slots.', media_url: 'https://cdn.example.com/3.png', days_active: 15 },
          { ad_archive_id: 'ok1', advertiser_name: 'Second HVAC', headline: 'Free Roof & AC Check', primary_text: 'Schedule your complimentary seasonal system inspection this week only.', media_url: 'https://cdn.example.com/4.png', days_active: 20 },
        ],
      }),
    });
    assert.equal(runRes.status, 200);
    const body = await runRes.json();
    assert.equal(apifyCalled, false);
    assert.equal(body.status, 'completed');
    assert.equal(body.run.total_ads_selected, 2);
    assert.equal(body.run.analyzed_count, 2);
    assert.ok(body.run.implementation_playbook?.ready_to_launch_templates?.length === 1);

    const detail = await (await fetch(`${baseUrl}/api/ad-analyzer-runs/${body.run_id}`, {
      headers: { 'x-admin-key': adminKey },
    })).json();
    assert.equal(detail.ads[0].overall_rating, 91);
    assert.equal(detail.ads[0].variation_count, 2);
    assert.equal(detail.ads[1].overall_rating, 74);

    const uiHtml = await (await fetch(`${baseUrl}/ad-intel?key=${encodeURIComponent(adminKey)}`)).text();
    for (const reqText of [
      'Qualified Ads',
      'Avg Rating /100',
      'Elite Winners (85+)',
      'Elite Winners Only (85+)',
      'Replay Live Sort',
      'Agency Implementation Playbook',
      'Why It Works',
      'How to Implement',
      'Ready-to-Launch Templates',
      '7-Day Testing Sprint',
    ]) {
      assert.ok(uiHtml.includes(reqText), `UI missing: ${reqText}`);
    }
    const lowerUi = uiHtml.toLowerCase();
    for (const banned of ['speed-to-lead', 'voicemail leak', 'after-hours leak', 'ai receptionist', 'hvac_ads', 'plumbing_ads', 'roofing_ads', 'battlecard']) {
      assert.equal(lowerUi.includes(banned), false, `Found banned phrase in UI: ${banned}`);
    }
  } finally {
    await new Promise((resolve) => server.close(resolve));
  }
});
