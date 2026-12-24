import { Router } from 'express';
import { config } from '../config.js';
import {
  AdAnalyzerConfigError,
  MAX_RAW_ADS_CAP,
  clampInt,
  getAdAnalyzerRuntimeConfig,
  getSupabaseAdminClient,
  hasValidSecret,
  isSafePublicExternalUrl,
  normalizeNiche,
  processAnalysisRun,
} from '../services/adAnalyzerService.js';

export function createAdAnalyzerRouter(overrides = {}) {
  const router = Router();
  const deps = {
    getSupabaseClient: getSupabaseAdminClient,
    getConfig: getAdAnalyzerRuntimeConfig,
    processRun: processAnalysisRun,
    ...overrides,
  };

  // GET /api/ad-analyzer-config (Public browser Realtime config — NEVER returns service_role)
  router.get('/ad-analyzer-config', (_req, res) => {
    const cfg = deps.getConfig();
    const anonKey =
      process.env.SUPABASE_ANON_KEY ||
      process.env.AD_ANALYZER_SUPABASE_ANON_KEY ||
      config.supabase?.anonKey ||
      '';
    const isServiceRoleLike =
      !anonKey ||
      anonKey === cfg.supabaseServiceRoleKey ||
      anonKey.startsWith('sb_secret_');

    return res.json({
      supabaseUrl: cfg.supabaseUrl || '',
      supabaseAnonKey: isServiceRoleLike ? '' : anonKey,
      realtimeEnabled: Boolean(cfg.supabaseUrl && anonKey && !isServiceRoleLike),
    });
  });

  // POST /api/ad-analyzer-run
  router.post('/ad-analyzer-run', async (req, res) => {
    try {
      const body = req.body || {};
      const sourceUrl = String(body.source_url || '').trim();
      if (sourceUrl && !isSafePublicExternalUrl(sourceUrl)) {
        return res.status(400).json({ error: 'source_url must be a valid public http(s) URL.' });
      }

      const niche = normalizeNiche(body.niche);
      const requestedMode = String(body.search_mode || '').trim().toLowerCase();
      const rawQueryBrand = String(body.query_brand || '').trim();
      const isMarketMode = requestedMode === 'market' || (!rawQueryBrand && !sourceUrl);
      const tradeTitleMap = {
        hvac: 'Top HVAC Meta Ads (US)',
        plumbing: 'Top Plumbing Meta Ads (US)',
        roofing: 'Top Roofing Meta Ads (US)',
        multi_trade: 'Top Home Service Meta Ads (US)',
      };
      const queryBrand = rawQueryBrand || (isMarketMode ? tradeTitleMap[niche] : 'Meta Ad Library Scan');

      const rawAds = body.raw_ads;
      if (rawAds !== undefined && rawAds !== null && !Array.isArray(rawAds)) {
        return res.status(400).json({ error: 'raw_ads must be an array when provided.' });
      }

      const cfg = deps.getConfig();
      if (!hasValidSecret(cfg.openaiApiKey) && !hasValidSecret(cfg.geminiApiKey)) {
        return res.status(503).json({
          error: 'Neither OPENAI_API_KEY nor GEMINI_API_KEY is configured in .env.',
        });
      }
      if (!Array.isArray(rawAds) && /api\.apify\.com/i.test(cfg.scraperApiUrl) && !cfg.apifyToken) {
        return res.status(503).json({ error: 'APIFY_API_TOKEN is missing in .env and no raw_ads[] payload was provided.' });
      }

      const targetGeo = String(body.target_geo || 'US Local Market').trim().slice(0, 120) || 'US Local Market';
      const maxRawAds = clampInt(
        body.max_raw_ads,
        isMarketMode ? 30 : 10,
        MAX_RAW_ADS_CAP,
        isMarketMode ? 36 : 40
      );
      const topK = clampInt(body.top_k, 1, 25, 12);
      const agencyId = body.agency_id || null;

      const supabase = deps.getSupabaseClient();
      const { data: run, error } = await supabase
        .from('analysis_runs')
        .insert({
          agency_id: agencyId,
          query_brand: queryBrand.slice(0, 160),
          source_url: sourceUrl || null,
          niche,
          target_geo: targetGeo,
          status: Array.isArray(rawAds) ? 'filtering' : 'scraping',
        })
        .select('*')
        .single();

      if (error) throw error;

      const runPromise = deps.processRun({
        runId: run.id,
        query_brand: run.query_brand,
        source_url: sourceUrl,
        niche,
        target_geo: targetGeo,
        max_raw_ads: maxRawAds,
        top_k: topK,
        agency_id: agencyId,
        search_mode: isMarketMode ? 'market' : 'brand',
        raw_ads: Array.isArray(rawAds) ? rawAds : null,
      });

      if (body.wait_for_completion === true) {
        await runPromise;
        const { data: completedRun } = await supabase
          .from('analysis_runs')
          .select('*')
          .eq('id', run.id)
          .single();
        return res.status(200).json({ run_id: run.id, status: completedRun?.status || run.status, run: completedRun });
      }

      return res.status(202).json({ run_id: run.id, status: run.status });
    } catch (err) {
      const code = err instanceof AdAnalyzerConfigError ? err.statusCode : 500;
      return res.status(code).json({ error: String(err.message || err) });
    }
  });

  // GET /api/ad-analyzer-runs (Recent scans)
  router.get('/ad-analyzer-runs', async (_req, res) => {
    try {
      const supabase = deps.getSupabaseClient();
      const { data, error } = await supabase
        .from('analysis_runs')
        .select(
          'id, query_brand, niche, target_geo, status, is_demo_replay, raw_ads_scraped, total_ads_selected, analyzed_count, total_cost_usd, error_message, started_at, completed_at'
        )
        .order('started_at', { ascending: false })
        .limit(15);

      if (error) return res.status(500).json({ error: error.message });
      return res.json(data || []);
    } catch (err) {
      const code = err instanceof AdAnalyzerConfigError ? err.statusCode : 500;
      return res.status(code).json({ error: String(err.message || err) });
    }
  });

  // GET /api/ad-analyzer-runs/:id (Single run + all ads sorted by overall_rating DESC, days_active DESC)
  router.get('/ad-analyzer-runs/:id', async (req, res) => {
    try {
      const supabase = deps.getSupabaseClient();
      const { id } = req.params;
      const [{ data: run, error: runErr }, { data: ads, error: adsErr }] = await Promise.all([
        supabase.from('analysis_runs').select('*').eq('id', id).single(),
        supabase
          .from('ads')
          .select('*')
          .eq('run_id', id)
          .order('overall_rating', { ascending: false, nullsFirst: false })
          .order('days_active', { ascending: false }),
      ]);

      if (runErr) return res.status(404).json({ error: runErr.message });
      if (adsErr) return res.status(500).json({ error: adsErr.message });
      return res.json({ run, ads: ads || [] });
    } catch (err) {
      const code = err instanceof AdAnalyzerConfigError ? err.statusCode : 500;
      return res.status(code).json({ error: String(err.message || err) });
    }
  });

  return router;
}

export default createAdAnalyzerRouter();
