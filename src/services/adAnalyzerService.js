import dns from 'node:dns/promises';
import { createClient } from '@supabase/supabase-js';
import { config } from '../config.js';
import { assertSafePublicHttpUrlDns, isSafePublicHttpUrl } from '../utils/ssrf.js';

export const ALLOWED_NICHES = new Set(['hvac', 'plumbing', 'roofing', 'multi_trade']);

export const MARKET_DISCOVERY_KEYWORDS = {
  hvac: ['AC repair', 'AC tune up', 'HVAC replacement'],
  plumbing: ['emergency plumber', 'drain cleaning', 'water heater'],
  roofing: ['roof replacement', 'roof inspection', 'storm damage roof'],
  multi_trade: ['AC repair', 'emergency plumber', 'roof replacement'],
};

export const ALLOWED_TIERS = new Set([
  'ELITE_WINNER',
  'STRONG_PERFORMER',
  'AVERAGE_FIXABLE',
  'WEAK_SKIP',
]);

export const DEFAULT_APIFY_ACTOR_URL =
  'https://api.apify.com/v2/acts/curious_coder~facebook-ads-library-scraper/run-sync-get-dataset-items';

export const MAX_INLINE_IMAGE_BYTES = 1_500_000;
export const MEDIA_FETCH_TIMEOUT_MS = 5000;
export const MAX_RAW_ADS_CAP = 50;

const HIRING_PATTERNS = [
  'now hiring',
  "we're hiring",
  'we\u2019re hiring',
  'we are hiring',
  'join our team',
  'apply today',
  'apply now',
  'careers',
  'technicians wanted',
  'sign-on bonus',
  'job opening',
];

const FLUFF_PATTERNS = [
  'happy holidays',
  'merry christmas',
  'happy thanksgiving',
  'happy new year',
  'proud sponsor',
  'closed for',
];

const OFFER_CUE_REGEX =
  /(\$|%|\bfree\b|same-day|same day|0%|financing|warranty|inspection|tune-up|tune up|estimate|\boff\b)/i;

const CONVERSION_CTA_REGEX =
  /^(book now|get quote|learn more|sign up|call now|get offer)$/i;

export const AUDITOR_SYSTEM_PROMPT = [
  'You are a Senior Paid-Media Creative Strategist analyzing top-performing US home-service ads (HVAC, Plumbing, Roofing) for a marketing agency.',
  '',
  'Your job is to dissect WHY this ad is working, rate it objectively like an experienced media buyer, and show the agency exactly how to adapt its winning mechanics for their own clients. Never inject unrelated operational, voicemail, or receptionist pitches. Stay 100% focused on creative strategy, hook psychology, visual execution, offer framing, and ad implementation.',
  '',
  'RATING RUBRIC (0.0 to 10.0, one decimal):',
  '- hook_power: How strongly the first line or visual frame stops a homeowner mid-scroll.',
  '- visual_execution: Clarity, authenticity (real local proof vs generic stock), mobile readability, and focal hierarchy.',
  '- offer_clarity: Specificity, perceived value, urgency, and risk reversal of the offer.',
  '- copy_persuasion: Proof points, emotional triggers, objection handling, and flow toward the CTA.',
  '- replicability: How fast an agency creative team can adapt and launch a version of this concept for another local client.',
  '',
  'OVERALL RATING (0 to 100):',
  'Weighted agency performance rating combining proven longevity, hook power, visual execution, offer clarity, and copy persuasion:',
  '- 85-100 = ELITE_WINNER',
  '- 70-84 = STRONG_PERFORMER',
  '- 55-69 = AVERAGE_FIXABLE',
  '- Below 55 = WEAK_SKIP',
  '',
  'ALLOWED ENUMS:',
  '- niche: hvac | plumbing | roofing | multi_trade',
  '- tier_label: ELITE_WINNER | STRONG_PERFORMER | AVERAGE_FIXABLE | WEAK_SKIP',
  '- category_bucket: Tripwire Offer | Emergency Pain | Financing & Replacement | Local Trust & Proof | Diagnostic & Inspection',
  '- creative_format: Real Tech / Job-Site Video | Owner Talking Head | Before / After Proof | High-Contrast Offer Card | Review / Social Proof Graphic | Carousel / Multi-Panel | Generic Stock / Template',
  '- primary_angle: Price Anchor | Fear of Costly Breakdown | Seasonal Weather Trigger | Monthly Payment Relief | Local Reputation Proof | Fast Same-Day Relief | Free Inspection Entry',
  '',
  'Return strictly valid JSON:',
  '{',
  '  "niche": "hvac",',
  '  "overall_rating": 88,',
  '  "tier_label": "ELITE_WINNER",',
  '  "category_bucket": "Tripwire Offer",',
  '  "creative_format": "High-Contrast Offer Card",',
  '  "primary_angle": "Price Anchor",',
  '  "confidence_pct": 94,',
  '  "scores": {',
  '    "hook_power": 8.6,',
  '    "visual_execution": 8.2,',
  '    "offer_clarity": 9.1,',
  '    "copy_persuasion": 8.4,',
  '    "replicability": 9.0',
  '  },',
  '  "why_it_works": {',
  '    "hook_formula": "Exact opening hook + psychological mechanism behind it",',
  '    "visual_breakdown": "What the visual does right or wrong on a mobile feed",',
  '    "offer_mechanic": "Exact offer structure and why homeowners click it",',
  '    "copy_structure": "Step-by-step copy flow (e.g., Local Callout -> Pain -> Price Anchor -> Guarantee -> CTA)"',
  '  },',
  '  "how_to_implement": {',
  '    "keep_this": "Exact winning element the agency should keep unchanged",',
  '    "upgrade_this": "One specific weakness the agency can improve to beat this ad",',
  '    "client_adaptation_tip": "Concrete instruction for deploying this for any local HVAC, Plumbing, or Roofing client"',
  '  }',
  '}',
].join('\n');

export const STRATEGIST_SYSTEM_PROMPT = [
  'You are the Creative Director of an elite US performance marketing agency specializing in HVAC, Plumbing, and Roofing paid ads.',
  '',
  "You are given structured ratings of a top competitor's highest-performing active ads. Synthesize them into a practical Implementation Playbook that another marketing agency can immediately hand to their media buyer, copywriter, and designer to improve their own ad performance.",
  '',
  'Stay 100% focused on ad creative, offer positioning, testing roadmap, and implementation. Zero generic marketing buzzwords. Zero unrelated software, voicemail, or call-center pitches.',
  '',
  'Return strictly valid JSON:',
  '{',
  '  "executive_breakdown": "2 crisp sentences explaining what makes this competitor\'s top ads work and which creative lever drives most of their performance.",',
  '  "top_winning_patterns": [',
  '    {',
  '      "pattern_name": "Short label",',
  '      "why_it_performs": "Concrete buyer psychology and ad mechanic",',
  '      "how_to_apply": "Exact way an agency can replicate this across their client accounts"',
  '    }',
  '  ],',
  '  "creative_gaps_to_beat": [',
  '    {',
  '      "weakness_spotted": "Specific creative, visual, or offer gap in these ads",',
  '      "better_move": "How the agency can outperform them in the same auction"',
  '    }',
  '  ],',
  '  "ready_to_launch_templates": [',
  '    {',
  '      "template_name": "Short test concept name",',
  '      "based_on_angle": "Which winning pattern this upgrades",',
  '      "format": "Vertical Tech Video (20-30s) | Split-Screen Static | Local Offer Card",',
  '      "designer_or_shoot_brief": "Exact visual layout or filming instructions with zero guesswork",',
  '      "hook_0_to_3s": "Exact opening line or headline overlay",',
  '      "primary_ad_copy": "Plug-and-play copy with [CITY] and [BRAND] placeholders, under 100 words",',
  '      "headline": "Under 40 characters",',
  '      "cta_button": "Recommended Meta CTA button",',
  '      "testing_hypothesis": "1 sentence on what metric (CTR, thumbstop, CPL) this is built to lift"',
  '    }',
  '  ],',
  '  "seven_day_testing_sprint": [',
  '    "Step 1: Concrete action for Day 1-2",',
  '    "Step 2: Concrete action for Day 3-4",',
  '    "Step 3: Concrete action for Day 5-7"',
  '  ]',
  '}',
].join('\n');

export class AdAnalyzerConfigError extends Error {
  constructor(message) {
    super(message);
    this.name = 'AdAnalyzerConfigError';
    this.statusCode = 503;
  }
}

export function getAdAnalyzerRuntimeConfig() {
  return {
    supabaseUrl:
      process.env.SUPABASE_URL ||
      process.env.AD_ANALYZER_SUPABASE_URL ||
      config.supabase?.url ||
      '',
    supabaseServiceRoleKey:
      process.env.SUPABASE_SERVICE_ROLE_KEY ||
      process.env.AD_ANALYZER_SUPABASE_SERVICE_ROLE_KEY ||
      '',
    llmProvider: String(process.env.LLM_PROVIDER || 'auto').trim().toLowerCase(),
    openaiApiKey: process.env.OPENAI_API_KEY || '',
    openaiAuditorModel: process.env.OPENAI_AUDITOR_MODEL || 'gpt-5.6-sol',
    openaiStrategistModel: process.env.OPENAI_STRATEGIST_MODEL || 'gpt-5.5',
    openaiFallbackModel: process.env.OPENAI_FALLBACK_MODEL || 'gpt-5.4',
    geminiApiKey: process.env.GEMINI_API_KEY || '',
    auditorModel: process.env.GEMINI_AUDITOR_MODEL || 'gemini-3.5-flash-lite',
    strategistModel: process.env.GEMINI_STRATEGIST_MODEL || 'gemini-helium',
    strategistFallbackModel:
      process.env.GEMINI_STRATEGIST_FALLBACK_MODEL || 'gemini-3-flash-preview',
    apifyToken: process.env.APIFY_API_TOKEN || process.env.APIFY_TOKEN || process.env.SCRAPER_API_KEY || '',
    scraperApiUrl: process.env.SCRAPER_API_URL || DEFAULT_APIFY_ACTOR_URL,
  };
}

export function hasValidSecret(value) {
  if (!value || typeof value !== 'string') return false;
  const v = value.trim();
  return Boolean(v && !v.startsWith('paste_') && !v.startsWith('your_'));
}

let cachedClientKey = '';
let cachedClient = null;

export function getSupabaseAdminClient() {
  const cfg = getAdAnalyzerRuntimeConfig();
  if (!cfg.supabaseUrl) {
    throw new AdAnalyzerConfigError('SUPABASE_URL is missing in .env.');
  }
  if (
    !cfg.supabaseServiceRoleKey ||
    cfg.supabaseServiceRoleKey.startsWith('paste_') ||
    cfg.supabaseServiceRoleKey.startsWith('your_')
  ) {
    throw new AdAnalyzerConfigError(
      'SUPABASE_SERVICE_ROLE_KEY is missing in .env. Add the service_role secret key to enable Ad Analyzer database writes.'
    );
  }
  const cacheKey = `${cfg.supabaseUrl}|${cfg.supabaseServiceRoleKey}`;
  if (!cachedClient || cachedClientKey !== cacheKey) {
    cachedClient = createClient(cfg.supabaseUrl, cfg.supabaseServiceRoleKey, {
      auth: { persistSession: false, autoRefreshToken: false },
    });
    cachedClientKey = cacheKey;
  }
  return cachedClient;
}

export function isSafePublicExternalUrl(rawUrl) {
  return isSafePublicHttpUrl(rawUrl);
}

export function clamp(val, min, max, fallback) {
  const n = Number(val);
  if (Number.isNaN(n)) return fallback;
  return Math.min(max, Math.max(min, Number(n.toFixed(1))));
}

export function clampInt(val, min, max, fallback) {
  const n = Number(val);
  if (!Number.isFinite(n)) return fallback;
  return Math.min(max, Math.max(min, Math.round(n)));
}

export function normalizeNiche(niche) {
  const clean = String(niche || 'hvac').trim().toLowerCase();
  return ALLOWED_NICHES.has(clean) ? clean : 'hvac';
}

export function deriveTierLabel(overallRating) {
  const n = Number(overallRating || 0);
  if (n >= 85) return 'ELITE_WINNER';
  if (n >= 70) return 'STRONG_PERFORMER';
  if (n >= 55) return 'AVERAGE_FIXABLE';
  return 'WEAK_SKIP';
}

export function parseDaysActive(ad) {
  if (typeof ad?.days_active === 'number') return Math.max(0, Math.round(ad.days_active));
  const rawDate = ad?.start_date || ad?.startDate || ad?.ad_delivery_start_time || ad?.created_at;
  if (!rawDate) return 1;
  const ts =
    typeof rawDate === 'number'
      ? rawDate < 1e12
        ? rawDate * 1000
        : rawDate
      : Date.parse(rawDate);
  if (Number.isNaN(ts)) return 1;
  return Math.max(1, Math.floor((Date.now() - ts) / 86400000));
}

export function inferCountryCode(targetGeo) {
  const geo = String(targetGeo || '').toUpperCase();
  if (/\b(UK|UNITED KINGDOM|LONDON)\b/.test(geo)) return 'GB';
  if (/\b(CA|CANADA|TORONTO|VANCOUVER)\b/.test(geo)) return 'CA';
  if (/\b(AU|AUSTRALIA|SYDNEY|MELBOURNE)\b/.test(geo)) return 'AU';
  return 'US';
}

export function buildMetaAdLibraryUrl({ query_brand, source_url, target_geo }) {
  const candidate = String(source_url || '').trim();
  if (candidate) {
    if (!isSafePublicExternalUrl(candidate)) {
      throw new Error('Invalid or unsafe source_url rejected by SSRF guard.');
    }
    if (/facebook\.com\/ads\/library/i.test(candidate)) {
      return candidate;
    }
  }
  const country = inferCountryCode(target_geo);
  const q = encodeURIComponent(String(query_brand || '').trim());
  return `https://www.facebook.com/ads/library/?active_status=active&ad_type=all&country=${country}&q=${q}&search_type=keyword_unordered&media_type=all`;
}

export function buildMarketDiscoveryUrls({ niche, target_geo }) {
  const cleanNiche = normalizeNiche(niche);
  const keywords = MARKET_DISCOVERY_KEYWORDS[cleanNiche] || MARKET_DISCOVERY_KEYWORDS.hvac;
  const country = inferCountryCode(target_geo);
  return keywords.map((kw) => ({
    url: `https://www.facebook.com/ads/library/?active_status=active&ad_type=all&country=${country}&q=${encodeURIComponent(kw)}&search_type=keyword_unordered&media_type=all`,
  }));
}

/**
 * Formats input for curious_coder~facebook-ads-library-scraper (`urls` array, hard cap <= 50 raw ads),
 * supporting both targeted advertiser lookups and market-wide winning-ad discovery.
 */
export function buildScraperRequest(
  { query_brand, source_url, target_geo, max_raw_ads, niche = 'hvac', search_mode = 'brand' },
  cfg = getAdAnalyzerRuntimeConfig()
) {
  const cappedCount = clampInt(max_raw_ads, 1, MAX_RAW_ADS_CAP, 40);
  const scraperUrl = String(cfg.scraperApiUrl || DEFAULT_APIFY_ACTOR_URL).trim();

  if (!isSafePublicExternalUrl(scraperUrl)) {
    throw new AdAnalyzerConfigError('SCRAPER_API_URL failed SSRF validation.');
  }

  const isMarketMode =
    search_mode === 'market' || (!String(source_url || '').trim() && !String(query_brand || '').trim());

  const isApify = /api\.apify\.com/i.test(scraperUrl);
  if (isApify) {
    if (!cfg.apifyToken) {
      throw new AdAnalyzerConfigError('APIFY_API_TOKEN is missing in .env.');
    }
    const apifyCount = clampInt(
      max_raw_ads,
      isMarketMode ? 30 : 10,
      MAX_RAW_ADS_CAP,
      isMarketMode ? 36 : 40
    );
    const urls = isMarketMode
      ? buildMarketDiscoveryUrls({ niche, target_geo })
      : [{ url: buildMetaAdLibraryUrl({ query_brand, source_url, target_geo }) }];
    const limitPerSource = Math.max(10, Math.floor(apifyCount / urls.length));
    const country = inferCountryCode(target_geo);
    return {
      url: scraperUrl,
      headers: {
        'Content-Type': 'application/json',
        Authorization: `Bearer ${cfg.apifyToken}`,
      },
      body: {
        urls,
        count: apifyCount,
        limitPerSource,
        scrapeAdDetails: false,
        'scrapePageAds.activeStatus': 'active',
        'scrapePageAds.sortBy': 'impressions_desc',
        'scrapePageAds.countryCode': country,
      },
      cappedCount: apifyCount,
      isApify: true,
      isMarketMode,
    };
  }

  if (source_url && !isSafePublicExternalUrl(source_url)) {
    throw new Error('Invalid or unsafe source_url rejected by SSRF guard.');
  }

  return {
    url: scraperUrl,
    headers: {
      'Content-Type': 'application/json',
      ...(cfg.apifyToken ? { Authorization: `Bearer ${cfg.apifyToken}` } : {}),
    },
    body: {
      query_brand,
      source_url: source_url || '',
      niche: normalizeNiche(niche),
      search_mode: isMarketMode ? 'market' : 'brand',
      limit: cappedCount,
    },
    cappedCount,
    isApify: false,
    isMarketMode,
  };
}

function isDisqualifiedCopy(text) {
  const lower = String(text || '').toLowerCase();
  if (HIRING_PATTERNS.some((p) => lower.includes(p))) return 'hiring';
  if (FLUFF_PATTERNS.some((p) => lower.includes(p))) return 'fluff';
  return null;
}

export function scoreWinnerCandidate(ad) {
  const textBlob = `${ad.headline || ''} ${ad.primary_text || ''}`;
  const hasOfferCue = OFFER_CUE_REGEX.test(textBlob);
  let score = 0;

  // Scaling Cluster
  if (ad.variation_count >= 2) {
    score += Math.min(45, 25 + (ad.variation_count - 2) * 8);
  }

  // Longevity Sweet Spot
  if (ad.days_active >= 14 && ad.days_active <= 150) {
    score += 30;
  } else if (ad.days_active >= 7 && ad.days_active <= 13) {
    score += 15;
  } else if (ad.days_active > 180 && ad.variation_count === 1 && !hasOfferCue) {
    score -= 25;
  }

  // Direct-Response Offer Cue
  if (hasOfferCue) score += 15;

  // Conversion CTA
  if (CONVERSION_CTA_REGEX.test(String(ad.cta_text || '').trim())) score += 10;

  // Creative Substance
  if (ad.media_type === 'video') score += 10;
  if ((ad.primary_text || '').length > 120 && /\r?\n/.test(ad.primary_text || '')) score += 8;

  return score;
}

/**
 * Two-Gate "Best Ads Only" Qualification Filter:
 * - Gate 1: Drop hiring/recruitment, holiday/community fluff, broken creatives, deduplicate clones
 *           by (headline + '|' + primary_text.slice(0, 80)).toLowerCase() summing variation_count &
 *           keeping longest days_active, and drop unproven micro-tests (days_active < 7 && variation_count === 1;
 *           relaxes to days_active >= 3 if fewer than 10 ads survive).
 * - Gate 2: Rank by Winner Qualification Score and select Top K (default 12).
 */
export function normalizeAndRankAds(
  rawList,
  runId,
  fallbackBrand,
  topK = 12,
  { diversifyPerAdvertiser = false, maxPerAdvertiser = 2 } = {}
) {
  const cappedTopK = clampInt(topK, 1, 25, 12);
  const byCopyKey = new Map();
  const seenArchiveIds = new Set();

  for (let i = 0; i < rawList.length; i += 1) {
    const a = rawList[i] || {};
    if (a.error && !a.snapshot && !a.primary_text && !a.body && !a.headline && !a.title) {
      continue;
    }

    const archiveId = String(a.ad_archive_id || a.adArchiveID || a.ad_id || a.id || `ad_${i}`);
    if (seenArchiveIds.has(archiveId)) continue;
    seenArchiveIds.add(archiveId);

    const primaryText = String(
      a.primary_text ||
        a.body ||
        a.ad_creative_body ||
        a.snapshot?.body?.text ||
        a.snapshot?.cards?.[0]?.body ||
        ''
    )
      .replace(/\{\{.*?\}\}|%%.*?%%/g, '')
      .replace(/[ \t]{2,}/g, ' ')
      .trim();

    const rawHeadlineCandidates = [
      a.headline,
      a.title,
      a.snapshot?.title,
      a.snapshot?.cards?.[0]?.title,
    ];
    const advertiserFallback = String(
      a.advertiser_name || a.page_name || a.pageName || a.snapshot?.page_name || fallbackBrand || 'Active Offer'
    ).trim();
    const cleanHeadline =
      rawHeadlineCandidates
        .map((val) => String(val || '').trim())
        .find((val) => val && !/\{\{.*?\}\}|%%.*?%%/.test(val)) ||
      primaryText.slice(0, 64).trim() ||
      advertiserFallback.slice(0, 64);
    const headline = cleanHeadline;

    // Gate 1.1 & 1.2: Hard disqualify hiring & holiday/community fluff
    if (isDisqualifiedCopy(`${headline}\n${primaryText}`)) continue;

    const rawMediaUrl = String(
      a.media_url ||
        a.image_url ||
        a.thumbnail_url ||
        a.snapshot?.images?.[0]?.resized_image_url ||
        a.snapshot?.images?.[0]?.original_image_url ||
        a.snapshot?.cards?.[0]?.resized_image_url ||
        a.snapshot?.cards?.[0]?.original_image_url ||
        a.snapshot?.cards?.[0]?.video_preview_image_url ||
        a.snapshot?.videos?.[0]?.video_preview_image_url ||
        a.snapshot?.extra_images?.[0]?.resized_image_url ||
        a.snapshot?.extra_images?.[0]?.original_image_url ||
        ''
    ).trim();
    const safeMediaUrl = isSafePublicExternalUrl(rawMediaUrl) ? rawMediaUrl : null;

    // Gate 1.3: Drop empty/broken creatives with NO media_url AND primary text < 40 chars
    if (!safeMediaUrl && primaryText.length < 40) continue;

    const rawLandingUrl = String(
      a.landing_page_url || a.link_url || a.snapshot?.link_url || a.snapshot?.cards?.[0]?.link_url || ''
    ).trim();
    const safeLandingUrl = isSafePublicExternalUrl(rawLandingUrl) ? rawLandingUrl : null;

    const isVideo =
      String(a.media_type || '').toLowerCase().includes('video') ||
      Boolean(
        a.video_url ||
          a.snapshot?.videos?.length ||
          a.snapshot?.cards?.[0]?.video_hd_url ||
          a.snapshot?.cards?.[0]?.video_sd_url ||
          a.snapshot?.cards?.[0]?.video_preview_image_url
      );

    const daysActive = parseDaysActive(a);
    const collationCount = Math.max(1, Number(a.collation_count || 1) || 1);
    const copyKey = `${headline}|${primaryText.slice(0, 80)}`.toLowerCase();

    // Gate 1.4: Collapse exact/near clones into ONE card, summing variation_count and keeping longest days_active
    if (!byCopyKey.has(copyKey)) {
      byCopyKey.set(copyKey, {
        run_id: runId,
        ad_archive_id: archiveId,
        advertiser_name: String(
          a.advertiser_name || a.page_name || a.pageName || a.snapshot?.page_name || fallbackBrand
        ).slice(0, 200),
        primary_text: primaryText.slice(0, 2500),
        headline: headline.slice(0, 300),
        media_url: safeMediaUrl,
        media_type: isVideo ? 'video' : 'image',
        cta_text:
          String(a.cta_text || a.cta || a.snapshot?.cta_text || '').slice(0, 120) || null,
        landing_page_url: safeLandingUrl,
        days_active: daysActive,
        variation_count: collationCount,
        status: 'unsorted',
      });
    } else {
      const existing = byCopyKey.get(copyKey);
      existing.variation_count += collationCount;
      existing.days_active = Math.max(existing.days_active, daysActive);
      if (!existing.media_url && safeMediaUrl) existing.media_url = safeMediaUrl;
      if (!existing.landing_page_url && safeLandingUrl) existing.landing_page_url = safeLandingUrl;
      if (!existing.cta_text && a.cta_text) existing.cta_text = String(a.cta_text).slice(0, 120);
      if (isVideo) existing.media_type = 'video';
    }
  }

  const deduped = Array.from(byCopyKey.values());

  // Gate 1.5: Drop unproven micro-tests (days_active < 7 && variation_count === 1), relax to >= 3 if < 10 survive
  const strictSurvivors = deduped.filter((ad) => ad.variation_count > 1 || ad.days_active >= 7);
  const candidates =
    strictSurvivors.length >= 10
      ? strictSurvivors
      : deduped.filter((ad) => ad.variation_count > 1 || ad.days_active >= 3);

  // Gate 2: Score & select Top K
  const scored = candidates
    .map((ad) => ({
      ...ad,
      _winnerScore: scoreWinnerCandidate(ad),
    }))
    .sort((a, b) => {
      if (b._winnerScore !== a._winnerScore) return b._winnerScore - a._winnerScore;
      if (b.days_active !== a.days_active) return b.days_active - a.days_active;
      return b.variation_count - a.variation_count;
    });

  if (!diversifyPerAdvertiser) {
    return scored.slice(0, cappedTopK).map(({ _winnerScore, ...ad }) => ad);
  }

  const perBrand = new Map();
  const picked = [];
  for (const ad of scored) {
    const brandKey = String(ad.advertiser_name || '').trim().toLowerCase();
    const count = perBrand.get(brandKey) || 0;
    if (count >= maxPerAdvertiser) continue;
    perBrand.set(brandKey, count + 1);
    const { _winnerScore, ...cleanAd } = ad;
    picked.push(cleanAd);
    if (picked.length >= cappedTopK) break;
  }
  return picked;
}

async function readBodyCappedBytes(res, maxBytes = MAX_INLINE_IMAGE_BYTES) {
  const contentLength = Number(res.headers?.get?.('content-length') || 0);
  if (contentLength > maxBytes) return null;

  if (!res.body || typeof res.body.getReader !== 'function') {
    const buf = Buffer.from(await res.arrayBuffer());
    return buf.length > 0 && buf.length <= maxBytes ? buf : null;
  }

  const reader = res.body.getReader();
  const chunks = [];
  let total = 0;
  try {
    while (true) {
      const { value, done } = await reader.read();
      if (done) break;
      if (value) {
        total += value.byteLength;
        if (total > maxBytes) {
          await reader.cancel().catch(() => {});
          return null;
        }
        chunks.push(Buffer.from(value));
      }
    }
  } catch {
    await reader.cancel().catch(() => {});
    return null;
  }
  if (total === 0) return null;
  return Buffer.concat(chunks, total);
}

async function readValidatedImageBuffer(res) {
  const mime = (res.headers?.get?.('content-type') || '').split(';')[0].trim().toLowerCase();
  if (!mime.startsWith('image/')) return null;
  const buf = await readBodyCappedBytes(res, MAX_INLINE_IMAGE_BYTES);
  if (!buf) return null;
  return { inlineData: { mimeType: mime, data: buf.toString('base64') } };
}

export async function fetchInlineImagePart(mediaUrl, fetchImpl = fetch, lookupImpl = dns.lookup) {
  try {
    await assertSafePublicHttpUrlDns(mediaUrl, lookupImpl);
    const res = await fetchImpl(mediaUrl, {
      redirect: 'manual',
      signal: AbortSignal.timeout(MEDIA_FETCH_TIMEOUT_MS),
    });
    if (res.status >= 300 && res.status < 400) {
      const location = res.headers?.get?.('location') || '';
      await assertSafePublicHttpUrlDns(location, lookupImpl);
      const redirectedRes = await fetchImpl(location, {
        redirect: 'error',
        signal: AbortSignal.timeout(MEDIA_FETCH_TIMEOUT_MS),
      });
      if (!redirectedRes.ok) return null;
      return await readValidatedImageBuffer(redirectedRes);
    }
    if (!res.ok) return null;
    return await readValidatedImageBuffer(res);
  } catch {
    return null;
  }
}

export async function callGeminiJson(
  { model, fallbackModel, systemPrompt, parts, temperature = 0.2, timeoutMs = 40000 },
  { fetchImpl = fetch, geminiApiKey = getAdAnalyzerRuntimeConfig().geminiApiKey } = {}
) {
  if (!hasValidSecret(geminiApiKey)) {
    throw new AdAnalyzerConfigError('GEMINI_API_KEY is missing in .env.');
  }

  const modelsToTry = [model, fallbackModel].filter(
    (m, idx, arr) => Boolean(m) && arr.indexOf(m) === idx
  );

  let lastErr = null;
  for (const activeModel of modelsToTry) {
    let res;
    try {
      res = await fetchImpl(
        `https://generativelanguage.googleapis.com/v1beta/models/${activeModel}:generateContent`,
        {
          method: 'POST',
          headers: {
            'x-goog-api-key': geminiApiKey,
            'Content-Type': 'application/json',
          },
          body: JSON.stringify({
            systemInstruction: { parts: [{ text: systemPrompt }] },
            contents: [{ role: 'user', parts }],
            generationConfig: {
              responseMimeType: 'application/json',
              temperature,
            },
          }),
          signal: AbortSignal.timeout(timeoutMs),
        }
      );
    } catch (fetchErr) {
      lastErr = fetchErr instanceof Error ? fetchErr : new Error(String(fetchErr));
      if (activeModel !== modelsToTry[modelsToTry.length - 1]) {
        continue;
      }
      throw lastErr;
    }

    if (res.ok) {
      const data = await res.json();
      const candParts = data.candidates?.[0]?.content?.parts || [];
      const textPart = candParts.find((p) => !p.thought && p.text) || candParts[0];
      const cleanText = String(textPart?.text || '{}')
        .replace(/^```json\s*|```$/g, '')
        .trim();

      return {
        parsed: JSON.parse(cleanText),
        usage: data.usageMetadata || {},
        modelUsed: activeModel,
        provider: 'gemini',
      };
    }

    const errBody = await res.text();
    lastErr = new Error(`Gemini (${activeModel}) HTTP ${res.status}: ${errBody.slice(0, 220)}`);
    if (![404, 429, 503].includes(res.status)) {
      throw lastErr;
    }
  }

  throw lastErr || new Error('Gemini call failed.');
}

function toOpenAiContentParts(parts = []) {
  return parts
    .map((p) => {
      if (p?.inlineData?.data && p?.inlineData?.mimeType) {
        return {
          type: 'image_url',
          image_url: {
            url: `data:${p.inlineData.mimeType};base64,${p.inlineData.data}`,
          },
        };
      }
      if (p?.text) {
        return { type: 'text', text: String(p.text) };
      }
      return null;
    })
    .filter(Boolean);
}

export async function callOpenAiJson(
  { model, fallbackModel, systemPrompt, parts, temperature = 0.2, timeoutMs = 45000 },
  { fetchImpl = fetch, openaiApiKey = getAdAnalyzerRuntimeConfig().openaiApiKey } = {}
) {
  if (!hasValidSecret(openaiApiKey)) {
    throw new AdAnalyzerConfigError('OPENAI_API_KEY is missing in .env.');
  }

  const modelsToTry = [model, fallbackModel].filter(
    (m, idx, arr) => Boolean(m) && arr.indexOf(m) === idx
  );
  const contentParts = toOpenAiContentParts(parts);

  let lastErr = null;
  for (const activeModel of modelsToTry) {
    const supportsCustomTemperature = !/^(gpt-5|o[1-9])/i.test(activeModel);
    const requestBody = {
      model: activeModel,
      messages: [
        { role: 'system', content: systemPrompt },
        {
          role: 'user',
          content:
            contentParts.length === 1 && contentParts[0].type === 'text'
              ? contentParts[0].text
              : contentParts,
        },
      ],
      response_format: { type: 'json_object' },
      ...(supportsCustomTemperature ? { temperature } : {}),
    };

    let res;
    try {
      res = await fetchImpl('https://api.openai.com/v1/chat/completions', {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${openaiApiKey}`,
          'Content-Type': 'application/json',
        },
        body: JSON.stringify(requestBody),
        signal: AbortSignal.timeout(timeoutMs),
      });
    } catch (fetchErr) {
      lastErr = fetchErr instanceof Error ? fetchErr : new Error(String(fetchErr));
      if (activeModel !== modelsToTry[modelsToTry.length - 1]) {
        continue;
      }
      throw lastErr;
    }

    if (res.ok) {
      const data = await res.json();
      const rawText = String(data.choices?.[0]?.message?.content || '{}')
        .replace(/^```json\s*|```$/g, '')
        .trim();
      const usage = data.usage || {};
      return {
        parsed: JSON.parse(rawText),
        usage: {
          promptTokenCount: Number(usage.prompt_tokens || 0),
          candidatesTokenCount: Number(usage.completion_tokens || 0),
          thoughtsTokenCount: 0,
        },
        modelUsed: activeModel,
        provider: 'openai',
      };
    }

    const errBody = await res.text();
    lastErr = new Error(`OpenAI (${activeModel}) HTTP ${res.status}: ${errBody.slice(0, 220)}`);
    if (![404, 429, 503].includes(res.status)) {
      throw lastErr;
    }
  }

  throw lastErr || new Error('OpenAI call failed.');
}

export async function callLlmJson(
  { role = 'auditor', systemPrompt, parts, temperature = 0.2, timeoutMs = 45000 },
  { fetchImpl = fetch, cfg = getAdAnalyzerRuntimeConfig() } = {}
) {
  const provider = String(cfg.llmProvider || 'auto').toLowerCase();
  const canOpenAi = hasValidSecret(cfg.openaiApiKey);
  const canGemini = hasValidSecret(cfg.geminiApiKey);

  const tryOpenAiFirst = provider === 'openai' || (provider !== 'gemini' && canOpenAi);
  if (tryOpenAiFirst && canOpenAi) {
    try {
      return await callOpenAiJson(
        {
          model: role === 'strategist' ? cfg.openaiStrategistModel : cfg.openaiAuditorModel,
          fallbackModel: cfg.openaiFallbackModel || 'gpt-5.4',
          systemPrompt,
          parts,
          temperature,
          timeoutMs,
        },
        { fetchImpl, openaiApiKey: cfg.openaiApiKey }
      );
    } catch (openAiErr) {
      if (canGemini) {
        return await callGeminiJson(
          {
            model: role === 'strategist' ? cfg.strategistModel : cfg.auditorModel,
            fallbackModel: cfg.strategistFallbackModel,
            systemPrompt,
            parts,
            temperature,
            timeoutMs,
          },
          { fetchImpl, geminiApiKey: cfg.geminiApiKey }
        );
      }
      throw openAiErr;
    }
  }

  if (canGemini) {
    return await callGeminiJson(
      {
        model: role === 'strategist' ? cfg.strategistModel : cfg.auditorModel,
        fallbackModel: cfg.strategistFallbackModel,
        systemPrompt,
        parts,
        temperature,
        timeoutMs,
      },
      { fetchImpl, geminiApiKey: cfg.geminiApiKey }
    );
  }

  throw new AdAnalyzerConfigError('Neither OPENAI_API_KEY nor GEMINI_API_KEY is configured in .env.');
}

export async function auditSingleAd(ad, defaultNiche, deps = {}) {
  const supabase = deps.supabase || getSupabaseAdminClient();
  const cfg = deps.cfg || getAdAnalyzerRuntimeConfig();
  const fetchImpl = deps.fetchImpl || fetch;
  const lookupImpl = deps.lookupImpl || dns.lookup;
  const llmCaller = deps.callLlmJson || deps.callGeminiJson || callLlmJson;
  const startedAt = Date.now();

  try {
    const imagePart = await fetchInlineImagePart(ad.media_url, fetchImpl, lookupImpl);

    const parts = [];
    if (imagePart) parts.push(imagePart);
    parts.push({
      text: [
        `Advertiser: ${ad.advertiser_name}`,
        `Default Niche Hint: ${defaultNiche}`,
        `Days Active: ${ad.days_active} | Active Variations: ${ad.variation_count || 1}`,
        `Media Type: ${ad.media_type}`,
        `Primary Text: ${ad.primary_text || 'None'}`,
        `Headline: ${ad.headline || 'None'}`,
        `CTA Button: ${ad.cta_text || 'None'}`,
        `Landing Page URL: ${ad.landing_page_url || 'None'}`,
      ].join('\n'),
    });

    const { parsed, usage } = await llmCaller(
      {
        role: 'auditor',
        model: cfg.auditorModel,
        fallbackModel: cfg.strategistFallbackModel,
        systemPrompt: AUDITOR_SYSTEM_PROMPT,
        parts,
        temperature: 0.2,
        timeoutMs: 35000,
      },
      { fetchImpl, cfg, geminiApiKey: cfg.geminiApiKey, openaiApiKey: cfg.openaiApiKey }
    );

    const scores = parsed.scores || {};
    const hookPower = clamp(scores.hook_power, 0, 10, 5.0);
    const visualExecution = clamp(scores.visual_execution, 0, 10, 5.0);
    const offerClarity = clamp(scores.offer_clarity, 0, 10, 5.0);
    const copyPersuasion = clamp(scores.copy_persuasion, 0, 10, 5.0);
    const replicability = clamp(scores.replicability, 0, 10, 5.0);

    const computedFallbackRating = Math.round(
      ((hookPower + visualExecution + offerClarity + copyPersuasion) / 4) * 10
    );
    const overallRating = clampInt(parsed.overall_rating, 0, 100, computedFallbackRating);
    const tierLabel = ALLOWED_TIERS.has(parsed.tier_label)
      ? parsed.tier_label
      : deriveTierLabel(overallRating);

    const inTok = Number(usage.promptTokenCount || 0);
    const outTok = Number(usage.candidatesTokenCount || 0) + Number(usage.thoughtsTokenCount || 0);
    const estCost = Number(((inTok * 0.3 + outTok * 2.5) / 1000000).toFixed(5));

    const { error } = await supabase
      .from('ads')
      .update({
        status: 'analyzed',
        niche: normalizeNiche(parsed.niche || defaultNiche),
        overall_rating: overallRating,
        tier_label: tierLabel,
        category_bucket: String(parsed.category_bucket || 'Tripwire Offer').slice(0, 80),
        creative_format: String(parsed.creative_format || 'High-Contrast Offer Card').slice(0, 80),
        primary_angle: String(parsed.primary_angle || 'Price Anchor').slice(0, 80),
        confidence_pct: clampInt(parsed.confidence_pct, 0, 100, 85),
        hook_power_score: hookPower,
        visual_execution_score: visualExecution,
        offer_clarity_score: offerClarity,
        copy_persuasion_score: copyPersuasion,
        replicability_score: replicability,
        why_it_works: parsed.why_it_works || null,
        how_to_implement: parsed.how_to_implement || null,
        latency_ms: Date.now() - startedAt,
        cost_usd: estCost,
        analyzed_at: new Date().toISOString(),
      })
      .eq('id', ad.id);

    if (error) throw error;
    return { id: ad.id, status: 'analyzed', overall_rating: overallRating, cost_usd: estCost };
  } catch (err) {
    await supabase
      .from('ads')
      .update({
        status: 'failed',
        why_it_works: {
          hook_formula: `Audit failed: ${String(err.message || err).slice(0, 180)}`,
        },
      })
      .eq('id', ad.id);
    return { id: ad.id, status: 'failed', error: String(err.message || err) };
  }
}

export async function processAnalysisRun(
  {
    runId,
    query_brand,
    source_url,
    niche,
    target_geo,
    max_raw_ads,
    top_k,
    agency_id,
    raw_ads,
    search_mode = 'brand',
  },
  deps = {}
) {
  const supabase = deps.supabase || getSupabaseAdminClient();
  const cfg = deps.cfg || getAdAnalyzerRuntimeConfig();
  const fetchImpl = deps.fetchImpl || fetch;
  const lookupImpl = deps.lookupImpl || dns.lookup;
  const llmCaller = deps.callLlmJson || deps.callGeminiJson || callLlmJson;
  const isMarketMode = search_mode === 'market';

  try {
    let rawList = Array.isArray(raw_ads) ? raw_ads : null;

    if (!rawList) {
      const scraperReq = buildScraperRequest(
        { query_brand, source_url, target_geo, max_raw_ads, niche, search_mode },
        cfg
      );
      await assertSafePublicHttpUrlDns(scraperReq.url, lookupImpl);
      const scrapeRes = await fetchImpl(scraperReq.url, {
        method: 'POST',
        headers: scraperReq.headers,
        body: JSON.stringify(scraperReq.body),
        signal: AbortSignal.timeout(120000),
      });
      if (!scrapeRes.ok) {
        const errSnippet = await scrapeRes.text().catch(() => '');
        throw new Error(`Scraper API failed with HTTP ${scrapeRes.status}: ${errSnippet.slice(0, 180)}`);
      }
      const payload = await scrapeRes.json();
      rawList = Array.isArray(payload)
        ? payload
        : payload.data || payload.items || payload.ads || payload.results || [];
      if (
        rawList.length > 0 &&
        rawList.every((item) => item && item.error && !item.ad_archive_id && !item.adArchiveID && !item.snapshot)
      ) {
        throw new Error(`Scraper error: ${String(rawList[0].error).slice(0, 220)}`);
      }
      rawList = rawList.slice(0, scraperReq.cappedCount);
    }

    const ranked = normalizeAndRankAds(rawList, runId, query_brand, top_k, {
      diversifyPerAdvertiser: isMarketMode,
      maxPerAdvertiser: 2,
    });
    if (ranked.length === 0) {
      throw new Error('Zero ads survived Gate 1 qualification (hiring, fluff, broken, or micro-test filter).');
    }

    await supabase
      .from('analysis_runs')
      .update({
        status: 'analyzing',
        raw_ads_scraped: rawList.length,
        total_ads_selected: ranked.length,
      })
      .eq('id', runId);

    const { data: insertedAds, error: insertErr } = await supabase
      .from('ads')
      .upsert(ranked, { onConflict: 'run_id,ad_archive_id' })
      .select('*');

    if (insertErr) throw insertErr;

    const batchSize = 4;
    for (let i = 0; i < insertedAds.length; i += batchSize) {
      const batch = insertedAds.slice(i, i + batchSize);
      await Promise.all(
        batch.map((ad) =>
          auditSingleAd(ad, niche, { supabase, cfg, fetchImpl, lookupImpl, callLlmJson: llmCaller })
        )
      );
    }

    await supabase
      .from('analysis_runs')
      .update({ status: 'synthesizing' })
      .eq('id', runId);

    const { data: auditedAds } = await supabase
      .from('ads')
      .select('*')
      .eq('run_id', runId)
      .eq('status', 'analyzed')
      .order('overall_rating', { ascending: false })
      .order('days_active', { ascending: false })
      .limit(15);

    if (!auditedAds || auditedAds.length === 0) {
      throw new Error('No ads passed individual creative audit.');
    }

    const compactAds = auditedAds.map((a) => ({
      advertiser_name: a.advertiser_name,
      days_active: a.days_active,
      variation_count: a.variation_count,
      overall_rating: a.overall_rating,
      tier_label: a.tier_label,
      category_bucket: a.category_bucket,
      creative_format: a.creative_format,
      primary_angle: a.primary_angle,
      scores: {
        hook_power: a.hook_power_score,
        visual_execution: a.visual_execution_score,
        offer_clarity: a.offer_clarity_score,
        copy_persuasion: a.copy_persuasion_score,
        replicability: a.replicability_score,
      },
      why_it_works: a.why_it_works,
      how_to_implement: a.how_to_implement,
    }));

    const scopeNote = isMarketMode
      ? `Market-Wide Top Ads across competing US ${niche.toUpperCase()} advertisers. Identify the winning creative patterns, gaps to beat, and build 3 plug-and-play agency templates.`
      : `Top Competitor Ad Analysis: ${query_brand}`;

    const { parsed: implementationPlaybook, usage } = await llmCaller(
      {
        role: 'strategist',
        model: cfg.strategistModel,
        fallbackModel: cfg.strategistFallbackModel,
        systemPrompt: STRATEGIST_SYSTEM_PROMPT,
        parts: [
          {
            text: `${scopeNote}\nNiche: ${niche}\nGeo: ${target_geo}\nRated Top Ads:\n${JSON.stringify(compactAds, null, 2)}`,
          },
        ],
        temperature: 0.3,
        timeoutMs: 60000,
      },
      { fetchImpl, cfg, geminiApiKey: cfg.geminiApiKey, openaiApiKey: cfg.openaiApiKey }
    );

    const stratCost = Number(
      (
        ((Number(usage.promptTokenCount || 0) * 1.25) +
          ((Number(usage.candidatesTokenCount || 0) + Number(usage.thoughtsTokenCount || 0)) * 10.0)) /
        1000000
      ).toFixed(5)
    );
    const totalAuditCost = auditedAds.reduce((acc, a) => acc + Number(a.cost_usd || 0), 0);

    await supabase
      .from('analysis_runs')
      .update({
        status: 'completed',
        implementation_playbook: implementationPlaybook,
        analyzed_count: auditedAds.length,
        total_cost_usd: Number((totalAuditCost + stratCost).toFixed(5)),
        completed_at: new Date().toISOString(),
      })
      .eq('id', runId);

    if (agency_id) {
      const { data: partner } = await supabase
        .from('agency_partners')
        .select('scans_used_this_month')
        .eq('id', agency_id)
        .single();
      if (partner) {
        await supabase
          .from('agency_partners')
          .update({ scans_used_this_month: Number(partner.scans_used_this_month || 0) + 1 })
          .eq('id', agency_id);
      }
    }
    return { status: 'completed', runId, analyzedCount: auditedAds.length };
  } catch (err) {
    await supabase
      .from('analysis_runs')
      .update({
        status: 'failed',
        error_message: String(err.message || err).slice(0, 500),
      })
      .eq('id', runId);
    return { status: 'failed', runId, error: String(err.message || err) };
  }
}
