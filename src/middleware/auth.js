import { config } from '../config.js';

/**
 * Access control middleware for Trade AdIntel.
 * Fails closed (503) if ADMIN_PASSWORD is not configured in the environment.
 * Supports HTTP Basic Auth, `?key=<ADMIN_PASSWORD>`, `x-admin-key`, and Bearer token.
 */
export function requireAdminAuth(req, res, next) {
  const fullPath = req.originalUrl || req.url || '';
  const configuredPassword = String(process.env.ADMIN_PASSWORD || config?.admin?.password || '').trim();

  if (!configuredPassword) {
    return res.status(503).json({
      success: false,
      status: 'error',
      code: 'ADMIN_PASSWORD_NOT_CONFIGURED',
      message: 'ADMIN_PASSWORD is not configured in Render/server environment variables.',
    });
  }

  const allowedUsernames = [
    (process.env.ADMIN_USER || config?.admin?.username || 'admin').toLowerCase().trim(),
    'archit',
    'admin',
  ];

  const queryKey = req.query?.key || req.query?.token || req.query?.admin_key;
  const headerKey = req.headers['x-admin-key'] || req.headers['x-api-key'];

  if (queryKey === configuredPassword || headerKey === configuredPassword) {
    return next();
  }

  const authHeader = req.headers['authorization'];
  if (authHeader && authHeader.startsWith('Bearer ')) {
    const token = authHeader.slice(7).trim();
    if (token === configuredPassword) {
      return next();
    }
  }

  if (authHeader && authHeader.startsWith('Basic ')) {
    try {
      const b64 = authHeader.slice(6).trim();
      const decoded = Buffer.from(b64, 'base64').toString('utf-8');
      const colonIdx = decoded.indexOf(':');
      if (colonIdx !== -1) {
        const username = decoded.substring(0, colonIdx).trim().toLowerCase();
        const password = decoded.substring(colonIdx + 1);
        if (allowedUsernames.includes(username) && password === configuredPassword) {
          return next();
        }
      }
    } catch (e) {
      console.warn('[Admin Auth] Basic auth decode error:', e.message);
    }
  }

  res.setHeader('WWW-Authenticate', 'Basic realm="Trade AdIntel", charset="UTF-8"');

  const isDirectBrowserNav =
    req.method === 'GET' &&
    req.accepts('html') &&
    !req.xhr &&
    !req.headers['accept']?.includes('application/json') &&
    !req.headers['content-type']?.includes('application/json');

  if (isDirectBrowserNav) {
    return res.status(401).send(`<!DOCTYPE html>
<html lang="en">
<head>
  <meta charset="UTF-8">
  <title>401 Restricted Access | Trade AdIntel</title>
  <meta name="viewport" content="width=device-width, initial-scale=1.0">
  <script src="https://cdn.tailwindcss.com"></script>
</head>
<body class="bg-gray-950 text-gray-100 min-h-screen flex items-center justify-center p-4">
  <div class="max-w-md w-full bg-gray-900 border border-gray-800 rounded-2xl p-8 shadow-2xl text-center">
    <h1 class="text-xl font-bold tracking-tight text-white mb-2">Restricted Access</h1>
    <p class="text-sm text-gray-400 leading-relaxed mb-6">
      Enter your agency credentials or append your access key to open Trade AdIntel.
    </p>
    <div class="space-y-3">
      <button onclick="location.reload()" class="w-full py-2.5 px-4 bg-emerald-600 hover:bg-emerald-500 text-white font-semibold rounded-xl text-sm transition">
        Sign In
      </button>
      <a href="/health" class="block text-xs text-gray-500 hover:text-gray-400 transition">
        Health Check
      </a>
    </div>
  </div>
</body>
</html>`);
  }

  return res.status(401).json({
    success: false,
    status: 'error',
    code: 'UNAUTHORIZED',
    message: 'Authentication required. Provide Basic Auth, Bearer token, x-admin-key header, or ?key= parameter.',
  });
}
