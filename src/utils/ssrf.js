import dns from 'node:dns/promises';
import net from 'node:net';

/**
 * Checks whether an IPv4 or IPv6 address (including IPv4-mapped IPv6 like ::ffff:127.0.0.1)
 * belongs to a private, loopback, link-local, multicast, or unspecified range.
 */
export function isBlockedIpAddress(rawIp) {
  if (!rawIp || typeof rawIp !== 'string') return true;
  let ip = rawIp.trim().toLowerCase().replace(/^\[|\]$/g, '');
  const zoneIdx = ip.indexOf('%');
  if (zoneIdx !== -1) ip = ip.slice(0, zoneIdx);

  // Unwrap IPv4-mapped IPv6 (::ffff:a.b.c.d or ::ffff:7f00:1)
  if (ip.startsWith('::ffff:')) {
    const rest = ip.slice(7);
    if (net.isIPv4(rest)) {
      ip = rest;
    } else {
      const hexParts = rest.split(':');
      if (hexParts.length === 2 && hexParts.every((p) => /^[0-9a-f]{1,4}$/.test(p))) {
        const hi = parseInt(hexParts[0], 16);
        const lo = parseInt(hexParts[1], 16);
        ip = `${(hi >> 8) & 255}.${hi & 255}.${(lo >> 8) & 255}.${lo & 255}`;
      } else {
        return true;
      }
    }
  }

  const version = net.isIP(ip);
  if (version === 4) {
    const parts = ip.split('.').map(Number);
    if (parts.length !== 4 || parts.some((n) => Number.isNaN(n) || n < 0 || n > 255)) return true;
    const [a, b] = parts;
    if (a === 0) return true; // 0.0.0.0/8
    if (a === 10) return true; // 10.0.0.0/8
    if (a === 100 && b >= 64 && b <= 127) return true; // 100.64.0.0/10 CGNAT
    if (a === 127) return true; // 127.0.0.0/8
    if (a === 169 && b === 254) return true; // 169.254.0.0/16 link-local / metadata
    if (a === 172 && b >= 16 && b <= 31) return true; // 172.16.0.0/12
    if (a === 192 && b === 168) return true; // 192.168.0.0/16
    if (a >= 224) return true; // multicast & reserved
    return false;
  }

  if (version === 6) {
    if (ip === '::' || ip === '::1') return true;
    if (/^f[cd][0-9a-f]{2}:/i.test(ip) || /^fc00:/i.test(ip) || /^fd[0-9a-f]{0,2}:/i.test(ip)) return true; // fc00::/7
    if (/^fe[89ab][0-9a-f]:/i.test(ip)) return true; // fe80::/10
    if (/^ff[0-9a-f]{2}:/i.test(ip)) return true; // multicast
    return false;
  }

  return true;
}

/**
 * Fast synchronous URL validation (protocol, hostname format, literal IP ranges).
 */
export function isSafePublicHttpUrl(inputUrl) {
  if (!inputUrl || typeof inputUrl !== 'string') return false;
  const candidate = inputUrl.trim();
  if (!/^https?:\/\//i.test(candidate)) return false;
  try {
    const parsed = new URL(candidate);
    if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') return false;
    const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
    if (!host) return false;
    if (
      host === 'localhost' ||
      host.endsWith('.local') ||
      host.endsWith('.internal') ||
      host.endsWith('.localhost')
    ) {
      return false;
    }
    if (net.isIP(host)) {
      return !isBlockedIpAddress(host);
    }
    if (!host.includes('.')) return false;
    return true;
  } catch {
    return false;
  }
}

/**
 * Full DNS-resolved SSRF guard: resolves all A/AAAA records before outbound connection
 * and rejects if any resolved address is private, loopback, link-local, or invalid.
 */
export async function assertSafePublicHttpUrlDns(inputUrl, lookupImpl = dns.lookup) {
  if (!isSafePublicHttpUrl(inputUrl)) {
    throw new Error('URL rejected by SSRF guard (invalid scheme or host).');
  }
  const parsed = new URL(inputUrl.trim());
  const host = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (net.isIP(host)) {
    if (isBlockedIpAddress(host)) {
      throw new Error('URL rejected by SSRF guard (blocked IP literal).');
    }
    return parsed.href;
  }
  let records;
  try {
    records = await lookupImpl(host, { all: true, verbatim: true });
  } catch {
    throw new Error('URL rejected by SSRF guard (DNS resolution failed).');
  }
  if (!Array.isArray(records) || records.length === 0) {
    throw new Error('URL rejected by SSRF guard (no DNS records).');
  }
  for (const rec of records) {
    if (isBlockedIpAddress(rec?.address)) {
      throw new Error(`URL rejected by SSRF guard (resolved private/blocked IP).`);
    }
  }
  return parsed.href;
}

export async function isSafePublicExternalUrlDns(inputUrl, lookupImpl = dns.lookup) {
  try {
    await assertSafePublicHttpUrlDns(inputUrl, lookupImpl);
    return true;
  } catch {
    return false;
  }
}
