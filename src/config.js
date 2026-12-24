import fs from 'node:fs';
import path from 'node:path';
import dotenv from 'dotenv';

dotenv.config();

// Support Render Secret Files (/etc/secrets/*) formatted as KEY=VALUE without overriding explicit env vars
const renderSecretsDir = '/etc/secrets';
try {
  if (fs.existsSync(renderSecretsDir)) {
    const entries = fs.readdirSync(renderSecretsDir).sort();
    for (const name of entries) {
      const fullPath = path.join(renderSecretsDir, name);
      if (fs.statSync(fullPath).isFile()) {
        dotenv.config({ path: fullPath, override: false });
      }
    }
  }
} catch {
  // Ignore when secrets directory is unavailable (e.g. local dev)
}

export const config = {
  port: Number(process.env.PORT || 3001),
  supabase: {
    url: process.env.SUPABASE_URL || process.env.AD_ANALYZER_SUPABASE_URL || '',
    anonKey: process.env.SUPABASE_ANON_KEY || process.env.AD_ANALYZER_SUPABASE_ANON_KEY || '',
  },
  admin: {
    username: process.env.ADMIN_USER || 'admin',
    password: process.env.ADMIN_PASSWORD || '',
  },
};
