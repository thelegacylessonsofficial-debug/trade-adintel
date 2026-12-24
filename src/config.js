import dotenv from 'dotenv';
dotenv.config();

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
