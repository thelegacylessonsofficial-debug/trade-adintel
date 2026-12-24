import express from 'express';
import cors from 'cors';
import path from 'path';
import fs from 'fs';
import { config } from './config.js';
import { requireAdminAuth } from './middleware/auth.js';
import adAnalyzerRouter from './routes/adAnalyzer.js';

const app = express();

app.use(
  cors({
    origin: '*',
    methods: ['GET', 'POST', 'OPTIONS'],
    allowedHeaders: ['Content-Type', 'Authorization', 'x-admin-key', 'x-api-key'],
  })
);
app.use(express.json({ limit: '10mb' }));
app.use(express.urlencoded({ extended: true }));

app.get('/health', (_req, res) => {
  res.json({
    status: 'ok',
    service: 'suregreet-ad-intel',
    uptime: process.uptime(),
    time: new Date().toISOString(),
  });
});

app.get('/', (req, res) => {
  const key = req.query?.key ? `?key=${encodeURIComponent(String(req.query.key))}` : '';
  return res.redirect(`/ad-intel${key}`);
});

const adIntelHtmlPath = path.join(process.cwd(), 'public', 'ad-intel.html');
const sendAdIntelPage = (_req, res) => {
  if (fs.existsSync(adIntelHtmlPath)) {
    return res.sendFile(adIntelHtmlPath);
  }
  return res.status(404).send('ad-intel.html not found');
};

app.get(['/ad-intel', '/ad-intel.html'], requireAdminAuth, sendAdIntelPage);
app.use('/api', requireAdminAuth, adAnalyzerRouter);

const PORT = config.port;
app.listen(PORT, () => {
  console.log(`\n======================================================`);
  console.log(`SureGreet AdIntel standalone server running on port ${PORT}`);
  console.log(`URL: http://localhost:${PORT}/ad-intel`);
  console.log(`======================================================\n`);
});
