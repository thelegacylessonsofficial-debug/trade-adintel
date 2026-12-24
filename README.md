# Trade AdIntel (Standalone)

Standalone Meta Ad Intelligence Analyzer (`https://trade-adintel.onrender.com`) completely separate from the SureGreet outreach/CRM server (`nexflo-automation-server`).

## Local Usage

```bash
npm install
npm start
```

Open: `http://localhost:3001/ad-intel?key=<ADMIN_PASSWORD>`

## Tests

```bash
npm test
```

## Render Deploy (Separate Service)

Connect this repo (`thelegacylessonsofficial-debug/trade-adintel`) as a **new** Render Web Service or Blueprint using `render.yaml`, then fill in the `sync: false` secrets in Render Dashboard → Environment.
