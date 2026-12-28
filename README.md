# miliswarm-worker (Private POC)

سرور **MiLi-Swarm v1.0** روی Cloudflare Workers با وابستگی صفر (Zero-Dependency)، WebCrypto بومی و هسته Direct-First + Fallback.

## راه‌اندازی سریع روی Cloudflare Workers
1. در `wrangler.toml` مقدار `UUID` اختصاصی خود را تنظیم کنید (و در صورت نیاز `FALLBACK_HOST` مثل `proxyip.domain:443`).
2. دیپلوی با Wrangler:
   ```bash
   npx wrangler deploy
   ```
   یا مستقیماً `src/index.js` و `src/protocol.js` را در Cloudflare Workers بارگذاری کنید.

## اجرای تست محلی
```bash
npm test
```
