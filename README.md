# لوحة بوت تويتش

## 1) تطبيق تويتش (مرة وحدة)
من https://dev.twitch.tv/console → Register Your Application:
- OAuth Redirect URL: `https://عنوان-موقعك/auth/callback`
- Category: Chat Bot — Client Type: Confidential
- خذ الـ Client ID وولّد Client Secret.

## 2) المتغيرات (Environment Variables)
- TWITCH_CLIENT_ID
- TWITCH_CLIENT_SECRET
- BASE_URL = https://عنوان-موقعك (بدون / في الآخر)
- SECRET_KEY = نص عشوائي طويل (32+ حرف) — يشفّر التوكنات، لا تغيّره بعد التشغيل
- DATA_DIR = /data (على Railway أضف Volume مربوط على /data عشان ما تضيع البيانات)

## 3) التشغيل
npm install
npm start
