# CAPTCHA Spam Test Suite

Bo test nhanh cho anti-spam/reCAPTCHA, gom ca backend API va browser behavior.

## Setup

```bash
cd testcaptcha
npm install
cp .env.example .env
```

Cap nhat `.env` theo endpoint that.

Mac dinh script dang test dung endpoint ma `recaptcha-v3.helper` su dung trong login:

- `POST /api/auth/resolve-phone`
- Payload: `{ "phone": "...", "recaptchaToken": "..." }`

Neu muon test API khac, doi:

- `API_MODE=custom`
- `API_ENDPOINT=<your-endpoint>`

## Run

```bash
npm run test:spam
```

Chi browser click spam:

```bash
npm run test:browser
```

Chay tat ca:

```bash
npm run test:all
```

UI 1-click (xem log realtime):

```bash
npm run ui
```

Mo: `http://localhost:8787`

### Nhap tay token / endpoint (khong dung .env)

UI co o nhap:

- `API Endpoint`: endpoint muon test (vd `http://localhost:3000/api/auth/resolve-phone`)
- `API Mode`: `resolve-phone` (payload `{ phone, recaptchaToken }`) hoac `custom`
- `Phone`
- `Replay Count`
- `Real reCAPTCHA token`: dan token that de test replay (1 token dung lai nhieu lan)

**Luu y**: UI server mac dinh chi bind `127.0.0.1`. Neu muon publish ra ngoai, can co auth/network control de tranh bi loi dung.

## Cac case co san

- No token: goi API khong co `recaptchaToken`.
- Empty token: `recaptchaToken=""`.
- Malformed token: token gia.
- Null/whitespace token.
- Missing/invalid phone format.
- Replay token: dung lai cung 1 token nhieu lan (neu co `VALID_RECAPTCHA_TOKEN`).
- HTTP method abuse (`GET/PUT/PATCH/DELETE`).
- Header abuse (bot UA, fake forwarded IP, content-type sai).
- Payload fuzz (oversize token, wrong JSON types, extra fields).
- Burst single phone: ban request lien tuc 1 so.
- High concurrency: request dong thoi.
- Rotate phone spam: thay doi so de check rate-limit theo IP.
- Slow spam window (request cach quang ngan de test sliding-window rate limit).
- Browser rapid click: spam click nut gui SMS.

## Luu y an toan

Bo test nay dung de danh gia kha nang chong spam/phong thu cua he thong.
Khong bao gom va khong ho tro ky thuat vuot captcha de tan cong spam.

## Expected (neu backend an toan)

- Case no/empty/malformed token -> `4xx`.
- Replay token -> bi chan (thuong `4xx`).
- Burst/concurrency -> gap `429` hoac bi block theo policy.
- Browser rapid click -> challenge tang, hoac backend chan request bat thuong.
