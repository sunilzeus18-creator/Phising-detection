# Hook Shield — Multi-modal phishing screening desk

Editorial light-theme React + TypeScript UI and FastAPI service for URL, message/EML, image and QR screening. **This is a security research/triage aid, not proof that a URL or message is safe.** Text inference is available when a model artifact has been trained; the bundled model and evaluation data are synthetic. Rule explanations remain separate from ML attribution, and the combined risk score and confidence are not production-calibrated. Results below the suspicious threshold are marked **UNVERIFIED**, not safe.

## Local development

### Prerequisites

- Python 3.12 and Node.js/npm.
- Redis running on `localhost:6379`. Authentication uses Redis for rate limiting and token revocation and fails closed if Redis is unavailable. On Linux, install and start it with `sudo apt install redis-server` and `sudo systemctl enable --now redis-server`. On Windows, install Redis in WSL (Ubuntu) with `sudo apt install redis-server`, then start it with `sudo service redis-server start`.
- SQLite is the local database by default; no separate database setup is required.

### Setup

From the project root, copy `.env.example` to `.env` (`Copy-Item .env.example .env` in PowerShell, or `cp .env.example .env` on Linux). The defaults use SQLite and local Redis. `JWT_SECRET` may be left blank for development (a fresh random secret is generated each backend start); set it to a stable secret if sessions must survive restarts. To generate one, use `python -c "import secrets; print(secrets.token_hex(32))"`.

Create and activate a Python virtual environment in `backend`, then install dependencies:

```powershell
cd backend
python -m venv .venv
.\.venv\Scripts\Activate.ps1
pip install -r requirements.txt
```

On Linux, activate with `. .venv/bin/activate` instead. Install frontend dependencies once:

```bash
cd frontend
npm install
```

### Start locally

Run the backend and frontend in separate terminals, from their respective directories:

```text
python -m uvicorn app.main:app --env-file ../.env --host 0.0.0.0 --port 8000 --reload
```

```text
npm run dev -- --host 0.0.0.0 --port 5173
```

Open http://localhost:5173 on the development machine, or the development server's LAN address on another device. In development, the frontend proxies `/api` requests to the backend at `http://127.0.0.1:8000`, avoiding browser CORS and hostname mismatches. Set `VITE_API_URL` if the backend is hosted elsewhere. API docs are at http://localhost:8000/docs and health at http://localhost:8000/health.

## API

- `POST /api/v1/auth/signup` and `POST /api/v1/auth/login`
- `POST /api/v1/auth/refresh`, `POST /api/v1/auth/logout`, `POST /api/v1/auth/password`, `GET /api/v1/auth/me`
- Protected routes require a bearer access token; the opaque rotating refresh token is only sent as a secure, HttpOnly cookie. Refresh, logout, and password-change requests also require the CSRF header.

- `POST /api/v1/scan/unified` JSON `{ "url": "...", "text": "..." }`
- `POST /api/v1/scan/url` JSON `{ "url": "..." }`
- `POST /api/v1/scan/message` JSON `{ "text": "..." }`
- `POST /api/v1/scan/multimodal` multipart `text`, `url`, and/or `file` (.eml or PNG/JPEG/WebP image; at most 2 MB for EML or 5 MB for images)
- `POST /api/v1/scan/eml` multipart `file` (.eml; max 2 MB)
- `POST /api/v1/scan/logo` multipart `file` (PNG/JPEG/WebP; max 5 MB and 25 megapixels; pHash + QR where dependencies permit)
- `GET /api/v1/scans`, `GET /api/v1/scans/{id}`, `GET /api/v1/scans/{id}/report.pdf`
- `POST /api/v1/feedback` JSON `{ "scan_id": "...", "note": "..." }`
- `GET /api/v1/stats`, `GET /api/v1/model/metrics`
- `GET /api/benchmark/modalities`, `/api/benchmark/counts`, and `/api/benchmark/sample?modality=messages&label=genuine` (authenticated users)
- `POST /api/benchmark/evaluate` JSON `{ "scope": "all_available_modalities" }` (authenticated users; requires a trained text classifier)
- `GET /api/v1/url-analysis/{scan_id}`
- `GET /api/v1/domain/intelligence/{domain}`, `/api/v1/domain/similarity/{domain}`, `/api/v1/domain/brand-match/{domain}`
- `GET /api/v1/threat-intel/{domain}` (reports `not_configured`; no providers are queried)
- `POST /api/v1/ml/predict` JSON `{ "text": "..." }` (authenticated users)
- `GET /api/v1/ml/metrics` (admin)
- `POST /api/v1/ml/generate-dataset`, `/api/v1/ml/train`, and `/api/v1/ml/evaluate` (admin)
- `GET /api/v1/ml/confusion-matrix` (admin; held-out test visualization)
- `GET /api/v1/admin/official-domains`, `PUT` and `DELETE /api/v1/admin/official-domains/{brand_key}` (admin)

## Architecture

```mermaid
flowchart LR
 Browser[React / Vite] --> API[FastAPI]
 API --> URL[Passive URL structure + IDN + brand matching]
 API --> MSG[Message + EML parser]
 API --> IMG[Image pHash + QR]
 MSG --> URL
 IMG --> URL
 URL --> F[Fusion score + explanation]
 MSG --> F
 IMG --> F
 MSG --> ML[Grouped TF-IDF text classifier]
 ML --> F
 Lab[Admin Dataset Lab] --> API
 F --> DB[(SQLite local / PostgreSQL optional)]
 API --> PDF[PDF report]
```

The text model combines word TF-IDF (1–2 grams) and character TF-IDF (2–5 grams) with class-balanced Logistic Regression. The vectorizers fit only on the training partition. `StratifiedGroupKFold` keeps each `template_id` entirely within train, validation, or test. Existing heuristic signals remain separate from ML attribution; fusion uses the stronger of their risk scores rather than adding correlated evidence as duplicate points.

## Cross-modal results and risk interpretation

The unified scan route and `/api/v1/scan/multimodal` accept message text, an explicit URL, and an EML or image file together. Extracted message, email, and QR URLs are passed to the existing passive URL analyzer. Results retain module-attributed evidence and may report a contextual relationship between a mentioned brand and a non-official registered domain; that relationship adds no extra score by itself. URL-only risk is kept separate from the overall message/scan score. QR URLs are parsed but never visited, and UPI details are shown as unverified.

The overall `risk_category` uses configurable score thresholds. Set `PHISHGUARD_RISK_THRESHOLDS` to three ascending integer cutoffs for medium, high, and critical (default `25,50,75`); `PHISHGUARD_URL_RISK_THRESHOLDS` may override them for URL-only results. Scores and thresholds are triage heuristics, not probabilities. The returned `confidence_basis` explicitly states that confidence is uncalibrated, and `recommended_actions` are cautious operational guidance, not a verdict that a result is safe.

## URL authenticity screening

`POST /api/v1/scan/url` and URL submissions through `/api/v1/scan/unified` analyze URL text locally: structure, registered-domain parsing, IP literals, risky URL patterns, IDNA/Punycode, common Unicode confusables, brand-domain mismatches, and typo similarity against bundled/admin-configured brand references. The displayed registered domain is the hostname's registrable domain (for example, `paypal.com.security-check.example.test` belongs to `example.test`). Bundled records are unverified seed references; admin-maintained records are operator-configured/attested, not independently verified. An exact string match does not prove a site is authentic.

Fetches and live reputation checks are deliberately disabled. RDAP/domain age, DNS, TLS/certificate, redirects, page behavior, browser screenshots, and Google Safe Browsing/VirusTotal/PhishTank/OpenPhish return `not_checked` or `not_configured`; no empty result is interpreted as clean. There is no SSRF-prone website fetcher. The administrative brand-record API is role-protected:

```bash
curl -X PUT http://localhost:8000/api/v1/admin/official-domains/example-brand \
  -H "Authorization: Bearer $ADMIN_TOKEN" -H "Content-Type: application/json" \
  -d '{"brand":"Example Brand","official_domain":"example.test","category":"other","source":"Operator review record","last_verified_at":"2025-01-01T00:00:00Z"}'
```

The optional URL Random Forest is not bundled or trained on synthetic URLs. Train it only from an independently labeled CSV containing `url,label` (`PHISHING`/`MALICIOUS`/`SPAM`/`1` or `LEGITIMATE`/`BENIGN`/`HAM`/`0`). Registered domains are held in separate train, validation, and test partitions; vectorizer fitting is confined to the training partition.

```powershell
cd backend
python train_url_model.py train --dataset path\to\labeled_urls.csv --seed 42
python train_url_model.py evaluate
```

The CLI saves `url_classifier.joblib`, `training_config.json`, `dataset_metadata.json`, and actual held-out `url_metrics.json` under `artifacts/url_ml` by default. Configure `PHISHGUARD_URL_MODEL_PATH` to load a model stored elsewhere. Model confidence is uncalibrated and not evidence of legitimacy. Never use metrics from a non-representative, synthetic, or non-independent dataset as real-world performance claims.

## URL benchmark samples

The Synthetic Benchmark can load labeled URL samples from `new_data_urls.csv` without sending the full CSV to the browser or importing it into a database. Configure `PHISHGUARD_URL_BENCHMARK_CSV` to the CSV path; otherwise the backend checks `~/Downloads/archive-3/new_data_urls.csv`. The CSV must contain `url` and `status` columns (`1` = Genuine, `0` = Fake). URLs without a scheme are normalized by adding `https://`, while the original value and status remain available in the sample response.

The backend streams the CSV and keeps a deterministic reservoir of at most 1,000 samples for each label in memory. The authenticated `/api/samples/next?modality=url&label=genuine|fake` endpoint returns one label-matched sample at a time; pass previously returned IDs in `exclude_ids` to advance without repeats. `/api/benchmark/modalities` and `/api/benchmark/counts` report URL availability and source counts. URL model evaluation is only possible when a trained PhishGuard URL classifier is available; otherwise the API reports that requirement instead of returning fabricated metrics.

## QR / quishing benchmark samples

The QR benchmark reads `PhishGuard_QR_Dataset_2000.zip` directly; it does not extract the 111 MB archive into the project or send it to the browser. The default path is `~/Downloads/PhishGuard_QR_Dataset_2000.zip`; set `PHISHGUARD_QR_BENCHMARK_ZIP` to use another location. Keep this archive out of Git commits unless you intentionally configure Git LFS.

The archive contains 2,000 samples (1,000 `genuine`, 1,000 `malicious`) with PNG/JPG image variants and `metadata.csv`. The authenticated `/api/benchmark/qr/sample?label=genuine|malicious` endpoint returns one record; `exclude_ids` advances through a label without repeats. The image is served from `/api/benchmark/qr/sample/{sample_id}/image` as an attachment. The benchmark UI triggers that download when loading a QR sample and provides a retry button on the Screening Desk. Select or drag the downloaded image into **03 Logo / QR / .eml** and run screening.

The archive README marks this package as **synthetic-generated**: “genuine” examples are not independently verified, and the malicious samples are safe simulations using reserved domains/non-payable payment identifiers. The scanner never uses the dataset label to create a prediction. It decodes QR content locally (pyzbar when available, otherwise OpenCV), analyzes URL text without visiting it, and shows the independent screening verdict beside the dataset ground truth. There is no trained QR-image classifier in this project, so QR benchmark metrics are explicitly unavailable rather than fabricated.

## Dataset generation and model workflow

Run commands from `backend`. Faker creates deterministic SPAM/HAM examples in English, Tamil Unicode, and Tanglish. URL examples are restricted to `example.test`; the CSV also contains language, category, source, unique message IDs, and template grouping IDs.

```powershell
python -m pip install -r requirements.txt
python train_model.py generate --size 1000 --seed 42
# --size accepts 1000, 5000, or 10000; generated file: artifacts/ml/messages.csv
python train_model.py train --seed 42
python train_model.py evaluate
python train_model.py predict --text "Urgent: verify your OTP at https://secure.example.test/verify"
```

Training saves `phishing_classifier.joblib`, `training_config.json`, `dataset_metadata.json`, `metrics.json`, and `confusion_matrix.png` under `backend/artifacts/ml`. Evaluation uses actual predictions on the grouped, held-out test partition and reports accuracy, precision, recall, F1, classification report, confusion matrix, false-positive rate, and false-negative rate. A fixed seed reproduces the dataset and splits. Set `PHISHGUARD_ML_DIR` to change the artifact directory.

Administrators can run the same generation, training, and evaluation operations from the **PhishGuard ML Dataset Lab** at `/admin`. Sample API calls:

```bash
curl -X POST http://localhost:8000/api/v1/ml/generate-dataset \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"count":1000,"seed":42,"spam_ratio":0.5}'
curl -X POST http://localhost:8000/api/v1/ml/train \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"seed":42}'
curl -X POST http://localhost:8000/api/v1/ml/evaluate \
  -H "Authorization: Bearer $TOKEN"
curl -X POST http://localhost:8000/api/v1/ml/predict \
  -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"text":"உங்கள் வங்கி KYC உடனடியாக புதுப்பிக்கவும்"}'
```

Prediction returns SPAM/HAM probabilities, maximum class confidence, suspicious phrases, detected language, URLs, and model version. Confidence is not calibrated and is not proof that a message is safe.

The dataset-driven benchmark reads the labeled message CSV from `PHISHGUARD_BENCHMARK_CSV`; by default it checks `%USERPROFILE%\Downloads\archive\phishing_legit_dataset_KD_10000.csv`. The required columns are `text`, `label` (`0` genuine, `1` untrusted), `phishing_type`, `severity`, and `confidence`. The sample endpoint returns only CSV records; selecting one in the frontend places that message in the Screening Desk without automatically submitting it. Dataset confidence remains separate from PhishGuard's classifier confidence. Benchmark evaluation uses the trained classifier's actual predictions; other modalities are reported as not configured.

## Security / limitations

- Passwords use Argon2id. Login throttling and token revocation require the configured Redis service; protected requests fail closed if Redis is unavailable.
- Scan records, feedback, reports, history, and statistics are scoped to the authenticated user. Older unauthenticated scan records are not visible through the user-scoped API.
- For PostgreSQL deployments, use a dedicated database role with only the permissions required by the application; run schema migrations separately with an administrative role.

- URL screening performs local structural, IDN, similarity, and configured-reference analysis only; it does **not** resolve domains, fetch URLs, inspect TLS/redirects, or launch a browser. `ssrf.py` provides validation primitives only and does not resolve or connect. Do not add fetch/Playwright without DNS rebinding-resistant resolution, connection-time IP pinning, redirect revalidation, isolated egress, and private/reserved IP blocking.
- The Unicode confusable table is intentionally limited to common Latin/Greek/Cyrillic characters and is not full UTS #39. Similarity and brand matching can produce false positives and do not establish ownership.
- EML authentication results are parsed from the received `Authentication-Results` header; this is not a live SPF/DKIM/DMARC verifier and headers can be forged outside a trusted mail path.
- Image analysis computes SHA-256 and pHash and attempts QR decoding. No curated official-brand reference set, OCR, ORB/SIFT or CLIP model is bundled; no brand match is asserted without reference assets.
- Threat-intelligence APIs, live RDAP/WHOIS/TLS, sandbox screenshots, and calibrated model inference are not implemented. The included generated messages are template-based synthetic examples; even a leak-resistant held-out test score does not predict performance on real-world messages. Replace or supplement these data with appropriately licensed, representative, adjudicated examples before operational use.
- If no classifier artifact is present, prediction reports that the model is unavailable and existing heuristic screening continues unchanged. A model trained on synthetic-only data may be biased by its templates; neither its label nor confidence is a safety guarantee.
- Database stores scan payloads; configure retention, access controls, encryption, backups and privacy notices for real use.

## Tests

```bash
cd backend
pytest -q
python train_model.py generate --size 1000 --seed 42
python train_model.py train --seed 42
python train_model.py evaluate
```
