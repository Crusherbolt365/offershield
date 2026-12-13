# OfferShield — AI Job-Offer Scam Detector for Students

**Paste a job offer, internship message, email or WhatsApp forward. OfferShield tells you how likely it is to be a scam — and shows you exactly why.**

Built for **SLAY HACKS 2026** (solo entry).

## The problem

Job-offer scams specifically target students and first-time job seekers: fake "selected without interview" messages, refundable registration fees, Aadhaar/PAN harvesting over WhatsApp, and too-good-to-be-true salaries. Victims lose money and identity documents before they ever suspect anything — and the messages often arrive as forwards from people they trust. There is no quick, private, student-friendly way to sanity-check an offer before replying.

## The solution

OfferShield analyzes the message **entirely in the browser** (nothing is uploaded) and returns:

- A **0–100 scam-risk score** shown as a verdict stamp (high / borderline / looks legitimate)
- **Evidence highlighting** — the exact suspicious phrases marked in your own text like a highlighter pen, one color per category, with a legend
- **Extracted signals** — sender email domain type (company vs. free mail), links (including shortened ones), phone numbers, chat-app contact, and money amounts mentioned
- A **feature breakdown** — every rule that fired, its point contribution, and a plain-language explanation
- A **safe-next-steps checklist** tailored to the verdict level
- **English / Hinglish** explanation toggle, because the students most targeted by these scams often think in Hinglish
- Three one-click samples (obvious scam, legitimate offer, borderline) so anyone can see it work in seconds

## How the AI works

Two cooperating engines, both implemented from scratch in vanilla JavaScript:

1. **Multinomial Naive Bayes classifier** — word unigrams + bigrams with Laplace smoothing, trained in-browser at page load on an embedded labeled corpus of **240 synthetic job-offer messages** (120 scam / 120 legitimate) generated from varied templates with slot-filling and a fixed random seed, so results are fully reproducible. Raw Naive Bayes log-odds saturate at 0/1 on long messages, so the probability is **temperature-calibrated** — genuinely mixed messages land in the middle instead of getting a false-certain verdict.
2. **Transparent weighted rule features** — advance-fee asks (+30), personal-document/OTP requests (+18), no-interview selection (+18), unrealistic pay (+14), urgency pressure (+12), WhatsApp/Telegram-only contact (+12), shortened links (+12), free-mail sender (+12), classic scam phrasing (+10) — balanced by legitimacy cues: real interview process (−14), company-domain sender (−12), formal offer terms (−10), explicit no-fee statement (−10).

**Final risk score = 55% ML probability + 45% rule-signal score.** Every point is traceable to highlighted evidence.

### Model card (also shown in the app)

- **Training corpus:** 240 synthetic messages (120 scam / 120 legitimate), template-generated, deterministic seed
- **Held-out accuracy:** **100% (48/48)** on a deterministic 80/20 split, computed live at page load — this measures consistency with the synthetic templates, **not** real-world performance, and the app says so explicitly
- **Sample verdicts:** obvious scam **99/100**, legitimate offer **1/100**, borderline **56/100** (verified by `tests/test.js`)

## Responsible use & limitations

- Training data is **synthetic**; real scam messages vary more. OfferShield is an **assistive second opinion, not a definitive verdict** — a low score never guarantees an offer is genuine.
- The app always directs users to verify through the company's official website/careers page and to report fraud (cybercrime.gov.in in India).
- **Privacy by design:** no server, no API keys, no analytics, no uploads. Pasted text never leaves the device, and all user input is HTML-escaped before rendering (XSS-safe, covered by tests).

## Run it

No build step, no dependencies, works offline after load:

```bash
# Option 1: just open the file
open index.html        # macOS  (or double-click it)

# Option 2: any static server
python3 -m http.server 8000
# then visit http://localhost:8000
```

Run the logic tests (Node.js):

```bash
node tests/test.js
```

The tests verify corpus determinism, held-out accuracy, that the three samples land in the high/low/medium bands, signal extraction, and XSS-safe highlighting.

## Tech stack

- HTML5 + CSS3 (custom properties, responsive grid, dark theme, system font stack — zero external requests)
- Vanilla JavaScript (ES2020): from-scratch Naive Bayes, rule engine, SVG gauge
- Node.js only for the test suite; the app itself needs no runtime

## Project structure

```
offershield/
├── index.html      # page structure & content
├── styles.css      # dark responsive theme
├── app.js          # corpus, Naive Bayes, rules, UI (pure logic exported for tests)
├── tests/test.js   # Node test suite
├── README.md
└── DEVPOST.md      # Devpost submission copy
```

## What's next

- Train on a consented, real-world labeled dataset (with privacy review) and publish proper precision/recall
- Screenshot/OCR input so students can check WhatsApp screenshots directly
- Regional-language explanations beyond Hinglish
- A shareable "verdict card" students can forward to warn friends about the same scam

## Design

The interface follows an examiner's-desk direction: paper and ink neutrals, a serif for headlines and the evidence document, mono for scores, and color reserved for the evidence marks and the verdict stamp. The redesign followed the unslop skill by Damir Sokolovsky ([@heydamir](https://x.com/heydamir)), CC BY 4.0; see `UNSLOP-AUDIT.md`.
