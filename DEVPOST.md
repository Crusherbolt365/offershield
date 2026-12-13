# Devpost Submission Copy — OfferShield

## Project title
OfferShield

## Tagline
Paste a job offer. Get a scam-risk score with highlighted evidence — 100% in your browser, in English or Hinglish.

## Inspiration
Every placement season, the same forwards circulate in student WhatsApp groups: "Congratulations, you are selected! Salary ₹85,000/month, no interview, pay a refundable registration fee today." Students — especially first-generation job seekers — lose money and identity documents to these scams because there is no quick, private way to sanity-check an offer before replying. I wanted to build the tool I wish every student had open next to WhatsApp: paste the message, see the risk, see *exactly which phrases* are the red flags, and get clear next steps — in English or Hinglish, the language these students actually think in.

## What it does
OfferShield analyzes any pasted job offer, internship message, email or WhatsApp forward and returns:

- A **0–100 scam-risk score** presented as a verdict stamp: high risk / borderline / looks legitimate
- **Evidence highlighting** — suspicious phrases marked directly in the user's text, color-coded by category (advance fee, documents/OTP, urgency, unrealistic pay, no interview, chat-only contact, suspicious links, scam phrasing, legitimacy cues) with a legend
- **Extracted signals**: sender email domain type (company domain vs. free mail), links including shortened ones, phone numbers, WhatsApp/Telegram contact, and money amounts mentioned
- A **feature breakdown** showing every rule that fired, its point contribution, and a plain-language explanation of why it matters
- A **safe-next-steps checklist** tailored to the verdict (never pay, verify on the official careers page, report at cybercrime.gov.in, warn friends…)
- An **English/Hinglish toggle** for the verdict explanation and checklist
- Three one-click samples — obvious scam, legitimate offer, borderline — so judges and users see it work instantly

Everything runs locally: no sign-up, no uploads, no API keys, works offline after load. Pasted text never leaves the device.

## How we built it
Two cooperating engines in vanilla JavaScript, no frameworks and no build step:

1. **A multinomial Naive Bayes classifier implemented from scratch** — word unigrams + bigrams, Laplace smoothing — trained in the browser at page load on an embedded labeled corpus of 240 synthetic job-offer messages (120 scam / 120 legitimate) generated from varied templates with slot-filling and a fixed random seed, making results fully reproducible. Because raw Naive Bayes log-odds saturate at 0/1 on long messages, I added **temperature calibration** so genuinely mixed messages get intermediate probabilities instead of false certainty.
2. **A transparent weighted rule engine** covering advance-fee asks, document/OTP requests, no-interview selection, unrealistic pay (with amount parsing, so a normal ₹18,000 stipend doesn't false-fire), urgency, WhatsApp/Telegram-only contact, shortened links, free-mail senders and classic scam phrasing — balanced by legitimacy cues like a real interview process, company-domain sender, formal offer terms and explicit no-fee statements.

The final score blends both: **55% ML probability + 45% rule score**. The UI is semantic HTML + CSS with an examiner's-desk design — paper and ink neutrals, serif headlines, evidence marked like a highlighter pen, and the score as a rubber stamp (responsive, keyboard-accessible, system fonts, zero external requests). The redesign followed the unslop skill by Damir Sokolovsky (@heydamir), CC BY 4.0. Pure logic is factored so it can be unit-tested in Node; the test suite verifies corpus determinism, held-out accuracy, sample verdict bands, signal extraction and XSS-safe highlighting.

## Challenges we ran into
- **Calibration:** the first version scored the borderline sample at 90/100 (ML saturated at 100%), and after softening the sample it flipped to 23/100. Naive Bayes' independence assumption makes it wildly overconfident on long texts. Temperature-scaling the log-odds fixed this properly: the borderline sample now lands at 56/100 with the ML component at 48% — genuinely undecided, which is the honest answer for a mixed message.
- **False positives on money:** a legitimate ₹18,000 stipend initially triggered the "unrealistic pay" rule. The rule now parses actual amounts and only fires for high pay paired with low-skill cues, daily-pay promises, or guaranteed-income claims.
- **Honesty about synthetic data:** with no real labeled dataset available, I had to design the evaluation to be truthful — the model card in the app states plainly that the corpus is synthetic and held-out accuracy measures template consistency, not real-world performance.
- **Evidence highlighting without XSS:** user text is fully HTML-escaped and overlapping matches are de-duplicated before wrapping spans in `<mark>`, covered by a dedicated test.

## Accomplishments that we're proud of
- A real ML model — corpus generation, training, calibration and evaluation — running entirely client-side in a static page judges can open instantly
- **Held-out accuracy of 100% (48/48)** on a deterministic 80/20 split of the synthetic corpus, computed live at page load and displayed in an honest model card with limitations
- Sample verdicts that behave sensibly across the spectrum: obvious scam **99/100**, legitimate offer **1/100**, borderline **56/100** — all locked in by automated tests
- Explainability end-to-end: every score decomposes into ML vs. rules, every rule shows its points and reasoning, and every match is highlighted in the user's own text
- Privacy by design and Hinglish support — responsible-AI choices aimed at the actual at-risk audience

## What we learned
- Naive Bayes is simple but its probabilities need calibration before they're fit to show a user; temperature scaling was the difference between a toy and a trustworthy-feeling tool.
- Rules and ML complement each other: the classifier catches overall "smell," while rules provide the auditable evidence a student needs to convince themselves (or a parent) that an offer is fake.
- Designing for honesty — synthetic-data disclosure, "assistive, not definitive" framing, verify-independently checklists — matters as much as the model when the users are vulnerable.

## What's next for OfferShield
- Train on a consented, real-world labeled dataset (with privacy review) and report proper precision/recall
- Screenshot/OCR input so students can check WhatsApp screenshots directly without copy-pasting
- More regional-language explanations beyond Hinglish
- A shareable verdict card students can forward to warn friends about the same scam message

## Built with
- HTML5
- CSS3 (custom properties, responsive grid)
- JavaScript (vanilla, ES2020) — from-scratch Naive Bayes + rule engine
- SVG (risk gauge)
- Node.js (test suite only)
