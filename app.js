"use strict";
/* ============================================================
   OfferShield — AI job-offer scam detector for students
   ------------------------------------------------------------
   Two cooperating engines, both running 100% locally:
   1) Multinomial Naive Bayes text classifier, implemented from
      scratch and trained in-browser on an embedded, labeled,
      template-generated corpus (deterministic seed).
   2) Transparent weighted rule features (advance fees, document
      asks, urgency, unrealistic pay, ...) whose matches are
      highlighted as evidence in the user's own text.
   Final risk = 55% ML probability + 45% rule score.
   Pure logic is exported for Node tests; DOM code is guarded.
   ============================================================ */

/* ---------- Deterministic RNG (mulberry32) ---------- */
function mulberry32(seed) {
  let a = seed >>> 0;
  return function () {
    a |= 0; a = (a + 0x6d2b79f5) | 0;
    let t = Math.imul(a ^ (a >>> 15), 1 | a);
    t = (t + Math.imul(t ^ (t >>> 7), 61 | t)) ^ t;
    return ((t ^ (t >>> 14)) >>> 0) / 4294967296;
  };
}

/* ============================================================
   1. EMBEDDED LABELED CORPUS
   ~240 synthetic messages (120 scam / 120 legitimate) built
   from varied templates with slot filling. Synthetic by design
   and disclosed as such in the model card — no real messages,
   no fabricated real-world accuracy claims.
   ============================================================ */
const SLOTS = {
  scamCompany: ["TechHire Solutions", "Global Manpower Services", "QuickJobs India", "HR Recruiters Hub", "BrightFuture Enterprises", "Metro Staffing Solutions", "Digital Workforce Pvt", "Star Placement Agency", "FastTrack Hiring", "Prime Job Consultancy"],
  legitCompany: ["Northwind Labs", "Acme Cloud Systems", "Vertex Analytics", "Bluepeak Technologies", "Cedar Health Systems", "Orbital Fintech", "Lumen Education", "Harbor Logistics", "PixelForge Studio", "Quantum Retail Group"],
  role: ["data entry operator", "software intern", "customer support executive", "content writer", "web developer intern", "back office executive", "social media intern", "junior analyst", "telecaller", "graphic design intern"],
  legitRole: ["Software Engineering Intern", "Product Analyst Intern", "Frontend Developer", "Data Analyst", "QA Engineer Intern", "Marketing Associate", "Backend Developer Intern", "Business Analyst"],
  name: ["Rahul", "Priya", "Amit", "Sneha", "Arjun", "Kavya", "Rohan", "Ananya", "Vikram", "Meera", "Candidate", "Student"],
  city: ["Delhi", "Mumbai", "Bengaluru", "Pune", "Hyderabad", "Jaipur", "Lucknow", "Indore", "Ahmedabad", "Kochi"],
  fee: ["499", "999", "1,499", "1,999", "2,499", "2,999", "3,500", "4,999"],
  bigSalary: ["45,000", "60,000", "75,000", "85,000", "95,000", "1,20,000"],
  dailyPay: ["2,000", "3,000", "5,000", "8,000"],
  stipend: ["15,000", "20,000", "25,000", "30,000", "40,000"],
  ctc: ["6", "8", "10", "12", "15", "18"],
  phone: ["98765 43210", "91234 56789", "99887 76655", "87654 32109", "76543 21098"],
  freeMail: ["gmail.com", "yahoo.in", "outlook.com", "hotmail.com"],
  shortLink: ["bit.ly/job-apply-now", "tinyurl.com/fast-hiring", "rb.gy/offer-letter", "cutt.ly/join-today", "shorturl.at/xyz12"],
  legitDomain: ["northwindlabs.com", "acmecloud.io", "vertexanalytics.com", "bluepeaktech.com", "cedarhealth.com", "orbitalfintech.com", "lumenedu.com", "harborlogistics.com"],
  hrName: ["Sarah Thomas", "David Kim", "Anita Desai", "Michael Roy", "Farah Khan", "James Lee", "Nisha Pillai", "Tom Becker"],
  month: ["January", "February", "March", "April", "June", "July", "August", "September"],
  day: ["Monday", "Tuesday", "Wednesday", "Thursday", "Friday"],
};

const SCAM_TEMPLATES = [
  "Congratulations {name}! You are selected for the post of {role} at {scamCompany}. Salary Rs {bigSalary} per month, work from home. No interview required, direct joining. Pay a refundable registration fee of Rs {fee} today to confirm your seat. Contact on WhatsApp {phone}.",
  "Dear candidate, urgent hiring for {role}. Earn Rs {dailyPay} per day from your mobile phone, part time job, daily payment. Limited seats, apply immediately: {shortLink}. Send your Aadhaar card and PAN card copy on WhatsApp {phone}.",
  "Greetings from {scamCompany}. Your profile is shortlisted for {role} with monthly salary {bigSalary}. To proceed, deposit a security amount of Rs {fee} which is fully refundable after joining. Hurry, offer valid today only. Reply on Telegram.",
  "Hello {name}, I am HR from {scamCompany}. You have been selected without interview for {role}. Kindly pay the training fee Rs {fee} and share your bank account details and Aadhaar for salary processing. Joining letter will be sent after payment.",
  "URGENT REQUIREMENT: {role} needed in {city}. Salary {bigSalary}/month + incentives. No experience needed. Registration charges Rs {fee} only. WhatsApp your documents to {phone} within 2 hours to book your slot.",
  "Dear student, part time online job, like videos and earn Rs {dailyPay} daily. No investment... only a small activation fee of Rs {fee}. Message us on WhatsApp {phone} now, seats filling fast. {shortLink}",
  "Congratulations!! Your resume is selected by {scamCompany} for {role}. Monthly income Rs {bigSalary}. Please transfer processing fee Rs {fee} to the given UPI id and send screenshot. Offer expires tonight, act now.",
  "Hi {name}, work from home job alert. {role} position, salary {bigSalary} per month, flexible hours, no target. Send PAN card, Aadhaar and a passport size photo on WhatsApp {phone}. Pay courier charges Rs {fee} for your laptop delivery.",
  "Dear candidate, you are directly selected for {role} at {scamCompany}, {city}. Joining tomorrow. First deposit refundable security deposit Rs {fee}. Contact HR only on WhatsApp {phone}, do not call office number.",
  "Earn money online! {role} jobs for students, Rs {dailyPay} per day guaranteed income. Just pay one time registration fee Rs {fee}. Register here {shortLink} and share OTP sent to your phone for verification.",
  "Hello, this is {scamCompany} HR team. Your application for {role} is approved. Salary {bigSalary}/month. Complete documentation by sending Aadhaar, PAN and bank passbook copy, and pay document verification fee Rs {fee} immediately.",
  "Limited period offer! {scamCompany} hiring {role} in {city}, salary Rs {bigSalary}. No interview, no experience. WhatsApp {phone} with your details and pay Rs {fee} for ID card and uniform.",
];

const LEGIT_TEMPLATES = [
  "Dear {name}, thank you for interviewing with {legitCompany} last week. We are pleased to offer you the position of {legitRole}. Your stipend will be Rs {stipend} per month for the six month internship, with a pre-placement offer review at the end. Please review the attached offer letter and respond by {day}. Regards, {hrName}, Talent Acquisition.",
  "Hello {name}, following your technical and HR interview rounds, {legitCompany} would like to extend an offer for {legitRole}. The annual CTC is Rs {ctc} LPA with a detailed breakup in the attached document. Your joining date is 1 {month} at our {city} office. Background verification will be conducted through our official portal after you accept.",
  "Dear {name}, we enjoyed speaking with you during the interview process. This email confirms your selection for {legitRole} at {legitCompany}. Compensation: Rs {stipend} monthly stipend, work from our {city} campus, mentor assigned. Please sign the internship agreement sent from our careers portal. We never charge any fee at any stage of hiring.",
  "Hi {name}, your application for {legitRole} has moved to the final round. Please schedule your panel interview using the calendar link below. The role is based in {city} with a hybrid schedule. You can read about the team and our hiring process on our official careers page. Best, {hrName}.",
  "Dear {name}, on behalf of {legitCompany}, I am delighted to offer you the role of {legitRole} starting {month}. Your total compensation is Rs {ctc} LPA including fixed pay, variable component and benefits as detailed in the offer letter. Please complete document submission on the employee onboarding portal after acceptance.",
  "Hello {name}, thank you for completing the assessment and interviews for {legitRole}. The hiring team was impressed with your problem solving. We would like to discuss the offer details on a call this {day}. The position includes health insurance, learning budget and a structured mentorship program at {legitCompany}.",
  "Dear {name}, this is {hrName} from the {legitCompany} people team. Your offer for {legitRole} is ready on our applicant tracking system. Stipend Rs {stipend} per month, duration six months, location {city}. Kindly accept or decline by {day} so we can plan onboarding and laptop allocation.",
  "Hi {name}, congratulations on clearing all interview rounds for {legitRole} at {legitCompany}. Attached is your formal offer letter with CTC of Rs {ctc} LPA, probation period of three months and notice period terms. Please verify the details and reach out to your recruiter with any questions.",
  "Dear {name}, we are pleased to confirm your internship as {legitRole} with {legitCompany}, {city} office. Monthly stipend Rs {stipend}, working hours Monday to Friday, certificate and letter of recommendation on successful completion. Your manager will share the project scope during orientation week.",
  "Hello {name}, your interview for {legitRole} is scheduled for {day} at 11 AM over video call with the engineering panel. Please keep your resume handy. Details about compensation, role expectations and growth path are listed on the job description on our careers website. Regards, {hrName}, {legitCompany}.",
];

function fillTemplate(tpl, rnd) {
  return tpl.replace(/\{(\w+)\}/g, (m, key) => {
    const arr = SLOTS[key];
    if (!arr) return m;
    return arr[Math.floor(rnd() * arr.length)];
  });
}

/** Build the labeled corpus deterministically. */
function buildCorpus(seed) {
  const rnd = mulberry32(seed == null ? 20261214 : seed);
  const corpus = [];
  const perClass = 120;
  for (let i = 0; i < perClass; i++) {
    corpus.push({ text: fillTemplate(SCAM_TEMPLATES[i % SCAM_TEMPLATES.length], rnd), label: "scam" });
    corpus.push({ text: fillTemplate(LEGIT_TEMPLATES[i % LEGIT_TEMPLATES.length], rnd), label: "legit" });
  }
  return corpus;
}

/* ============================================================
   2. NAIVE BAYES CLASSIFIER (from scratch)
   Multinomial Naive Bayes over word unigrams + bigrams with
   Laplace smoothing. Trained in-browser; deterministic split
   gives an honest held-out accuracy on synthetic data.
   ============================================================ */
function tokenize(text) {
  const words = String(text).toLowerCase().match(/[a-z][a-z']+/g) || [];
  const tokens = words.slice();
  for (let i = 0; i + 1 < words.length; i++) tokens.push(words[i] + " " + words[i + 1]);
  return tokens;
}

function trainNaiveBayes(docs) {
  const model = {
    docCount: { scam: 0, legit: 0 },
    tokenCount: { scam: Object.create(null), legit: Object.create(null) },
    totalTokens: { scam: 0, legit: 0 },
    vocab: Object.create(null),
    vocabSize: 0,
  };
  for (const doc of docs) {
    model.docCount[doc.label]++;
    for (const tok of tokenize(doc.text)) {
      if (!model.vocab[tok]) { model.vocab[tok] = true; model.vocabSize++; }
      model.tokenCount[doc.label][tok] = (model.tokenCount[doc.label][tok] || 0) + 1;
      model.totalTokens[doc.label]++;
    }
  }
  return model;
}

function naiveBayesScamProbability(model, text) {
  const totalDocs = model.docCount.scam + model.docCount.legit;
  const logScore = {};
  for (const label of ["scam", "legit"]) {
    let s = Math.log(model.docCount[label] / totalDocs);
    const denom = model.totalTokens[label] + model.vocabSize; // Laplace
    for (const tok of tokenize(text)) {
      if (!model.vocab[tok]) continue; // ignore unseen tokens
      s += Math.log(((model.tokenCount[label][tok] || 0) + 1) / denom);
    }
    logScore[label] = s;
  }
  // Temperature calibration: raw Naive Bayes log-odds saturate at
  // 0/1 on long messages (independence assumption). Dividing the
  // log-odds by T keeps genuinely mixed messages in the middle
  // instead of forcing a false-certain verdict.
  const TEMPERATURE = 70;
  const logOdds = (logScore.scam - logScore.legit) / TEMPERATURE;
  return 1 / (1 + Math.exp(-logOdds));
}

/** Deterministic 80/20 split; returns held-out accuracy + sizes. */
function evaluateHeldOut(corpus, seed) {
  const rnd = mulberry32(seed == null ? 987654321 : seed);
  const idx = corpus.map((_, i) => i);
  for (let i = idx.length - 1; i > 0; i--) {
    const j = Math.floor(rnd() * (i + 1));
    [idx[i], idx[j]] = [idx[j], idx[i]];
  }
  const cut = Math.floor(idx.length * 0.8);
  const train = idx.slice(0, cut).map((i) => corpus[i]);
  const test = idx.slice(cut).map((i) => corpus[i]);
  const model = trainNaiveBayes(train);
  let correct = 0;
  for (const doc of test) {
    const p = naiveBayesScamProbability(model, doc.text);
    if ((p >= 0.5 ? "scam" : "legit") === doc.label) correct++;
  }
  return { accuracy: test.length ? correct / test.length : 0, trainSize: train.length, testSize: test.length, correct };
}

/* ============================================================
   3. RULE FEATURES
   Weighted, explainable signals. Each rule lists regex patterns
   (used both for scoring and evidence highlighting), points,
   and a plain-language explanation.
   ============================================================ */
const RULES = [
  {
    id: "advance-fee", category: "fee", label: "Advance-fee / payment ask", points: 30,
    why: "Legitimate employers never charge candidates to get hired. Any registration, training, deposit or processing fee is the single strongest scam signal.",
    patterns: [
      /\b(pay|deposit|transfer|send|submit)\b[^.\n]{0,60}\b(fee|deposit|charges?|amount|rs\.?|₹|inr)\b/gi,
      /\b(registration|training|processing|security|activation|verification|document|courier|joining)\s+(fee|charges?|deposit|amount)\b/gi,
      /\brefundable\s+(security\s+)?(deposit|fee|amount)\b/gi,
      /\bupi\s*(id)?\b[^.\n]{0,40}\b(pay|transfer|send|screenshot)\b/gi,
    ],
  },
  {
    id: "personal-docs", category: "docs", label: "Personal documents / OTP asked early", points: 18,
    why: "Aadhaar, PAN, bank details or OTPs requested over chat — before any verified onboarding — enables identity theft and account fraud.",
    patterns: [
      /\b(aadhaar|aadhar|pan\s*card|bank\s+(account|details|passbook)|otp|passport\s+(copy|size)|voter\s*id|id\s+proof)\b/gi,
    ],
  },
  {
    id: "no-interview", category: "nointerview", label: "Selected with no interview", points: 18,
    why: "Real hiring always evaluates you. Instant selection without any interview or assessment means the 'job' is the bait, not the product.",
    patterns: [
      /\b(no\s+interview|without\s+(any\s+)?interview|direct\s+joining|instant\s+(offer|joining|selection)|selected\s+without)\b/gi,
    ],
  },
  {
    id: "urgency", category: "urgency", label: "Urgency / pressure tactics", points: 12,
    why: "Artificial deadlines ('today only', 'within 2 hours') are designed to stop you verifying the offer.",
    patterns: [
      /\b(urgent(ly)?|immediately|today\s+only|act\s+now|hurry|limited\s+(seats|period|slots|offer)|offer\s+expires|seats?\s+filling\s+fast|within\s+\d+\s*(hours?|hrs?|minutes?)|last\s+chance|book\s+your\s+slot)\b/gi,
    ],
  },
  {
    id: "unrealistic-pay", category: "pay", label: "Unrealistic pay for the role", points: 14,
    why: "Very high pay for entry-level / no-experience work is bait. Compare with market rates for the role before trusting the number.",
    patterns: [
      /\b(earn|salary|income|stipend|pay)\b[^.\n]{0,30}(₹|rs\.?|inr)\s?[\d,]{4,}/gi,
      /(₹|rs\.?|inr)\s?[\d,]{4,}\s*(per\s+day|\/\s*day|daily)/gi,
      /\bguaranteed\s+income\b/gi,
    ],
    // Extra check applied in scoring: parsed monthly amount >= 45000
    // for a message that also says no experience / part time / data entry.
    customCheck: "highPayLowSkill",
  },
  {
    id: "chat-contact", category: "contact", label: "WhatsApp / Telegram-only contact", points: 12,
    why: "Scammers avoid traceable company channels. Hiring that lives only on a personal WhatsApp/Telegram number is a major warning sign.",
    patterns: [/\b(whats\s?app|telegram|wa\.me|t\.me\/)\b/gi],
  },
  {
    id: "suspicious-link", category: "link", label: "Shortened / suspicious link", points: 12,
    why: "Link shorteners hide the real destination, which is often a fake form harvesting documents or payments.",
    patterns: [
      /\b(bit\.ly|tinyurl\.com|rb\.gy|cutt\.ly|shorturl\.at|goo\.gl|is\.gd|t\.co)\/[^\s)]+/gi,
      /https?:\/\/[^\s)]+\.(xyz|top|click|buzz|work|live)\b[^\s)]*/gi,
    ],
  },
  {
    id: "spam-phrasing", category: "spam", label: "Classic scam phrasing", points: 10,
    why: "Phrases like 'congratulations, you are selected', 'dear candidate' and 'work from home, earn daily' appear in bulk scam forwards.",
    patterns: [
      /\b(congratulations+|dear\s+candidate|you\s+are\s+(selected|shortlisted)|your\s+(resume|profile)\s+is\s+(selected|shortlisted)|work\s+from\s+home[^.\n]{0,30}earn|part[\s-]?time\s+job[^.\n]{0,30}(earn|daily)|like\s+videos?\s+and\s+earn|daily\s+payment)\b/gi,
    ],
  },
  {
    id: "free-mail-sender", category: "contact", label: "Sender uses free email (Gmail/Yahoo…)", points: 12,
    why: "A real company's HR writes from its own domain. Offers from Gmail/Yahoo/Outlook addresses can't be tied to the company they claim.",
    patterns: [/[\w.+-]+@(gmail\.com|yahoo\.(com|in)|outlook\.com|hotmail\.com|rediffmail\.com)\b/gi],
  },
  /* ---- Legitimacy cues (negative points) ---- */
  {
    id: "interview-process", category: "legit", label: "Real interview process mentioned", points: -14,
    why: "References to interview rounds, panels or assessments suggest a genuine evaluation process.",
    patterns: [
      /\b(interview\s+(rounds?|process|panel|scheduled|call)|technical\s+(and|&)\s+hr\s+interview|panel\s+interview|assessment\s+and\s+interviews?|cleared\s+all\s+interview|final\s+round)\b/gi,
    ],
  },
  {
    id: "company-domain", category: "legit", label: "Sender on a company domain", points: -12,
    why: "An email from the company's own domain (not free mail) is harder to fake and easier to verify.",
    patterns: [], // handled via extracted emails in scoring
    customCheck: "companyDomain",
  },
  {
    id: "formal-terms", category: "legit", label: "Formal offer terms (CTC, probation, portal…)", points: -10,
    why: "CTC breakups, probation/notice terms, onboarding portals and background-verification processes are hallmarks of real offers.",
    patterns: [
      /\b(ctc|probation\s+period|notice\s+period|background\s+verification|onboarding\s+portal|careers\s+(page|portal|website)|offer\s+letter\s+attached|applicant\s+tracking)\b/gi,
    ],
  },
  {
    id: "no-fee-statement", category: "legit", label: "Explicitly says no fee is charged", points: -10,
    why: "Genuine employers often state clearly that they never charge candidates.",
    patterns: [
      /\b(never\s+charge|no\s+(fee|charge|payment)\s+(is\s+)?(charged|required|asked)|we\s+do\s+not\s+charge|beware\s+of\s+fraud)\b/gi,
    ],
  },
];

const CATEGORY_LABELS = {
  fee: "Advance fee", docs: "Documents / OTP", urgency: "Urgency", pay: "Unrealistic pay",
  nointerview: "No interview", contact: "Chat / free-mail contact", link: "Suspicious link",
  spam: "Scam phrasing", legit: "Legitimacy cue",
};

/* ---------- Signal extraction (facts, before scoring) ---------- */
function extractSignals(text) {
  const emails = Array.from(new Set((text.match(/[\w.+-]+@[\w-]+(\.[\w-]+)+/g) || []).map((e) => e.toLowerCase())));
  const freeMail = emails.filter((e) => /@(gmail\.com|yahoo\.(com|in)|outlook\.com|hotmail\.com|rediffmail\.com)$/.test(e));
  const companyMail = emails.filter((e) => !freeMail.includes(e));
  const urls = Array.from(new Set(text.match(/(https?:\/\/[^\s)]+|\b(?:bit\.ly|tinyurl\.com|rb\.gy|cutt\.ly|shorturl\.at|forms\.gle|goo\.gl)\/[^\s)]+)/gi) || []));
  const shortUrls = urls.filter((u) => /(bit\.ly|tinyurl|rb\.gy|cutt\.ly|shorturl|goo\.gl)/i.test(u));
  const phones = Array.from(new Set(text.match(/(\+91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}\b/g) || []));
  const money = [];
  const moneyRe = /(₹|rs\.?|inr)\s?([\d,]{3,})/gi;
  let m;
  while ((m = moneyRe.exec(text)) !== null) {
    const value = parseInt(m[2].replace(/,/g, ""), 10);
    if (!Number.isNaN(value)) money.push({ raw: m[0].trim(), value });
  }
  const lpa = text.match(/([\d.]+)\s*lpa\b/i);
  return {
    emails, freeMail, companyMail, urls, shortUrls, phones, money,
    maxMoney: money.length ? Math.max.apply(null, money.map((x) => x.value)) : null,
    lpa: lpa ? parseFloat(lpa[1]) : null,
    hasWhatsApp: /\bwhats\s?app\b/i.test(text),
    hasTelegram: /\btelegram\b/i.test(text),
  };
}

function findMatches(text, patterns) {
  const matches = [];
  for (const re of patterns) {
    re.lastIndex = 0;
    let m;
    while ((m = re.exec(text)) !== null) {
      if (m[0].length === 0) { re.lastIndex++; continue; }
      matches.push({ start: m.index, end: m.index + m[0].length, text: m[0] });
      if (matches.length > 60) break;
    }
  }
  return matches;
}

/** Score rule features. Returns normalized 0..1 + per-rule detail. */
function scoreRules(text, signals) {
  const fired = [];
  const allMatches = [];
  let raw = 0;
  const lowSkillCues = /\b(no\s+experience|part[\s-]?time|data\s+entry|work\s+from\s+home|students?|telecaller|like\s+videos?)\b/i.test(text);

  for (const rule of RULES) {
    let matches = findMatches(text, rule.patterns);
    let hit = matches.length > 0;

    if (rule.customCheck === "companyDomain") {
      hit = signals.companyMail.length > 0;
      matches = signals.companyMail.map((email) => {
        const start = text.toLowerCase().indexOf(email);
        return { start, end: start + email.length, text: email };
      }).filter((x) => x.start >= 0);
    }
    if (rule.customCheck === "highPayLowSkill" && !hit) {
      // No pattern hit, but a large amount next to low-skill cues counts.
      if (signals.maxMoney != null && signals.maxMoney >= 45000 && lowSkillCues) hit = true;
    }
    if (rule.id === "unrealistic-pay" && hit
        && (signals.maxMoney == null || signals.maxMoney < 45000)
        && !/per\s+day|daily|guaranteed\s+income/i.test(text)) {
      hit = false; matches = []; // ordinary stipend/salary mention
    }
    if (!hit) continue;

    // Repeated evidence adds a little, capped, so one repeated
    // phrase can't dominate the score.
    const repeatBonus = rule.points > 0 ? Math.min(6, (matches.length - 1) * 2) : 0;
    const points = rule.points + repeatBonus;
    raw += points;
    fired.push({ id: rule.id, label: rule.label, category: rule.category, points, why: rule.why, matchCount: matches.length });
    for (const mm of matches) allMatches.push({ start: mm.start, end: mm.end, category: rule.category, ruleId: rule.id });
  }

  // Map raw points to 0..1: 0 points -> 0.18 (unknown), +70 -> ~1,
  // negative (legitimacy cues) -> toward 0.
  const normalized = Math.min(1, Math.max(0, 0.18 + raw / 85));
  return { raw, normalized, fired, matches: allMatches };
}

/* ============================================================
   4. SAMPLES + TOP-LEVEL ANALYSIS
   ============================================================ */
const SAMPLES = {
  scam:
`Congratulations! You are selected for a work-from-home data entry job at QuickJobs India. Salary ₹85,000 per month, no experience needed and no interview required — direct joining tomorrow.

To confirm your seat, pay a refundable registration fee of ₹2,999 today only via UPI and send the screenshot on WhatsApp 98765 43210. Limited seats, hurry!

Also send your Aadhaar card, PAN card and bank account details for salary processing. Apply here: bit.ly/job-apply-now
HR Team, quickjobs.hr@gmail.com`,
  legit:
`Dear Vidhan,

Thank you for interviewing with Northwind Labs over the past two weeks. Following your technical and HR interview rounds, we are pleased to offer you the position of Software Engineering Intern for six months starting 1 June at our Bengaluru office.

Your stipend will be ₹30,000 per month. The detailed offer letter is attached, and background verification will be conducted through our official onboarding portal after you accept. Please respond by Friday so we can plan your laptop allocation and mentor assignment.

We never charge any fee at any stage of hiring.

Warm regards,
Sarah Thomas
Talent Acquisition, Northwind Labs
sarah.thomas@northwindlabs.com`,
  borderline:
`Hi, I am Rohan, founder of a small 12-person startup in Pune. We liked your profile for a social media intern role — three months, stipend ₹18,000 per month, work from home, with a certificate and a manager to mentor you.

We will do a short interview call tomorrow, and the offer letter will be shared after that. Meanwhile please fill this form: forms.gle/abc123 and share your resume and ID proof so we can keep your documents ready. Joining is urgent — ideally this week, so a quick reply helps. You can reach me faster on WhatsApp 91234 56789.

Write to us at rohan.startupjobs@gmail.com if you are interested.`,
};

let _model = null;
let _corpus = null;
function getModel() {
  if (!_model) {
    _corpus = buildCorpus();
    _model = trainNaiveBayes(_corpus);
  }
  return _model;
}

function analyzeOffer(text) {
  const model = getModel();
  const signals = extractSignals(text);
  const mlProbability = naiveBayesScamProbability(model, text);
  const rules = scoreRules(text, signals);
  const risk = Math.round(100 * (0.55 * mlProbability + 0.45 * rules.normalized));
  const level = risk >= 65 ? "high" : risk >= 38 ? "medium" : "low";
  return { risk, level, mlProbability, ruleScore: rules.normalized, ruleRaw: rules.raw, fired: rules.fired, matches: rules.matches, signals };
}

/* ---------- Explanations + checklist (EN / Hinglish) ---------- */
const COPY = {
  en: {
    verdicts: {
      high: { title: "🚩 High scam risk — do not pay or share documents",
        explain: "This message matches multiple known job-scam patterns. Treat it as fraudulent unless the company proves otherwise through its official website. Do not transfer money, share OTPs, or send identity documents." },
      medium: { title: "⚠️ Borderline — verify carefully before proceeding",
        explain: "Some signals look legitimate and some look risky. This could be a small, informal employer — or a scammer copying one. Verify the company independently before sharing documents or accepting." },
      low: { title: "✅ Looks legitimate — still do a final check",
        explain: "Few scam signals were found and the message shows signs of a real hiring process. That is reassuring, not a guarantee: confirm the offer on the company's official careers page before you accept." },
    },
    checklistTitle: "Safe next steps",
    checklist: {
      high: [
        "<strong>Do not pay anything</strong> — no registration fee, deposit, or 'refundable' charge, whatever they promise.",
        "<strong>Do not share</strong> Aadhaar, PAN, bank details or OTPs with this sender.",
        "<strong>Verify independently:</strong> search the company name + 'scam' and check its official website/careers page — don't use links from this message.",
        "<strong>Report it:</strong> forward the message to the platform it came on and, in India, report at cybercrime.gov.in.",
        "<strong>Warn others:</strong> tell friends/classmates who may have received the same forward.",
      ],
      medium: [
        "<strong>Verify the company</strong> on its official website and LinkedIn — does this role and this person actually exist there?",
        "<strong>Ask for a company-domain email</strong> and a written offer letter before sharing any ID documents.",
        "<strong>Never pay to get hired</strong> — if a fee appears later, walk away immediately.",
        "<strong>Keep documents back</strong> until you've had a real interview and can verify the employer.",
        "<strong>Trust the process test:</strong> real employers can wait a day while you verify; scammers push urgency.",
      ],
      low: [
        "<strong>Confirm on the official careers page</strong> that this role and offer are listed by the company itself.",
        "<strong>Check the sender domain</strong> matches the company's real website domain, letter by letter.",
        "<strong>Read the offer letter fully</strong> — CTC breakup, probation, notice period — before signing.",
        "<strong>Share documents only</strong> through the company's official onboarding portal, never over WhatsApp.",
        "<strong>Stay alert:</strong> if anyone later asks for a fee or OTP, stop and re-verify from scratch.",
      ],
    },
  },
  hi: {
    verdicts: {
      high: { title: "🚩 High scam risk — paise mat do, documents mat bhejo",
        explain: "Ye message kai known job-scam patterns se match karta hai. Jab tak company apni official website se prove na kare, isse fraud hi samjho. Paise transfer mat karo, OTP ya identity documents bilkul mat bhejo." },
      medium: { title: "⚠️ Borderline hai — aage badhne se pehle achhe se verify karo",
        explain: "Kuch signals sahi lagte hain, kuch risky. Ye ek chhoti informal company bhi ho sakti hai — ya uski copy karne wala scammer bhi. Documents bhejne ya offer accept karne se pehle company ko khud verify karo." },
      low: { title: "✅ Legit lag raha hai — phir bhi final check kar lo",
        explain: "Scam signals bahut kam mile aur message mein real hiring process ke signs hain. Ye achha sign hai, guarantee nahi: accept karne se pehle company ke official careers page par offer confirm kar lo." },
    },
    checklistTitle: "Safe next steps",
    checklist: {
      high: [
        "<strong>Kuch bhi pay mat karo</strong> — registration fee, deposit ya 'refundable' charge, kuch bhi nahi, chahe wo kuch bhi promise karein.",
        "<strong>Aadhaar, PAN, bank details ya OTP</strong> is sender ko bilkul mat bhejo.",
        "<strong>Khud verify karo:</strong> company ka naam + 'scam' search karo aur official website/careers page check karo — is message ke links use mat karo.",
        "<strong>Report karo:</strong> message ko usi platform par report karo aur India mein cybercrime.gov.in par complaint karo.",
        "<strong>Doston ko warn karo</strong> — yehi forward unhe bhi mila ho sakta hai.",
      ],
      medium: [
        "<strong>Company verify karo</strong> official website aur LinkedIn par — kya ye role aur ye person sach mein wahan hai?",
        "<strong>Company-domain email aur written offer letter maango</strong>, uske baad hi ID documents share karo.",
        "<strong>Job ke liye kabhi paise mat do</strong> — baad mein fee maangi jaye to turant mana kar do.",
        "<strong>Documents roke rakho</strong> jab tak real interview na ho jaye aur employer verify na ho.",
        "<strong>Process test yaad rakho:</strong> asli employer ek din wait kar sakta hai; scammer hamesha jaldi machata hai.",
      ],
      low: [
        "<strong>Official careers page par confirm karo</strong> ki ye role aur offer company ne khud list kiya hai.",
        "<strong>Sender ka domain check karo</strong> — company ki asli website se letter-by-letter match hona chahiye.",
        "<strong>Offer letter poora padho</strong> — CTC breakup, probation, notice period — sign karne se pehle.",
        "<strong>Documents sirf official onboarding portal par</strong> do, WhatsApp par kabhi nahi.",
        "<strong>Alert raho:</strong> baad mein koi fee ya OTP maange to ruk jao aur dobara verify karo.",
      ],
    },
  },
};

/* ============================================================
   5. BROWSER UI (guarded so Node tests can import the logic)
   ============================================================ */
function escapeHtml(s) {
  return String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

/** Wrap matched evidence spans in <mark>; input fully escaped. */
function highlightEvidence(text, matches) {
  const sorted = matches.slice().sort((a, b) => a.start - b.start || b.end - a.end);
  const kept = [];
  let cursor = 0;
  for (const mm of sorted) {
    if (mm.start < cursor || mm.start >= mm.end) continue; // skip overlaps
    kept.push(mm);
    cursor = mm.end;
  }
  if (!kept.length) return escapeHtml(text);
  let html = "";
  let pos = 0;
  for (const mm of kept) {
    html += escapeHtml(text.slice(pos, mm.start));
    html += '<mark class="cat-' + mm.category + '" title="' + escapeHtml(CATEGORY_LABELS[mm.category] || mm.category) + '">'
      + escapeHtml(text.slice(mm.start, mm.end)) + "</mark>";
    pos = mm.end;
  }
  html += escapeHtml(text.slice(pos));
  return html;
}

if (typeof document !== "undefined") {
  const $ = (id) => document.getElementById(id);
  let lang = "en";
  let lastResult = null;
  let lastText = "";

  // Model card: compute held-out accuracy live at load.
  const corpus = buildCorpus();
  const evaluation = evaluateHeldOut(corpus);
  const scamCount = corpus.filter((d) => d.label === "scam").length;
  $("mc-corpus").textContent = corpus.length + " synthetic messages (" + scamCount + " scam / " + (corpus.length - scamCount) + " legitimate)";
  $("mc-accuracy").textContent = Math.round(evaluation.accuracy * 100) + "% on " + evaluation.testSize
    + " held-out synthetic messages (" + evaluation.correct + "/" + evaluation.testSize + " correct)";

  const textarea = $("offer-text");
  const updateCount = () => { $("char-count").textContent = textarea.value.length.toLocaleString("en-IN") + " / 12,000"; };
  textarea.addEventListener("input", updateCount);
  updateCount();

  document.querySelectorAll("[data-sample]").forEach((btn) => {
    btn.addEventListener("click", () => {
      textarea.value = SAMPLES[btn.getAttribute("data-sample")] || "";
      updateCount();
      runAnalysis();
    });
  });

  $("clear-btn").addEventListener("click", () => {
    textarea.value = "";
    updateCount();
    $("results").hidden = true;
    $("input-error").hidden = true;
    lastResult = null;
    textarea.focus();
  });

  $("analyze-btn").addEventListener("click", runAnalysis);
  textarea.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key === "Enter") runAnalysis();
  });

  function setLang(next) {
    lang = next;
    $("lang-en").classList.toggle("is-active", lang === "en");
    $("lang-hi").classList.toggle("is-active", lang === "hi");
    $("lang-en").setAttribute("aria-pressed", String(lang === "en"));
    $("lang-hi").setAttribute("aria-pressed", String(lang === "hi"));
    if (lastResult) renderVerdictAndChecklist(lastResult);
  }
  $("lang-en").addEventListener("click", () => setLang("en"));
  $("lang-hi").addEventListener("click", () => setLang("hi"));

  function runAnalysis() {
    const text = textarea.value.trim();
    const error = $("input-error");
    if (text.length < 40) {
      error.textContent = "Please paste a longer message (at least a few lines) so the model has enough evidence to judge.";
      error.hidden = false;
      textarea.focus();
      return;
    }
    error.hidden = true;
    lastText = textarea.value;
    lastResult = analyzeOffer(lastText);
    render(lastResult, lastText);
    $("results").hidden = false;
    $("verdict-panel").scrollIntoView({ behavior: "smooth", block: "nearest" });
  }

  function render(result, text) {
    const panel = $("verdict-panel");
    panel.className = "panel verdict-panel level-" + result.level;
    $("gauge-score").textContent = result.risk;
    $("gauge-desc").textContent = "Scam risk score " + result.risk + " out of 100, " + result.level + " risk";
    const arcLength = 276.5; // pi * r (r=88) for the semicircle
    requestAnimationFrame(() => {
      $("gauge-arc").style.strokeDashoffset = String(arcLength * (1 - result.risk / 100));
      $("bar-ml").style.width = Math.round(result.mlProbability * 100) + "%";
      $("bar-rules").style.width = Math.round(result.ruleScore * 100) + "%";
    });
    $("bar-ml-value").textContent = Math.round(result.mlProbability * 100) + "%";
    $("bar-rules-value").textContent = Math.round(result.ruleScore * 100) + "%";
    renderVerdictAndChecklist(result);
    renderEvidence(result, text);
    renderSignals(result.signals);
    renderBreakdown(result.fired);
  }

  function renderVerdictAndChecklist(result) {
    const copy = COPY[lang];
    $("verdict-title").textContent = copy.verdicts[result.level].title;
    $("verdict-explain").textContent = copy.verdicts[result.level].explain;
    $("checklist-heading").textContent = copy.checklistTitle;
    $("checklist").innerHTML = copy.checklist[result.level]
      .map((item) => '<li><span class="box" aria-hidden="true">✓</span><span>' + item + "</span></li>")
      .join("");
  }

  function renderEvidence(result, text) {
    const cats = Array.from(new Set(result.matches.map((m) => m.category)));
    $("legend").innerHTML = cats.length
      ? cats.map((c) => '<span class="legend-item"><span class="legend-swatch" style="background:var(--sw-' + c + ')"></span>'
          + escapeHtml(CATEGORY_LABELS[c] || c) + "</span>").join("")
      : "";
    // Legend swatch colors mirror the <mark> palette in styles.css.
    const swatches = { fee: "#fca5a5", docs: "#fdba74", urgency: "#fde68a", pay: "#f9a8d4", nointerview: "#c4b5fd", contact: "#93c5fd", link: "#67e8f9", spam: "#fda4af", legit: "#6ee7b7" };
    document.querySelectorAll(".legend-swatch").forEach((el, i) => { el.style.background = swatches[cats[i]] || "#ccc"; });
    $("evidence-box").innerHTML = result.matches.length
      ? highlightEvidence(text, result.matches)
      : escapeHtml(text) + '\n\n<span class="evidence-none">No rule patterns matched in this text.</span>';
  }

  function signalRow(label, value, cls) {
    return "<div><dt>" + escapeHtml(label) + '</dt><dd class="' + (cls || "sig-neutral") + '">' + escapeHtml(value) + "</dd></div>";
  }

  function renderSignals(s) {
    const rows = [];
    if (s.companyMail.length) rows.push(signalRow("Sender email", s.companyMail.join(", ") + " (company domain)", "sig-ok"));
    if (s.freeMail.length) rows.push(signalRow("Sender email", s.freeMail.join(", ") + " (free mail)", "sig-risk"));
    if (!s.emails.length) rows.push(signalRow("Sender email", "Not found in text", "sig-warn"));
    rows.push(signalRow("Links", s.urls.length ? s.urls.join(", ") : "None found", s.shortUrls.length ? "sig-risk" : "sig-neutral"));
    if (s.shortUrls.length) rows.push(signalRow("Shortened links", s.shortUrls.length + " found — destination hidden", "sig-risk"));
    const channels = [s.hasWhatsApp && "WhatsApp", s.hasTelegram && "Telegram"].filter(Boolean);
    rows.push(signalRow("Chat-app contact", channels.length ? channels.join(" + ") : "Not mentioned", channels.length ? "sig-warn" : "sig-ok"));
    rows.push(signalRow("Phone numbers", s.phones.length ? s.phones.join(", ") : "None found", "sig-neutral"));
    const moneyText = s.money.length ? s.money.map((x) => x.raw).join(", ") : (s.lpa ? s.lpa + " LPA" : "No amounts found");
    rows.push(signalRow("Money mentioned", moneyText, "sig-neutral"));
    $("signals-list").innerHTML = rows.join("");
  }

  function renderBreakdown(fired) {
    if (!fired.length) {
      $("breakdown").innerHTML = '<p class="breakdown-empty">No rules fired. The score comes from the ML model alone — paste the sender address and links for a fuller check.</p>';
      return;
    }
    const sorted = fired.slice().sort((a, b) => Math.abs(b.points) - Math.abs(a.points));
    $("breakdown").innerHTML = sorted.map((f) => {
      const width = Math.min(100, Math.abs(f.points) / 36 * 100);
      const sign = f.points > 0 ? "+" : "";
      return '<div class="feature-row"><div class="feature-top"><span class="feature-name">'
        + escapeHtml(f.label) + (f.matchCount > 1 ? ' <span class="sig-neutral">×' + f.matchCount + "</span>" : "")
        + '</span><span class="feature-points ' + (f.points > 0 ? "points-pos" : "points-neg") + '">'
        + sign + f.points + ' pts</span></div><p class="feature-why">' + escapeHtml(f.why) + '</p>'
        + '<div class="feature-track"><div class="feature-fill ' + (f.points > 0 ? "fill-pos" : "fill-neg")
        + '" style="width:' + width + '%"></div></div></div>';
    }).join("");
  }
}

/* Node export for tests (ignored in the browser). */
if (typeof module !== "undefined" && module.exports) {
  module.exports = {
    mulberry32, buildCorpus, tokenize, trainNaiveBayes,
    naiveBayesScamProbability, evaluateHeldOut, extractSignals,
    scoreRules, analyzeOffer, highlightEvidence, escapeHtml, SAMPLES, RULES,
  };
}
