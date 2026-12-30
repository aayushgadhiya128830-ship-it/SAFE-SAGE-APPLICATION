package com.safesage.user.risk;

import java.net.URLDecoder;
import java.text.Normalizer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Collection;
import java.util.HashMap;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Deterministic, offline detection engine (pure Java). Every result carries evidence, the checks that ran,
 * the checks that did NOT run, and a verdict. "No indicators found" is never presented as "safe".
 */
public final class RiskEngine {
    private RiskEngine() {}

    /** Analysis limits: bounded work per scan, whatever another app shares with us. */
    public static final int MAX_TEXT_CHARS = 5000, MAX_URL_CHARS = 2048, MAX_ID_CHARS = 120;

    private static String cap(String in, int max) {
        String s = in == null ? "" : in;
        return s.length() > max ? s.substring(0, max) : s;
    }

    /** A result that says the scan could not be completed (never a "clean" one). */
    public static RiskResult scanFailed(String kind, String why) { return failed(kind, why); }

    static RiskResult failed(String kind, String why) {
        RiskResult r = new RiskResult();
        r.kind = kind;
        r.verdict = RiskResult.Verdict.SCAN_FAILED;
        r.status = "FAILED";
        r.confidence = "LOW";
        r.category = "Scan failed";
        r.explanation = "The scan could not be completed (" + why + "). Nothing was concluded about this content; treat it with normal caution.";
        r.checksSkipped.add("All checks: " + why);
        r.actions.add("Do not rely on this result. Verify the content through an official channel.");
        r.finishedAt = System.currentTimeMillis();
        return r;
    }

    private static volatile List<String[]> remote = new ArrayList<>();

    /** Admin-published patterns: {value(lowercase), severity}. */
    public static void setRemotePatterns(List<String[]> p) { remote = new ArrayList<>(p); }

    // ====================================================================== signals

    private static final class Sig {
        final String id; final Pattern p; final int w; final char cls; final String text, cat, persona, tactics; final boolean strong;
        Pattern guard;
        Sig(String id, String re, int w, char cls, String text, String cat, String persona, String tactics, boolean strong) {
            this.id = id; this.p = Pattern.compile(re, Pattern.CASE_INSENSITIVE); this.w = w; this.cls = cls;
            this.text = text; this.cat = cat; this.persona = persona; this.tactics = tactics; this.strong = strong;
        }
        Sig guard(String re) { this.guard = Pattern.compile(re); return this; }
        boolean matches(String body) {
            Matcher m = p.matcher(body);
            while (m.find()) {
                if (guard != null) {
                    int st = Math.max(0, m.start() - 18);
                    if (guard.matcher(body.substring(st, m.start())).find()) continue;
                }
                return true;
            }
            return false;
        }
    }

    private static final String AMT = "(rs\\.?|inr|\\u20b9|usdt|btc|bitcoin|amount|money|fee|fine|charges?|deposit|tax|gst)";

    private static final Sig[] SIGS = {
        // ---- pretext / impersonation (P)
        new Sig("P-AUTH", "digital arrest|\\bcbi\\b|cyber ?cell|cyber ?crime (branch|police|cell)|narcotics|customs (officer|department)|enforcement directorate|\\bpolice\\b|arrest warrant|money laundering|case (is |has been )?registered|under arrest|\\bcourt\\b",
                14, 'P', "Claims to be police / cyber cell / CBI / customs / court", "Digital arrest scam", "Authority Impersonator", "Authority,Fear", false),
        new Sig("P-BRAND", "\\b(sbi|yono|hdfc|icici|axis bank|kotak|pnb|punjab national|bank of baroda|rbi|npci|paytm|phonepe|google pay|gpay|amazon|flipkart|netflix|jio|airtel|lic|fastag|income tax|epfo|uidai)\\b",
                6, 'P', "Mentions a bank / brand that scammers commonly impersonate", "Bank impersonation", "Fake Bank Officer", "Authority", false),
        new Sig("P-KYC", "\\bkyc\\b|pan (card|number)|aadhaa?r",
                8, 'P', "KYC / ID update pretext", "KYC fraud", "KYC Update Fraudster", "Fear", false),
        new Sig("P-SUPPORT", "customer (care|support)|support team|security team|technical support|tech support|help ?desk|\\bexecutive\\b|bank officer|head office|microsoft support",
                8, 'P', "Claims to be customer care / support / an officer", "Fake support", "Authority Impersonator", "Authority", false),
        new Sig("P-GOVT", "government scheme|subsidy|scholarship|tax refund|pm kisan|free ration",
                8, 'P', "Government-scheme or refund pretext", "Government scheme scam", "Authority Impersonator", "Greed", false),
        // ---- threat / consequence (T)
        new Sig("T-LOCK", "\\b(blocked|block|suspended|suspend|deactivated|deactivate|frozen|freeze|closed|closure|disconnected|disconnect|terminated|locked)\\b|will be cut|band ho jayega|block ho jayega|kat jayega|kat jaayega|cut jayega|band kar",
                8, 'T', "Threatens blocking, suspension or disconnection", "Account block threat", "Fake Bank Officer", "Fear", false),
        new Sig("T-RISK", "\\barrest(ed)?\\b|\\bjail\\b|legal action|penalty|\\bfined?\\b|prosecut|compromised|hacked|\\bvirus\\b|unauthori[sz]ed|suspicious login|expire[sd]?\\b",
                8, 'T', "Threat of penalty, arrest, hacking or expiry", "Fear tactic", "", "Fear", false),
        // ---- urgency (U)
        new Sig("U-URGENT", "\\burgent(ly)?\\b|immediately|right now|\\basap\\b|within \\d{1,3} ?(minutes?|mins?|hours?|hrs?)|last (warning|chance|notice|reminder)|final (notice|warning)|tonight|turant|abhi|jaldi|aaj raat|aaj hi|do not ignore",
                6, 'U', "Artificial urgency / deadline", "Pressure tactic", "", "Urgency", false),
        // ---- demands (D)
        new Sig("D-OTP", "\\b(share|send|tell|give|read ?out|provide|forward|reply( with)?|bhejo|batao|dictate)\\b[^.?!]{0,30}\\b(otp|pin|cvv|password|passcode|verification code|security code|9[- ]digit code|code)\\b|\\b(otp|pin|cvv)\\b[^.?!]{0,15}\\b(bhejo|batao|share karo)\\b",
                35, 'D', "Asks you to share an OTP / PIN / CVV / code", "Credential theft", "Fake Bank Officer", "Authority", true),
        new Sig("D-REMOTE", "anydesk|teamviewer|quick ?support|rustdesk|alpemix|remote access|screen ?shar",
                30, 'D', "Asks you to install / use a remote-access tool", "Remote access fraud", "Remote-Access Scammer", "Authority", true),
        new Sig("D-QR", "scan[^.?!]{0,25}\\bqr\\b[^.?!]{0,50}(receive|accept|cashback|refund|pin)|\\bqr\\b[^.?!]{0,40}scan[^.?!]{0,40}(receive|accept|pin)|(receive|accept)[^.?!]{0,30}\\b(upi )?pin\\b|\\bpin\\b[^.?!]{0,30}\\b(receive|accept)\\b|collect request",
                30, 'D', "QR / PIN trick to \"receive\" money (you only enter a PIN to PAY)", "UPI fraud", "Fake Bank Officer", "Greed", true),
        new Sig("D-SAFEACCT", "\\b(move|transfer|shift|send)\\b[^.?!]{0,40}\\b(safe|secure|rbi|government|verification|temporary)\\b[^.?!]{0,10}\\baccount\\b",
                30, 'D', "Asks you to move money to a \"safe\" / RBI / verification account", "Digital arrest scam", "Authority Impersonator", "Authority,Fear", true),
        new Sig("D-PAY", "\\b(pay|send|transfer|deposit|remit)\\b[^.?!]{0,35}" + AMT + "|\\b(processing|registration|security|clearance|delivery|handling|release|joining|gst|customs) (fee|charges?|deposit|amount)\\b",
                22, 'D', "Demands a payment / fee / transfer", "Payment demand", "", "Urgency", false).guard("\\b(i|we)(\\s+will|'ll|\\s+shall|\\s+can|\\s+am going to)?\\s*$"),
        new Sig("D-DOCS", "\\b(send|share|provide|submit|give|upload)\\b[^.?!]{0,30}\\b(aadhaa?r|pan( card)?|bank (details|account( number)?)|card (number|details)|selfie|passport|account details|debit card)\\b",
                25, 'D', "Asks for ID or bank details", "Identity theft", "", "Authority", true),
        new Sig("D-APK", "\\.apk\\b|install (this |the )?(app|apk)|download[^.?!]{0,20}apk|app from this link",
                22, 'D', "Asks you to install an app / APK from a link", "Malware", "Malware Distributor", "Urgency", false),
        new Sig("D-CALL", "\\b(call|contact|dial|speak to|whatsapp)\\b[^.?!]{0,40}\\b(now|immediately|officer|executive|team|us on|this number|number)\\b|\\bcall (kare|karo|kijiye)\\b",
                10, 'D', "Pushes you to call / contact someone now", "Pressure tactic", "", "Urgency", false),
        new Sig("D-LINK", "\\b(click|tap|open|visit|login|log in|verify|update|claim|recharge|renew)\\b[^.?!]{0,25}\\b(link|here|below|http|url|now)\\b",
                8, 'D', "Pushes you to click a link / verify / update now", "Phishing", "Phishing Link Sender", "Urgency", false),
        // ---- bait (B)
        new Sig("B-WIN", "\\b(you (have )?won|winner|lucky draw|lottery|jackpot|prize|crore)\\b|congratulations[^.!]{0,40}\\b(won|win|winner|lucky)\\b|selected for (a )?(gift|prize|reward|scholarship)",
                14, 'B', "Prize / lottery / winner bait", "Lottery / refund scam", "Lottery/Refund Scammer", "Greed", false),
        new Sig("B-FREE", "\\bfree\\b|reward points?|cashback|\\bbonus\\b|\\bgift\\b|refund (pending|approved)|inaam",
                6, 'B', "Free gift / reward / cashback bait", "Reward bait", "", "Greed", false),
        new Sig("B-RETURNS", "guaranteed|assured|risk[- ]free|no risk|double your (money|investment)|daily (profit|returns?|income)|\\b\\d{1,6} ?(%|percent) (daily|weekly|monthly)|returns? in \\d{1,4} days|doubling|10x|multiply your",
                24, 'B', "Guaranteed / unrealistic returns promised", "Investment fraud", "Investment Guru", "Greed", true),
        new Sig("B-INVEST", "invest[^.?!]{0,25}(rs\\.?|\\u20b9|inr)\\s?[\\d,]{1,12}[^.?!]{0,50}(get|receive|earn|return|back)[^.?!]{0,20}(rs\\.?|\\u20b9|inr)\\s?[\\d,]{1,12}",
                24, 'B', "\"Invest X, get Y\" promise", "Investment fraud", "Investment Guru", "Greed", true),
        new Sig("B-EARN", "earn[^?]{0,40}(rs\\.?|\\u20b9|inr)?\\s?[\\d,]{1,12}[^?]{0,25}(daily|per day|per task|a day|weekly|per hour|every day)|work from home|part[- ]?time|online reviewer|like (and|&) (subscribe|share)|task[- ]based|prepaid task|(rate|review(ing)?) (hotels|products)|per task",
                14, 'B', "Easy-money job / task wording", "Job / advance-fee scam", "Job/Task Fraudster", "Greed", false),
        new Sig("B-LOAN", "loan[^.?!]{0,30}(approved|sanctioned|instant|instantly|pre-?approved)|no (documents|cibil|collateral)|instant loan",
                14, 'B', "Instant loan without checks", "Loan scam", "Fake Bank Officer", "Greed", false),
        new Sig("B-CRYPTO", "bitcoin|\\bbtc\\b|\\busdt\\b|crypto|wallet address|giveaway",
                8, 'B', "Crypto / giveaway wording", "Crypto scam", "Romance/Crypto Fraudster", "Greed", false),
        new Sig("P-ARMY", "\\b(army|cisf|crpf|bsf|air ?force|navy)\\b[^.?!]{0,30}\\b(officer|posted|transfer|jawan)\\b",
                10, 'P', "Claims to be an army / paramilitary officer (classic marketplace scam)", "Marketplace advance scam", "Fake buyer", "Authority", false),
        new Sig("B-GROUP", "join (our|the|my)?[^.?!]{0,25}(telegram|whatsapp|trading|investment|vip)[^.?!]{0,15}(group|channel)|trading group|vip group|tips? group|join whatsapp|join telegram|\\bdm me\\b|inbox me",
                10, 'B', "Pushes you to join a private trading / earning group", "Investment fraud", "Investment Guru", "Isolation,Greed", false),
        new Sig("B-EASY", "no (experience|interview|skills?) (needed|required)",
                12, 'B', "Too-easy job conditions", "Job / advance-fee scam", "Job/Task Fraudster", "Greed", false),
        new Sig("X-DISPUTE", "(debited|deducted|charged|transaction of|payment of)[^?!]{0,90}(if (it|this) (was )?not you|if you (did not|didn'?t)|not authori[sz]ed|dispute|cancel)[^?!]{0,40}(call|contact|click|press)",
                24, 'X', "Fake debit alert asking you to call or click to dispute", "Fake transaction alert", "Fake Bank Officer", "Fear,Urgency", true),
        new Sig("P-ILLEGAL", "illegal (sim|activity|transaction|parcel|items?)|linked to (illegal|money|drug|terror)|irregular activity",
                14, 'P', "Claims your ID / account is linked to illegal activity", "Digital arrest scam", "Authority Impersonator", "Fear,Authority", false),
        new Sig("X-TECHSUPPORT", "microsoft (certified )?(technician|support|engineer)|\\btrojans?\\b|malware detected|detected \\d{1,3} (virus|trojans?|threats?)|your (computer|pc|system|device) (is|has been) (infected|compromised|blocked)",
                16, 'X', "Fake tech-support / virus warning", "Tech-support scam", "Remote-Access Scammer", "Fear,Urgency", false),
        new Sig("F-FAMILY2", "(accident|hospital|emergency|in trouble)[^?!]{0,80}(upi|paisa|paise|transfer|bhej|send)[^?!]{0,40}(\\d{3,6}|abhi|turant|urgent)|(accident|hospital|emergency|in trouble)[^?!]{0,80}\\d{3,6}[^?!]{0,20}(upi|paisa|paise|transfer|bhej)",
                24, 'F', "Relative in trouble asking for urgent money", "Family emergency scam", "Voice / impersonation scam", "Fear,Urgency", true),
        new Sig("B-PASSIVE", "passive income|\\b\\d{1,4} ?k (weekly|daily|monthly)|make \\d{1,4}[- ]?\\d{0,4} ?k|\\bhrs? a day\\b|earn[^.?]{0,30}(weekly|daily|monthly)",
                14, 'B', "Unrealistic earning claims", "Job / advance-fee scam", "Job/Task Fraudster", "Greed", false),
        // ---- secrecy / isolation (S)
        new Sig("S-SECRET", "don'?t tell (anyone|anybody|mom|dad|family)|do not tell|keep (this|it|the call)\\b[^.?!]{0,15}\\b(secret|confidential)|don'?t disconnect|do not disconnect|do not hang up|don'?t hang up|do not cut the call|stay on (the |this |your )?(call|video|line)|do not share this message|kisi ko mat batana|without informing",
                22, 'S', "Secrecy / isolation pressure (do not tell anyone, stay on the call)", "Coercion", "Authority Impersonator", "Isolation,Fear", true),
        // ---- family emergency (F)
        new Sig("F-FAMILY", "(new number|phone (is )?(broke|broken|lost|stolen|damaged)|lost my phone|changed my number|in trouble|accident|hospital|stuck)[^.?!]{0,100}\\b(send|transfer|pay)\\b[^.?!]{0,40}(rs\\.?|\\u20b9|inr|money|amount|urgent|urgently)",
                24, 'F', "Relative in trouble asking for urgent money", "Family emergency scam", "Voice / impersonation scam", "Fear,Urgency", true),
        // ---- other pretexts (X)
        new Sig("X-PARCEL", "(parcel|courier|package|shipment|consignment)[^.?!]{0,60}(held|seized|illegal|contraband|drugs|customs|clearance|narcotics|passport)",
                16, 'X', "Courier / parcel pretext (held, illegal items, customs fee)", "Courier scam", "Fake Courier Agent", "Fear,Urgency", false),
        new Sig("X-SIM", "\\bsim\\b[^.?!]{0,30}\\b(block|deactivat|suspend|expire|disconnect)|press 9|verification code to continue",
                18, 'X', "SIM-block pretext", "SIM block scam", "Fake Bank Officer", "Fear", false),
        new Sig("X-UTILITY", "(electricity|bijli|power|gas|water|broadband|dth|bill)[^.?!]{0,50}(disconnect|cut|kat jayega|closed|unpaid|overdue|will be stopped|pending)",
                14, 'X', "Utility-disconnection pretext", "Utility bill scam", "Fake Bank Officer", "Fear,Urgency", false),
        new Sig("X-OTPMENTION", "\\b(otp|cvv|pin)\\b",
                4, 'M', "Mentions OTP / PIN / CVV", "Credential theft", "", "", false),
    };

    private static final Sig[] OFFER_SIGS = {
        new Sig("O-CHAT", "telegram|whatsapp (group|only)|dm me",
                12, 'B', "Recruitment / investing only via Telegram or WhatsApp", "Fake job / investment", "Job/Task Fraudster", "Isolation", false),
        new Sig("O-SLOTS", "limited (slots|seats|time)|hurry|only \\d{1,3} (slots|seats) left|join (now|today)",
                12, 'U', "Pressure to join quickly", "Fake job / investment", "Investment Guru", "Urgency", false),
    };

    private static final Pattern[] ADVICE = {
        Pattern.compile("\\b(never|do not|don'?t|should not|shouldn'?t)\\b[^.?!]{0,15}\\b(share|disclose|give|reveal|tell|provide)\\b[^.?!]{0,40}\\b(otp|pin|cvv|password|passcode|code|card details|account details|details)\\b"),
        Pattern.compile("\\b(never|will never|does not|doesn'?t|do not)\\b[^.?!]{0,20}\\b(ask|asks|call|calls)\\b[^.?!]{0,40}\\b(otp|pin|password|account details|details|fee|money)\\b"),
        Pattern.compile("\\b(no|never|zero|without)\\b[^.?!]{0,25}\\b(fee|fees|charges?)\\b"),
        Pattern.compile("call the number on the back of your card|ignore if already paid|no action needed|report suspicious calls|stay safe|beware of"),
    };
    private static final Pattern TXN_ALERT = Pattern.compile("\\b(credited|debited|avl bal|available balance|a/c|acct|ending \\d{4}|xx\\d{3,4}|successful|successfully|has been (processed|shipped|delivered|credited|activated|completed)|validity \\d+ days)\\b");
    private static final Pattern OFFICIAL = Pattern.compile("\\b(official|authori[sz]ed)\\b[^.?!]{0,15}\\b(app|website|portal|site|careers page|centres?|channel)\\b");
    private static final Pattern SENTENCE_SPLIT = Pattern.compile("(?<=[.!?])\\s+|\\n+");
    private static final Pattern LINK_IN_TEXT = Pattern.compile(
            "(https?://[^\\s]+|www\\.[^\\s]+|\\b(?:[a-z0-9][a-z0-9-]{0,40}\\.){1,6}(?:com|in|net|org|co|info|online|site|link|live|app|xyz|top|click|loan|tk|ml|ga|cf|gq|work|zip|mov|rest|icu|cyou|buzz|monster|cam|sbs|shop|store|vip|club)\\b(?:/[^\\s]*)?)",
            Pattern.CASE_INSENSITIVE);

    // ====================================================================== normalisation

    /** Lower-cases, removes zero-width characters, undoes simple obfuscation (0tp, k y c) and SMS shorthand. */
    static String normalize(String in) {
        String s = Normalizer.normalize(in == null ? "" : in, Normalizer.Form.NFKC);
        s = s.replaceAll("[\\u200B-\\u200F\\u2060\\uFEFF]", "").toLowerCase(Locale.ROOT);
        Matcher m = Pattern.compile("[a-z0-9@$]{2,12}").matcher(s);
        StringBuffer sb = new StringBuffer();
        while (m.find()) {
            String t = m.group();
            boolean hasLetter = t.matches(".*[a-z].*"), hasSub = t.matches(".*[03457@$].*");
            if (hasLetter && hasSub && t.replaceAll("[^a-z]", "").length() >= 2) {
                t = t.replace('0', 'o').replace('3', 'e').replace('4', 'a').replace('5', 's').replace('7', 't')
                        .replace('@', 'a').replace('$', 's');
            }
            m.appendReplacement(sb, Matcher.quoteReplacement(t));
        }
        m.appendTail(sb);
        s = sb.toString();
        s = s.replaceAll("\\bur\\b", "your").replaceAll("\\bu\\b", "you").replaceAll("\\bpls\\b|\\bplz\\b", "please")
                .replaceAll("a/c\\b|\\bacct\\b", "account").replaceAll("\\bexec\\b", "executive").replaceAll("\\btxn\\b", "transaction")
                .replaceAll("\\bpwd\\b", "password").replaceAll("\\br\\b", "are");
        Matcher sp = Pattern.compile("(?<![a-z])((?:[a-z] ){2,12}[a-z])(?![a-z])").matcher(s);
        sb = new StringBuffer();
        while (sp.find()) sp.appendReplacement(sb, Matcher.quoteReplacement(sp.group(1).replace(" ", "")));
        sp.appendTail(sb);
        return sb.toString();
    }

    // ====================================================================== context + helpers

    private static final class Ctx {
        final RiskResult r = new RiskResult();
        int score = 0;
        boolean confirmed = false;
        String cat = null; int best = 0; String persona = "";
        final LinkedHashSet<String> tactics = new LinkedHashSet<>();

        Ctx(String kind) { r.kind = kind; }

        void add(String source, int pts, String text) {
            score += pts;
            r.addEvidence(source, pts >= 22 ? "HIGH" : pts >= 12 ? "MEDIUM" : pts > 0 ? "LOW" : "INFO", text);
        }
        void info(String source, String text) { r.addEvidence(source, "INFO", text); }
        void category(int weight, String c, String p, String t) {
            if (weight > best && c != null && !c.isEmpty()) { best = weight; cat = c; }
            if (p != null && !p.isEmpty() && weight >= best) persona = p;
            for (String x : t.split(",")) if (!x.isEmpty()) tactics.add(x);
        }
    }

    private static String joinSet(Collection<String> items) {
        StringBuilder sb = new StringBuilder();
        for (String s : items) { if (sb.length() > 0) sb.append(", "); sb.append(s); }
        return sb.toString();
    }

    public static String joinList(Collection<String> items) { return joinSet(items); }

    private static int remoteHits(Ctx c, String... candidates) {
        for (String[] p : remote) {
            if (p[0].length() < 4) continue;
            for (String cand : candidates) {
                if (cand != null && cand.contains(p[0])) {
                    int sev;
                    try { sev = Integer.parseInt(p[1]); } catch (Exception e) { sev = 40; }
                    c.confirmed = true;
                    c.add("ADMIN_INTEL", sev, "Matches a SafeSage moderator-verified threat entry (\"" + p[0] + "\")");
                    return sev;
                }
            }
        }
        return 0;
    }

    // ====================================================================== text / offers

    public static RiskResult analyzeText(String input) { return safeText(input, false); }

    public static RiskResult analyzeOffer(String input) { return safeText(input, true); }

    private static RiskResult safeText(String input, boolean offer) {
        try {
            return analyzeText(input, offer);
        } catch (StackOverflowError | RuntimeException e) {
            return failed(offer ? "offer" : "text", e.getClass().getSimpleName());
        }
    }

    private static RiskResult analyzeText(String input, boolean offer) {
        boolean truncated = input != null && input.length() > MAX_TEXT_CHARS;
        String original = cap(input, MAX_TEXT_CHARS);
        Ctx c = new Ctx(offer ? "offer" : "text");
        String norm = normalize(original);

        // 1) sentences that are SAFETY ADVICE ("never share your OTP") are not scored as scams
        StringBuilder body = new StringBuilder();
        int advice = 0;
        for (String sentence : SENTENCE_SPLIT.split(norm)) {
            boolean isAdvice = false;
            for (Pattern a : ADVICE) if (a.matcher(sentence).find()) { isAdvice = true; break; }
            if (isAdvice) advice++; else body.append(sentence).append(". ");
        }
        String text = body.toString();
        if (truncated) { c.r.checksSkipped.add("Characters after the first " + MAX_TEXT_CHARS + " were not analysed"); c.info("RULE", "Only the first " + MAX_TEXT_CHARS + " characters were analysed"); }
        c.r.checksRun.add("Scam-pattern rules (" + (SIGS.length + (offer ? OFFER_SIGS.length : 0)) + " signals, English + Hinglish)");
        c.r.checksRun.add("Obfuscation normalisation (0tp, k y c, zero-width characters)");
        c.r.checksRun.add("Safety-advice detection (\"never share your OTP\" is not scored as a scam)");

        // 2) match signals
        Map<Character, Integer> cls = new HashMap<>();
        Set<String> strongHits = new LinkedHashSet<>();
        List<Sig> sigs = new ArrayList<>(Arrays.asList(SIGS));
        if (offer) sigs.addAll(Arrays.asList(OFFER_SIGS));
        for (Sig s : sigs) {
            if (!s.matches(text)) continue;
            int pts = s.w;
            int cur = cls.containsKey(s.cls) ? cls.get(s.cls) : 0;
            int cap = capFor(s.cls);
            pts = Math.min(pts, Math.max(0, cap - cur));
            if (pts <= 0 && s.cls != 'M') continue;
            cls.put(s.cls, cur + pts);
            c.add("RULE", pts, s.text);
            c.category(s.w, s.cat, s.persona, s.tactics);
            if (s.strong) strongHits.add(s.id);
        }

        // 3) combinations
        int demand = cls.containsKey('D') ? cls.get('D') : 0;
        int contexts = 0;
        for (char k : new char[]{'P', 'T', 'U', 'B', 'S', 'F', 'X'}) if (cls.containsKey(k)) contexts++;
        if (demand >= 8 && contexts >= 1) c.add("RULE", 15, "A request (pay / share / click / call) is combined with a pretext, threat, bait or pressure");
        if (contexts + (demand >= 8 ? 1 : 0) >= 3) c.add("RULE", 8, "Several scam tactics combined (" + joinSet(c.tactics) + ")");

        // 4) links inside the text (full URLs and bare domains; e-mail addresses are skipped)
        Matcher um = LINK_IN_TEXT.matcher(original);
        int links = 0;
        while (um.find() && links < 3) {
            if (um.start() > 0 && original.charAt(um.start() - 1) == '@') continue;
            links++;
            RiskResult ur = analyzeUrl(um.group());
            if (ur.score >= 25) {
                int pts = (int) Math.round(ur.score * 0.6);
                c.add("RULE", pts, "Contains a risky link: " + cut(um.group(), 40));
                c.category(pts, ur.category, "Phishing Link Sender", "Urgency");
                if (ur.verdict == RiskResult.Verdict.CONFIRMED_THREAT) c.confirmed = true;
            }
        }
        if (links > 0) c.r.checksRun.add("Link analysis inside the message (" + links + " link(s))");

        // 5) admin threat intel
        remoteHits(c, norm);
        c.r.checksRun.add("SafeSage moderator-verified threat list");

        // 6) legitimate-context signals (only when there is no strong scam signal)
        if (strongHits.isEmpty() && !c.confirmed) {
            int neg = 0;
            if (advice > 0) { neg += Math.min(12, advice * 4); c.info("RULE", "Contains safety advice (e.g. never share your OTP)"); }
            if (links == 0 && OFFICIAL.matcher(norm).find()) { neg += 6; c.info("RULE", "Points to an official channel"); }
            if (TXN_ALERT.matcher(norm).find()) { neg += 8; c.info("RULE", "Looks like a standard transaction notification"); }
            c.score = Math.max(0, c.score - neg);
        }

        c.r.checksSkipped.add("Sender identity (cannot be verified from message text)");
        c.r.checksSkipped.add("Online reputation of the sender / number (needs an intelligence service)");
        return finish(c, c.cat == null ? "No clear scam pattern" : c.cat, true, !strongHits.isEmpty());
    }

    private static int capFor(char k) {
        switch (k) {
            case 'T': return 16;
            case 'U': return 12;
            case 'P': return 26;
            case 'B': return 34;
            case 'S': return 30;
            case 'F': return 30;
            case 'X': return 30;
            case 'M': return 4;
            default: return 200;
        }
    }

    // ====================================================================== URLs

    private static final Set<String> SHORTENERS = new HashSet<>(Arrays.asList(
            "bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rb.gy", "shorturl.at", "t.ly", "ow.ly", "buff.ly", "tiny.cc"));
    private static final Set<String> RISKY_TLDS = new HashSet<>(Arrays.asList(
            "xyz", "top", "click", "loan", "tk", "ml", "ga", "cf", "gq", "work", "zip", "mov", "rest", "icu", "cyou", "buzz", "monster", "cam", "sbs"));
    /** Banks and government: an exact match (or subdomain) of these is the real organisation. */
    private static final String[] OFFICIAL_DOMAINS = {"gov.in", "nic.in", "npci.org.in", "sbi.co.in", "onlinesbi.sbi", "sbi.bank.in",
            "hdfcbank.com", "icicibank.com", "axisbank.com", "kotak.com", "pnbindia.in", "bankofbaroda.in", "irctc.co.in", "phonepe.com",
            "paytm.com", "uidai.gov.in", "incometax.gov.in", "cybercrime.gov.in", "rbi.org.in", "epfindia.gov.in"};
    /** Big platforms: the domain is real, but individual pages (forms, docs, sites) can still be malicious. */
    private static final String[] PLATFORM_DOMAINS = {"google.com", "microsoft.com", "microsoftonline.com", "live.com", "office.com",
            "apple.com", "icloud.com", "amazon.in", "amazon.com", "amazonaws.com", "flipkart.com", "github.com", "wikipedia.org",
            "youtube.com", "stackoverflow.com", "python.org", "marwadiuniversity.ac.in", "ac.in", "edu.in", "netflix.com", "paypal.com", "jio.com", "airtel.in"};

    private static final Map<String, String[]> BRANDS = new LinkedHashMap<>();
    static {
        BRANDS.put("sbi", new String[]{"sbi.co.in", "onlinesbi.sbi", "sbi.bank.in"});
        BRANDS.put("hdfc", new String[]{"hdfcbank.com"});
        BRANDS.put("hdfcbank", new String[]{"hdfcbank.com"});
        BRANDS.put("icici", new String[]{"icicibank.com"});
        BRANDS.put("icicibank", new String[]{"icicibank.com"});
        BRANDS.put("axis", new String[]{"axisbank.com"});
        BRANDS.put("kotak", new String[]{"kotak.com"});
        BRANDS.put("paytm", new String[]{"paytm.com"});
        BRANDS.put("phonepe", new String[]{"phonepe.com"});
        BRANDS.put("amazon", new String[]{"amazon.in", "amazon.com", "amazonaws.com"});
        BRANDS.put("google", new String[]{"google.com", "gmail.com", "youtube.com"});
        BRANDS.put("microsoft", new String[]{"microsoft.com", "microsoftonline.com", "live.com", "office.com"});
        BRANDS.put("microsoftonline", new String[]{"microsoftonline.com"});
        BRANDS.put("apple", new String[]{"apple.com", "icloud.com"});
        BRANDS.put("paypal", new String[]{"paypal.com"});
        BRANDS.put("netflix", new String[]{"netflix.com"});
        BRANDS.put("flipkart", new String[]{"flipkart.com"});
        BRANDS.put("irctc", new String[]{"irctc.co.in"});
        BRANDS.put("npci", new String[]{"npci.org.in"});
        BRANDS.put("uidai", new String[]{"uidai.gov.in"});
        BRANDS.put("incometax", new String[]{"incometax.gov.in"});
        BRANDS.put("fastag", new String[]{"npci.org.in", "netc.org"});
    }
    private static final Pattern IPV4 = Pattern.compile("^\\d{1,3}(\\.\\d{1,3}){3}$");
    private static final Pattern DOMAIN_WORDS = Pattern.compile("login|verify|secure|update|kyc|refund|reward|upi|claim|bonus", Pattern.CASE_INSENSITIVE);
    private static final Pattern PATH_WORDS = Pattern.compile("login|signin|sign-in|verify|update|secure|account|kyc|reward|claim|refund|confirm|webscr|auth", Pattern.CASE_INSENSITIVE);
    private static final Pattern SHORT_LURE = Pattern.compile("kyc|update|reward|gift|claim|refund|verify|free|win|offer|bonus|login|cashback|prize", Pattern.CASE_INSENSITIVE);
    private static final Pattern URL_PARTS = Pattern.compile("^([a-zA-Z][a-zA-Z0-9+.-]*)://([^/?#]*)([^?#]*)(?:\\?([^#]*))?(?:#.*)?$");

    private static final class Parsed {
        String scheme = "", authority = "", host = "", path = "", query = "";
    }

    private static Parsed parse(String raw) {
        String s = raw.matches("(?i)^[a-z][a-z0-9+.-]*://.*") ? raw : "http://" + raw;
        Parsed p = new Parsed();
        Matcher m = URL_PARTS.matcher(s);
        if (!m.matches()) return p;
        p.scheme = m.group(1).toLowerCase(Locale.ROOT);
        p.authority = m.group(2) == null ? "" : m.group(2);
        p.path = m.group(3) == null ? "" : m.group(3).toLowerCase(Locale.ROOT);
        p.query = m.group(4) == null ? "" : m.group(4);
        String host = p.authority;
        int at = host.lastIndexOf('@');
        if (at >= 0) host = host.substring(at + 1);
        int colon = host.lastIndexOf(':');
        if (colon >= 0 && host.indexOf(']') < colon && host.substring(colon + 1).matches("\\d*")) host = host.substring(0, colon);
        p.host = host.toLowerCase(Locale.ROOT);
        return p;
    }

    /** Host part of a URL (lower-case), or "" when it cannot be parsed. */
    public static String hostOf(String url) { return parse(url == null ? "" : url.trim()).host; }

    public static String schemeOf(String url) { return parse(url == null ? "" : url.trim()).scheme; }

    public static boolean isShortener(String host) { return SHORTENERS.contains(host); }

    private static String queryParam(String query, String key) {
        for (String kv : query.split("&")) {
            int eq = kv.indexOf('=');
            if (eq > 0 && kv.substring(0, eq).equals(key)) {
                try { return URLDecoder.decode(kv.substring(eq + 1), "UTF-8"); }
                catch (Exception e) { return kv.substring(eq + 1); }
            }
        }
        return null;
    }

    private static boolean underAny(String host, String[] domains) {
        for (String d : domains) if (host.equals(d) || host.endsWith("." + d)) return true;
        return false;
    }

    private static int levenshtein(String a, String b) {
        int[] prev = new int[b.length() + 1], cur = new int[b.length() + 1];
        for (int j = 0; j <= b.length(); j++) prev[j] = j;
        for (int i = 1; i <= a.length(); i++) {
            cur[0] = i;
            for (int j = 1; j <= b.length(); j++) {
                int cost = a.charAt(i - 1) == b.charAt(j - 1) ? 0 : 1;
                cur[j] = Math.min(Math.min(cur[j - 1] + 1, prev[j] + 1), prev[j - 1] + cost);
            }
            int[] t = prev; prev = cur; cur = t;
        }
        return prev[b.length()];
    }

    private static String deLeet(String s) {
        return s.replace('0', 'o').replace('1', 'l').replace('3', 'e').replace('5', 's').replace('4', 'a');
    }

    public static RiskResult analyzeUrl(String input) {
        try {
            return analyzeUrlImpl(input);
        } catch (StackOverflowError | RuntimeException e) {
            return failed("url", e.getClass().getSimpleName());
        }
    }

    private static RiskResult analyzeUrlImpl(String input) {
        String raw = cap(input == null ? "" : input.trim(), MAX_URL_CHARS);
        Ctx c = new Ctx("url");
        Parsed u = parse(raw);
        if (u.host.isEmpty()) {
            c.add("RULE", 40, "Not a valid web address");
            c.r.checksRun.add("URL syntax check");
            return finish(c, "Invalid link", false, false);
        }
        c.r.checksRun.add("URL structure and lexical analysis");
        boolean official = underAny(u.host, OFFICIAL_DOMAINS), platform = underAny(u.host, PLATFORM_DOMAINS);

        if ("http".equals(u.scheme)) c.add("RULE", 15, "Connection is not encrypted (http)");
        if (IPV4.matcher(u.host).matches()) c.add("RULE", 30, "Uses a raw IP address instead of a domain name");
        boolean shortener = SHORTENERS.contains(u.host);
        if (shortener) c.add("RULE", 25, "Link shortener: the real destination is hidden until the link is expanded");
        if (u.host.contains("xn--")) c.add("RULE", 30, "Look-alike (punycode / homograph) domain");
        String tld = u.host.substring(u.host.lastIndexOf('.') + 1);
        if (RISKY_TLDS.contains(tld)) c.add("RULE", 20, "Domain ending in ." + tld + " is heavily abused for scams");
        if (u.host.split("\\.").length >= 5) c.add("RULE", 15, "Unusually many sub-domains");
        if (u.authority.contains("@")) c.add("RULE", 40, "Contains '@' so the visible name is not the real host");
        if (u.host.length() - u.host.replace("-", "").length() >= 3) c.add("RULE", 10, "Many hyphens in the domain");
        if (DOMAIN_WORDS.matcher(u.host).find() && !official && !platform) c.add("RULE", 15, "Security / reward words in the domain name");
        if (u.path.endsWith(".apk")) c.add("RULE", 35, "Downloads an Android APK file");
        if (raw.length() > 120) c.add("RULE", 8, "Very long link");
        if (!official && !platform && !shortener && PATH_WORDS.matcher(u.path + "?" + u.query).find())
            c.add("RULE", 8, "Credential-style path (login / verify / update / claim)");
        if (shortener && SHORT_LURE.matcher(u.path + "?" + u.query).find())
            c.add("RULE", 15, "Short link whose path suggests a reward / KYC / claim lure");

        // brand impersonation and look-alike spelling
        if (!official && !platform && !IPV4.matcher(u.host).matches()) {
            String brandHit = null, lookalike = null;
            for (String label : u.host.split("[.\\-]")) {
                if (label.length() < 3) continue;
                String d = deLeet(label);
                for (Map.Entry<String, String[]> b : BRANDS.entrySet()) {
                    String brand = b.getKey();
                    if (label.equals(brand) || d.equals(brand)) { if (brandHit == null && !underAny(u.host, b.getValue())) brandHit = brand; }
                    else if (brand.length() >= 5 && label.length() >= 5 && levenshtein(d, brand) == 1) {
                        if (lookalike == null && !underAny(u.host, b.getValue())) lookalike = brand;
                    }
                }
            }
            if (brandHit != null) { c.add("RULE", 30, "Uses the name \"" + brandHit + "\" on a domain that does not belong to it"); c.category(30, "Brand impersonation", "Phishing Link Sender", "Authority"); }
            else if (lookalike != null) { c.add("RULE", 30, "Domain looks like a misspelling of \"" + lookalike + "\""); c.category(30, "Look-alike domain", "Phishing Link Sender", "Authority"); }
        }

        remoteHits(c, raw.toLowerCase(Locale.ROOT), u.host);
        c.r.checksRun.add("SafeSage moderator-verified threat list");
        if (c.confirmed) { /* confirmed by admin intel */ }
        else if (official) { c.score = Math.min(c.score, 10); c.info("RULE", "Domain belongs to a bank / government site on SafeSage's official list (still check the spelling)"); }
        else if (platform) { c.score = Math.min(c.score, 10); c.info("RULE", "Well-known platform domain, but individual pages (forms, docs, sites) on it can still be malicious"); }

        c.r.checksSkipped.add("Domain age (needs a network lookup: use Deep check)");
        c.r.checksSkipped.add("TLS certificate validity (use Deep check)");
        c.r.checksSkipped.add("DNS resolution (use Deep check)");
        c.r.checksSkipped.add("Online reputation / blocklists (needs an intelligence service)");
        RiskResult r = finish(c, c.cat == null ? "Link" : c.cat, false, false);
        if (official && !c.confirmed && r.score < RiskLevel.MEDIUM_AT_DEFAULT) {
            r.verdict = RiskResult.Verdict.NO_INDICATORS;
            r.confidence = "MEDIUM";
        }
        if (r.score >= 30 && r.persona.isEmpty()) r.persona = "Phishing Link Sender";
        return r;
    }

    // ====================================================================== QR

    public static RiskResult analyzeQr(String payload) {
        try {
            return analyzeQrImpl(payload);
        } catch (StackOverflowError | RuntimeException e) {
            return failed("qr", e.getClass().getSimpleName());
        }
    }

    private static RiskResult analyzeQrImpl(String payload) {
        String p = cap(payload == null ? "" : payload.trim(), MAX_TEXT_CHARS);
        if (p.toLowerCase(Locale.ROOT).startsWith("upi://")) {
            Parsed u = parse(p);
            Ctx c = new Ctx("qr");
            c.r.checksRun.add("UPI payment-request parsing (payee, amount, parameters)");
            String pn = queryParam(u.query, "pn"), pa = queryParam(u.query, "pa"), am = queryParam(u.query, "am");
            c.add("RULE", 15, "This QR makes you PAY" + (pn != null ? " " + pn : "") + " - never scan a QR to receive money");
            if (pa == null || pa.isEmpty()) c.add("RULE", 30, "Payee address missing");
            if (pn == null || pn.trim().isEmpty()) c.add("RULE", 15, "Payee name missing");
            if (am != null && !am.isEmpty()) c.add("RULE", 5, "Amount is pre-filled: Rs " + am);
            remoteHits(c, p.toLowerCase(Locale.ROOT));
            c.r.checksRun.add("SafeSage moderator-verified threat list");
            c.r.checksSkipped.add("Payee identity: only your UPI app can show the registered name before you pay");
            RiskResult r = finish(c, "UPI payment QR", false, false);
            if (r.score >= 30) r.persona = "Fake Bank Officer";
            return r;
        }
        if (p.matches("(?i)^(https?://|www\\.).*")) {
            RiskResult r = analyzeUrl(p);
            r.kind = "qr";
            r.warnings.add(0, "QR codes can hide malicious links");
            r.evidence.add(0, new RiskResult.Evidence("RULE", "INFO", "QR codes can hide malicious links"));
            return r;
        }
        RiskResult r = analyzeText(p);
        r.kind = "qr";
        return r;
    }

    // ====================================================================== phone / UPI id

    private static final Set<String> UPI_HANDLES = new HashSet<>(Arrays.asList(
            "okhdfcbank", "okicici", "oksbi", "okaxis", "ybl", "ibl", "axl", "paytm", "apl", "upi", "sbi", "hdfcbank",
            "icici", "axisbank", "pnb", "boi", "cnrb", "uboi", "fbl", "idfcbank", "yesbank", "kotak", "airtel", "jio",
            "postbank", "freecharge", "pingpay", "indus", "rbl", "federal", "aubank", "dbs", "hsbc", "unionbank",
            "canarabank", "barodampay", "ptsbi", "pthdfc", "ptyes", "paytmbank", "csbpay", "ikwik", "yapl"));
    private static final Set<String> HIGH_RISK_CC = new HashSet<>(Arrays.asList(
            "92", "84", "62", "880", "855", "234", "233", "254", "63", "60", "95"));
    private static final Set<String> TWO_DIGIT_CC = new HashSet<>(Arrays.asList(
            "20", "27", "30", "31", "32", "33", "34", "36", "39", "40", "41", "43", "44", "45", "46", "47", "48", "49",
            "51", "52", "53", "54", "55", "56", "57", "58", "60", "61", "62", "63", "64", "65", "66", "81", "82", "84",
            "86", "90", "91", "92", "93", "94", "95", "98"));
    private static final Pattern UPI_ID = Pattern.compile("^[a-z0-9.\\-_]{2,64}@[a-z][a-z0-9]{1,31}$");
    private static final Pattern UPI_WORDS = Pattern.compile(
            "refund|support|care|helpdesk|kyc|customer|official|cashback|reward|lottery|prize|bank|service|verify|claim|offer|gift");

    /** Phone number or UPI ID (auto-detected by the "@"). */
    public static RiskResult analyzeIdentifier(String input) {
        try {
            String s = cap(input == null ? "" : input.trim(), MAX_ID_CHARS);
            return s.contains("@") ? analyzeUpiId(s) : analyzePhone(s);
        } catch (StackOverflowError | RuntimeException e) {
            return failed("identifier", e.getClass().getSimpleName());
        }
    }

    public static RiskResult analyzeUpiId(String input) {
        String s = input == null ? "" : input.trim().toLowerCase(Locale.ROOT);
        Ctx c = new Ctx("upi");
        c.r.checksRun.add("UPI ID format and handle check");
        if (!UPI_ID.matcher(s).matches()) {
            c.add("RULE", 40, "Not a valid UPI ID (expected name@bank)");
            return finish(c, "Invalid UPI ID", false, false);
        }
        int at = s.indexOf('@');
        String user = s.substring(0, at), handle = s.substring(at + 1);
        if (!UPI_HANDLES.contains(handle)) c.add("RULE", 20, "Unfamiliar UPI handle \"@" + handle + "\" - check the bank or app name");
        if (UPI_WORDS.matcher(user).find()) c.add("RULE", 35, "Username uses support / refund / reward style words");
        if (user.length() < 3) c.add("RULE", 10, "Very short username");
        remoteHits(c, s);
        c.r.checksRun.add("SafeSage moderator-verified threat list");
        c.r.checksSkipped.add("Account holder identity: only your UPI app can show the registered name");
        RiskResult r = finish(c, "UPI ID", false, false);
        if (r.score >= 30) r.persona = "Fake Bank Officer";
        r.actions.add(0, "Before paying, confirm the payee NAME shown by your UPI app is who you expect.");
        return r;
    }

    public static RiskResult analyzePhone(String input) {
        String raw = input == null ? "" : input.trim();
        Ctx c = new Ctx("phone");
        c.r.checksRun.add("Phone number format, country code and pattern check");
        boolean plus = raw.startsWith("+") || raw.startsWith("00");
        String digits = raw.replaceAll("[^0-9]", "");
        if (raw.startsWith("00") && digits.length() > 2) digits = digits.substring(2);
        if (digits.length() < 7 || digits.length() > 15) {
            c.add("RULE", 30, "Not a valid phone number length");
            return finish(c, "Invalid number", false, false);
        }
        String national = digits;
        boolean indian = false;
        if (plus) {
            if (digits.startsWith("91") && digits.length() == 12) { national = digits.substring(2); indian = true; }
            else {
                String cc = countryCode(digits);
                c.add("RULE", HIGH_RISK_CC.contains(cc) ? 35 : 20,
                        "International number (+" + cc + "). Scammers often call from abroad; Indian banks and agencies use Indian numbers");
            }
        } else if (digits.length() == 12 && digits.startsWith("91")) { national = digits.substring(2); indian = true; }
        else if (digits.length() == 11 && digits.startsWith("0")) { national = digits.substring(1); indian = true; }
        else if (digits.length() == 10) { indian = true; }
        else c.add("RULE", 10, "Unusual number format");

        if (indian && national.length() == 10) {
            if (national.startsWith("140")) c.add("RULE", 30, "140-series numbers are used by telemarketers and spam callers");
            else if (!national.matches("[6-9]\\d{9}")) c.add("RULE", 15, "Not a typical Indian mobile number (mobiles start with 6-9)");
        }
        if (national.matches("(\\d)\\1{6,}") || national.equals("1234567890") || national.equals("9876543210"))
            c.add("RULE", 30, "Looks like a fake / patterned number");
        if (remoteHits(c, digits) == 0) remoteHits(c, national);
        c.r.checksRun.add("SafeSage moderator-verified threat list");
        c.r.checksSkipped.add("Caller reputation / spam reports (needs an intelligence service)");
        RiskResult r = finish(c, "Phone number", false, false);
        if (r.score >= 30) r.persona = "Authority Impersonator";
        r.actions.add(0, "Banks, police and government agencies never ask for OTPs or money on a call. Hang up and call back on an official number.");
        return r;
    }

    private static String countryCode(String digits) {
        if (digits.startsWith("1") || digits.startsWith("7")) return digits.substring(0, 1);
        if (digits.length() >= 2 && TWO_DIGIT_CC.contains(digits.substring(0, 2))) return digits.substring(0, 2);
        return digits.length() >= 3 ? digits.substring(0, 3) : digits;
    }

    // ====================================================================== merge / helpers

    /** Combine rules + AI. The AI opinion can raise the score, never lower it, and is labelled as unverified. */
    public static RiskResult merge(RiskResult a, RiskResult b) {
        RiskResult r = new RiskResult();
        r.kind = a.kind;
        r.scanId = a.scanId;
        r.startedAt = a.startedAt;
        r.engine = a.engine + " + Claude (AI opinion)";
        r.score = Math.max(a.score, b.score);
        r.level = RiskLevel.fromScore(r.score);
        r.category = (b.score > a.score && !b.category.isEmpty()) ? b.category : a.category;
        r.persona = !a.persona.isEmpty() ? a.persona : b.persona;
        LinkedHashSet<String> t = new LinkedHashSet<>(a.tactics); t.addAll(b.tactics);
        r.tactics.addAll(t);
        for (RiskResult.Evidence e : a.evidence) r.addEvidence(e.source, e.severity, e.text);
        for (String w : b.warnings) r.addEvidence("AI", "INFO", "AI opinion (unverified): " + w);
        LinkedHashSet<String> ac = new LinkedHashSet<>(a.actions); ac.addAll(b.actions);
        r.actions.addAll(ac);
        r.checksRun.addAll(a.checksRun);
        r.checksRun.add("Claude AI second opinion (advisory, not verified)");
        r.checksSkipped.addAll(a.checksSkipped);
        r.explanation = b.explanation.isEmpty() ? a.explanation : b.explanation;
        r.source = "rules+ai";
        r.verdict = a.verdict;
        r.confidence = a.confidence;
        r.status = a.status;
        if (r.score >= RiskLevel.MEDIUM_AT_DEFAULT && r.verdict != RiskResult.Verdict.CONFIRMED_THREAT)
            r.verdict = RiskResult.Verdict.SUSPICIOUS;
        r.finishedAt = System.currentTimeMillis();
        return r;
    }

    public static String bullets(List<String> items) {
        StringBuilder sb = new StringBuilder();
        for (String s : items) {
            if (sb.length() > 0) sb.append('\n');
            sb.append("\u2022 ").append(s);
        }
        return sb.toString();
    }

    private static String cut(String s, int n) { return s.length() <= n ? s : s.substring(0, n) + "..."; }

    /** Final scoring, verdict, confidence and advice. */
    private static RiskResult finish(Ctx c, String cat, boolean textKind, boolean strong) {
        RiskResult r = c.r;
        r.score = Math.max(0, Math.min(100, c.score));
        r.level = RiskLevel.fromScore(r.score);
        r.category = cat;
        r.persona = c.persona;
        r.tactics.addAll(c.tactics);
        r.finishedAt = System.currentTimeMillis();

        if (c.confirmed) {
            r.verdict = RiskResult.Verdict.CONFIRMED_THREAT;
            r.confidence = "HIGH";
        } else if (r.level != RiskLevel.LOW) {
            r.verdict = RiskResult.Verdict.SUSPICIOUS;
            r.confidence = (strong && r.score >= 60) || r.score >= 80 ? "HIGH" : r.score >= 45 ? "MEDIUM" : "LOW";
        } else if (textKind) {
            r.verdict = RiskResult.Verdict.NO_INDICATORS;
            r.confidence = "LOW";
        } else {
            r.verdict = RiskResult.Verdict.INCONCLUSIVE;
            r.confidence = "LOW";
        }
        switch (r.level) {
            case LOW:
                r.actions.add("No known scam indicators matched, but this is NOT proof of safety.");
                r.actions.add("Never share OTP, PIN or CVV with anyone.");
                break;
            case MEDIUM:
                r.actions.add("Pause. Verify through the official app or website.");
                r.actions.add("Do not click links or share details yet.");
                break;
            default:
                r.actions.add("Do NOT pay, click, or share any code.");
                r.actions.add("Disconnect; contact the organisation on its official number.");
                r.actions.add("If money was lost, call 1930 or visit cybercrime.gov.in at once.");
        }
        int n = r.evidence.size();
        r.explanation = r.verdict == RiskResult.Verdict.NO_INDICATORS
                ? "No scam indicators matched in the checks that ran (" + r.checksRun.size() + "). This does NOT prove the content is safe: in our own testing these rules recognised only about half of unfamiliar scam wording. If it asks for money, codes or urgent action, verify it on an official channel anyway."
                : r.verdict == RiskResult.Verdict.INCONCLUSIVE
                ? "Only static checks ran, so the result is inconclusive. " + r.checksSkipped.size() + " check(s) could not be performed."
                : "Verdict " + r.verdict.label + " based on " + n + " piece(s) of evidence. Automated analysis - verify independently.";
        return r;
    }
}
