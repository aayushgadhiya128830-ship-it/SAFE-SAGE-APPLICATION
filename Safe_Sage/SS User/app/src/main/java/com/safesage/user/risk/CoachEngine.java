package com.safesage.user.risk;

import java.util.regex.Pattern;

/** Offline, rule-based "scam coach" replies. Used when AI is off or unavailable. Pure Java. */
public final class CoachEngine {
    private CoachEngine() {}

    private static final class Intent {
        final Pattern p; final String reply;
        Intent(String re, String reply) { this.p = Pattern.compile(re, Pattern.CASE_INSENSITIVE); this.reply = reply; }
    }

    private static final Intent[] INTENTS = {
        new Intent("digital arrest|\\bcbi\\b|police|customs|narcotics|arrest|video call.{0,20}(officer|police)|court",
            "STOP. This is a known digital-arrest scam pattern.\n"
          + "1. There is no 'digital arrest' in Indian law. Real police never demand money on a call.\n"
          + "2. Do NOT transfer money, share your screen or share OTPs.\n"
          + "3. Hang up, then tell a family member.\n"
          + "4. Call 1930 or report at cybercrime.gov.in."),
        new Intent("\\botp\\b|\\bcvv\\b|\\bpin\\b|verification code",
            "Banks never ask for OTPs, PINs or CVV. Do not share it.\n"
          + "Close the chat/call and phone your bank using the number on its official website or the back of your card."),
        new Intent("\\bkyc\\b|account.{0,20}(block|suspend|close)|pan|aadhaar|aadhar",
            "KYC / 'account will be blocked' messages are a common scam.\n"
          + "Do not click the link or call the number in the message. Open your bank's official app or visit the branch to check your KYC status."),
        new Intent("\\bqr\\b|scan|receive money|collect request|upi",
            "You only enter a UPI PIN to PAY - never to receive money.\n"
          + "If someone asks you to scan a QR or approve a 'collect request' to get money, decline it. Check the payee name before approving any payment."),
        new Intent("invest|returns?|profit|trading|crypto|bitcoin|double",
            "Guaranteed or very high returns are a red flag for investment fraud.\n"
          + "Do not pay or join groups that promise fixed profits. Verify the firm on SEBI's official website and never invest through unknown Telegram/WhatsApp links."),
        new Intent("job|internship|offer letter|registration fee|work from home|task",
            "Genuine employers do not charge registration or security fees.\n"
          + "Verify the company on its official website, never pay to get a job, and avoid 'tasks' that ask you to deposit money first."),
        new Intent("anydesk|teamviewer|remote|screen share|install app|apk",
            "Do not install remote-access apps or APK files sent by callers or messages.\n"
          + "They let scammers see your screen and OTPs. If you already installed one, uninstall it, turn on airplane mode and call your bank."),
        new Intent("lottery|prize|won|refund|reward",
            "Unexpected prizes, refunds and rewards that need a fee or a link are scams. Ignore and delete the message."),
        new Intent("parcel|courier|delivery|customs duty",
            "Fake courier messages ask you to pay a small fee or click a link. Track parcels only on the official courier app or website."),
        new Intent("lost money|already paid|sent money|transferred|got scammed|cheated",
            "Act fast:\n1. Call 1930 (National Cyber Crime Helpline) immediately.\n"
          + "2. Call your bank and ask them to freeze or flag the transaction.\n"
          + "3. File a complaint at cybercrime.gov.in and keep screenshots as evidence."),
        new Intent("family|voice|relative|son|daughter|grandson|emergency money",
            "Voice-clone scams copy a relative's voice. Hang up and call them back on their saved number.\n"
          + "Ask for your family Safe Word (set one in SafeSage > Safe Words) before sending any money."),
    };

    public static String reply(String message) {
        String m = message == null ? "" : message.trim();
        if (m.isEmpty()) return "Tell me what is happening and I'll guide you step by step.";
        for (Intent i : INTENTS) if (i.p.matcher(m).find()) return i.reply;
        RiskResult r = RiskEngine.analyzeText(m);
        if (r.score >= 30) {
            return "This looks risky (" + r.level.label().toLowerCase() + ": " + r.category + ").\n"
                 + RiskEngine.bullets(r.warnings) + "\nDo not pay, click or share codes. Verify using official contact details.";
        }
        return "I can't spot a clear scam pattern, but stay careful. Never share OTP/PIN, never pay to receive money, "
             + "and verify anyone who contacts you urgently using official numbers. Tell me more details (who is calling, what they ask).";
    }
}
