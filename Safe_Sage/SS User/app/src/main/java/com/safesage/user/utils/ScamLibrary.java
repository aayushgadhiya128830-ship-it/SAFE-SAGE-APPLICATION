package com.safesage.user.utils;

import java.util.ArrayList;
import java.util.List;

/** Offline encyclopedia of common scams in India: how they work, red flags and what to do. */
public final class ScamLibrary {
    private ScamLibrary() {}

    public static final class Entry {
        public final String title, summary, how;
        public final String[] flags, actions;
        Entry(String[] f) {
            title = f[0]; summary = f[1]; how = f[2];
            flags = f[3].split("\\|");
            actions = f[4].split("\\|");
        }

        public String fullText() {
            StringBuilder sb = new StringBuilder();
            sb.append(summary).append("\n\nHow it works\n").append(how).append("\n\nRed flags\n");
            for (String s : flags) sb.append("\u2022 ").append(s).append('\n');
            sb.append("\nWhat to do\n");
            for (String s : actions) sb.append("\u2022 ").append(s).append('\n');
            sb.append("\nHelpline: 1930  |  cybercrime.gov.in");
            return sb.toString();
        }
    }

    private static final String[][] DATA = {
        {"Digital arrest scam", "Fake police, CBI, customs or court officers on a video call claim you are under 'digital arrest'.", "You get a call about a parcel, a SIM or money laundering linked to your name. The caller moves you to a video call, shows a fake ID or office, orders you not to disconnect or tell anyone, and demands money to 'verify' or 'clear' your name.", "Video call from 'police' or 'CBI'|Told not to hang up or tell family|Threat of arrest or account freeze|Demand to move money to a 'safe' or 'RBI' account", "There is no legal 'digital arrest' in India. Disconnect at once|Never share OTP, screen or money|Tell a family member and call 1930|Report on cybercrime.gov.in"},
        {"KYC update / account blocked", "An SMS or call says your bank account, wallet or SIM will be blocked unless you update KYC.", "A link opens a copy of your bank's site, or a caller asks you to install an app. You enter card details, net-banking password or OTP, and the scammer drains the account.", "Urgent 'KYC expiring today' message|Link from an unknown number or odd domain|Request for OTP, PIN or card number|Asks you to install an app", "Do not click the link or call the number|Open your bank's own app or visit the branch|Banks never ask for OTP or PIN|Report the number and SMS"},
        {"UPI 'receive money' / collect request", "You are told to enter your UPI PIN or approve a request to RECEIVE money.", "A buyer on a marketplace says they will pay you, sends a collect request or QR and asks you to approve it. Approving sends money out of your account.", "Buyer insists you scan a QR to get paid|Request marked as 'collect'|Pressure to approve quickly|You are asked for your UPI PIN", "You never enter a UPI PIN to receive money|Decline collect requests you did not expect|Check the payee name before every payment|Block and report the number"},
        {"Fake QR code / QR swap", "A tampered or fake QR sends your payment to a scammer.", "Fraudsters paste their QR over a shop's QR, or send a QR with a 'refund' or 'prize'. Scanning and paying moves money to the wrong account.", "QR stuck over another QR|'Scan to receive refund or prize'|Payee name does not match the shop|Unknown sender of a QR", "Check the payee name on the payment screen|Use SafeSage QR check before paying|Never scan QR codes to receive money|Ask shops to show the name on the QR"},
        {"Investment and trading group scam", "Telegram or WhatsApp groups promise guaranteed profits from stocks, IPOs or crypto.", "You see small early 'profits' on a fake app, then are pushed to invest more. Withdrawals are blocked by 'taxes' or 'fees' until you lose everything.", "Guaranteed or daily returns|Group admins sharing screenshots of profits|Pressure to deposit more|Fees needed to withdraw", "No legal investment guarantees returns|Check the firm on the SEBI website|Never use apps sent by strangers|Report at 1930 early, money can sometimes be frozen"},
        {"Task / part-time job scam", "Easy online jobs (like, rate, review) that later ask you to deposit money.", "You are paid small amounts for simple tasks, then asked to 'prepay' for bigger tasks in a Telegram group. The deposits never come back.", "Job offer on WhatsApp or Telegram from an unknown number|High pay for simple tasks|Pay-first 'prepaid tasks'|Registration or security fee", "Genuine employers never charge fees|Verify the company on its official site|Do not join task groups|Report the group and number"},
        {"Fake courier / customs parcel", "A courier or customs 'officer' says a parcel with illegal items is held in your name.", "A call or SMS claims your parcel contains drugs or passports. You are transferred to 'police' (often leading to digital arrest) or asked to pay a clearance fee.", "Parcel you did not order|Transfer to 'police' or 'customs'|Request for a fee by UPI|Pressure and threats", "Track parcels only on the courier's official app|Hang up on threats|Never pay clearance fees to numbers|Call 1930 if you paid"},
        {"Remote access / fake customer care", "Fake support asks you to install AnyDesk or TeamViewer to fix a refund or app problem.", "You search a customer-care number online and reach a scammer. They get remote access, see your OTPs and bank apps, and move money out.", "Customer care number found via search or social media|Asks you to install a remote app|Asks to share a 9-digit code|Asks you to open banking apps", "Uninstall remote apps you did not choose|Use only numbers from the official website|Turn on airplane mode and call your bank if already shared|Change passwords and UPI PIN"},
        {"Voice-clone / relative in trouble", "A voice that sounds like a relative asks for urgent money.", "Scammers copy a voice from social media clips. They claim an accident, arrest or hospital bill and ask for immediate UPI transfers, often from elders.", "Unknown number claiming to be family|Urgent money and secrecy|Refuses video call or callback|Emotional pressure", "Hang up and call the person on their saved number|Use your family Safe Word|Ask a question only they can answer|Tell another relative before paying"},
        {"Lottery, prize and refund scam", "You 'won' a prize or are owed a refund, but must pay a fee first.", "A message from a famous brand says you won a car or cash. To claim it you pay a tax, delivery or processing fee, then more fees follow.", "You never entered the contest|Fee to claim the prize|Link or number in the message|Urgent deadline", "Ignore and delete|Never pay to receive a prize|Report the sender|Do not share bank details"},
        {"SIM block / SIM swap", "A call says your SIM will be blocked and asks for an OTP or a code to 'verify'.", "Scammers trick you into approving a SIM change or share a code. They take over your number and use it to reset banking passwords.", "'Your SIM will be blocked' call|Asks you to press a key or share a code|Sudden loss of network signal|Unexpected OTPs", "Telecom companies do not block SIMs on calls|Never share SIM or OTP codes|If signal drops suddenly, call your operator from another phone|Alert your bank"},
        {"Loan app and harassment", "Instant loan apps steal contacts and photos and then threaten you.", "A tiny loan is disbursed, then huge repayments are demanded. The app sends abusive messages and edited photos to your contacts.", "Instant loan with no paperwork|App asks for contacts, gallery and SMS|Abusive recovery calls|Very short repayment time", "Borrow only from RBI-registered lenders|Deny contacts and gallery permission|Do not pay harassers; report to 1930|Tell your contacts it is a scam"},
        {"Sextortion / video call blackmail", "A stranger on a video call records you and threatens to share the video.", "After a friendly chat, a 'woman' starts an explicit video call. You are recorded and threatened with posting it to your contacts unless you pay.", "Stranger starts a video call quickly|Explicit call, then screenshots or a recording|Threat to send to your contacts|Demand for money", "Do not pay; payments lead to more demands|Stop contact and block|Report at 1930 and cybercrime.gov.in|Talk to someone you trust; you are the victim"},
        {"Electricity or bill disconnection", "A message says your electricity will be cut tonight unless you call a number.", "The caller asks you to install an app or pay a small amount, which leads to remote access or card theft.", "'Power cut tonight' SMS|Personal mobile number to call|Asks for app install or small payment|Name of your electricity board without your consumer number", "Check your bill on the official app or site|Never call numbers in such SMS|Do not install apps|Report the number"},
        {"Fake buyer / OLX and marketplace scam", "A 'buyer' or 'army officer' sends a QR or asks for an advance to buy or rent.", "The scammer sends a QR or collect request and says you must scan to receive payment, or asks you to pay a token amount first for a deal.", "Buyer in a hurry|Pays without seeing the item|Sends a QR or payment request|Army / CISF ID photo as proof", "Ask for cash on delivery or meet in person|Never scan a QR to receive money|Do not pay advance or deposits|Report the profile"}
    };

    public static List<Entry> all() {
        List<Entry> out = new ArrayList<>();
        for (String[] d : DATA) out.add(new Entry(d));
        return out;
    }
}
