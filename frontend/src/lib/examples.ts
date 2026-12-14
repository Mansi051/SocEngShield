export interface ExampleMessage {
  id: string;
  label: string;
  tag: "Phishing" | "BEC" | "Reward Scam" | "Benign";
  text: string;
}

export const EXAMPLE_MESSAGES: ExampleMessage[] = [
  {
    id: "bank-urgency",
    label: "Account Suspension + Lookalike URL",
    tag: "Phishing",
    text: "URGENT: Your bank account has been suspended due to unusual activity. Verify your password and card details within 2 hours at http://paypa1-verify.xyz or your funds will be frozen.",
  },
  {
    id: "it-otp",
    label: "IT Support OTP Theft",
    tag: "Phishing",
    text: "Hi, this is John from the IT Security team. We detected a login breach and need your password and 6-digit verification code immediately for a security audit.",
  },
  {
    id: "bec-wire",
    label: "Executive Wire Pressure (BEC)",
    tag: "BEC",
    text: "From CFO Office: Process an urgent vendor wire transfer before 4:00 PM using the updated bank details attached. Keep this confidential until the acquisition closes.",
  },
  {
    id: "prize-scam",
    label: "Giveaway / Cashback Lure",
    tag: "Reward Scam",
    text: "Congratulations! You've been randomly selected to win a $5,000 gift card. Click http://claim-bonus.top now and submit your bank details to claim your prize.",
  },
  {
    id: "benign-meeting",
    label: "Normal Team Reminder",
    tag: "Benign",
    text: "Team standup is at 10 AM tomorrow. Please review the meeting notes before joining and let me know if you need the agenda updated.",
  },
  {
    id: "benign-appointment",
    label: "Legitimate Confirmation",
    tag: "Benign",
    text: "Your dentist appointment is confirmed for Thursday at 2:00 PM. Please arrive 10 minutes early to check in at the front desk.",
  },
];
