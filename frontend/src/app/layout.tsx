import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "SocEngDetect — Social Engineering Attack Detection",
  description:
    "Analyze emails, SMS, and chat messages for phishing, pretexting, BEC, and social engineering tactics using semantic RAG and rule-based signal fusion.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark" suppressHydrationWarning>
      <body className="min-h-screen bg-slate-50 text-slate-900 antialiased transition-colors duration-200 dark:bg-zinc-950 dark:text-zinc-100">
        {children}
      </body>
    </html>
  );
}
