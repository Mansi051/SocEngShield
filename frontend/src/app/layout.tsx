import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "SocEngShield — Enterprise Social Engineering Threat Inspection",
  description:
    "Enterprise-grade message inspection workbench combining all-MiniLM-L6-v2 semantic RAG retrieval with multi-signal behavioral rule fusion.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark" suppressHydrationWarning>
      <body className="min-h-screen bg-slate-50 text-slate-900 antialiased transition-colors duration-150 dark:bg-[#090b0f] dark:text-zinc-100">
        {children}
      </body>
    </html>
  );
}
