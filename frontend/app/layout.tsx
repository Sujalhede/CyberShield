import type { Metadata } from "next";
import "./globals.css";

export const metadata: Metadata = {
  title: "CyberShield — Threat Investigation & Evaluation Platform",
  description: "Defensive network threat investigation, incident correlation, and hybrid detection benchmarking.",
};

export default function RootLayout({
  children,
}: Readonly<{
  children: React.ReactNode;
}>) {
  return (
    <html lang="en" className="dark h-full antialiased" suppressHydrationWarning={true}>
      <body className="min-h-full flex flex-col font-sans" suppressHydrationWarning={true}>
        {children}
      </body>
    </html>
  );
}
