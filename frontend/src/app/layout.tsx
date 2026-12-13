import type { Metadata } from "next";
import { Suspense } from "react";
import { Toaster } from "sonner";
import { MobileNav, Sidebar } from "@/components/sidebar";
import { DemoBanner } from "@/components/demo-banner";
import { LiveProvider } from "@/lib/live";
import "./globals.css";

export const metadata: Metadata = {
  title: "Commitly · Secure SDLC",
  description: "AI-assisted security orchestration from commit to release.",
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en" className="dark">
      <body className="antialiased">
        <LiveProvider>
        <div className="flex min-h-screen">
          <Suspense fallback={<aside className="hidden w-60 shrink-0 border-r border-border bg-surface md:block" />}><Sidebar /></Suspense>
          <div className="flex min-w-0 flex-1 flex-col">
            <DemoBanner />
            <Suspense fallback={null}><MobileNav /></Suspense>
            <main className="mx-auto w-full max-w-7xl flex-1 p-4 md:p-8">{children}</main>
          </div>
        </div>
        </LiveProvider>
        <Toaster theme="dark" richColors position="bottom-right" />
      </body>
    </html>
  );
}
