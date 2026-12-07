import type { Metadata } from "next";
import { Providers } from "@/components/Providers";
import { SiteHeader } from "@/components/SiteHeader";
import { SiteFooter } from "@/components/SiteFooter";
import "./globals.css";

const SITE_URL = "https://openkeri.dev";
const DESCRIPTION =
  "openkeri is a Rust crate that implements KERI, CESR and ACDC from the specifications: identifiers that their controllers prove and rotate, and credentials that anyone can check.";

export const metadata: Metadata = {
  metadataBase: new URL(SITE_URL),
  title: { default: "openkeri: KERI, CESR and ACDC in Rust", template: "%s · openkeri" },
  description: DESCRIPTION,
  openGraph: { type: "website", url: SITE_URL, siteName: "openkeri", title: "openkeri", description: DESCRIPTION },
  icons: { icon: "/favicon.svg" },
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en" suppressHydrationWarning className="h-full antialiased">
      <body className="flex min-h-full flex-col">
        <Providers>
          <SiteHeader />
          <main id="main" className="flex flex-1 flex-col">
            {children}
          </main>
          <SiteFooter />
        </Providers>
      </body>
    </html>
  );
}
