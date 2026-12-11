import type { Metadata } from "next";
import Nav from "../components/Nav";
import "./globals.css";

export const metadata: Metadata = {
  title: "CipherSetu ECDAT",
  description: "Enterprise Cryptographic Discovery & Analysis Tool",
};

export default function RootLayout({ children }: Readonly<{ children: React.ReactNode }>) {
  return (
    <html lang="en">
      <body>
        <div className="appShell">
          <Nav />
          {children}
        </div>
      </body>
    </html>
  );
}
