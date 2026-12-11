"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";

const LINKS: Array<{ href: string; label: string }> = [
  { href: "/", label: "Projects" },
  { href: "/quick-scan", label: "Quick scan" },
  { href: "/pqc-lab", label: "PQC Lab" },
  { href: "/demo", label: "National demo" },
];

export default function Nav() {
  const pathname = usePathname();
  return (
    <nav className="navbar">
      <div className="navBrand">
        <span className="brandMark" style={{ color: "#fff", borderColor: "rgba(255,255,255,.5)" }}>
          CS
        </span>
        <span>CipherSetu ECDAT</span>
      </div>
      <div className="navLinks">
        {LINKS.map((link) => (
          <Link
            key={link.href}
            href={link.href}
            className={pathname === link.href ? "active" : ""}
          >
            {link.label}
          </Link>
        ))}
      </div>
      <span className="navMeta">SIH 2026 · PS 26164 · NTRO</span>
    </nav>
  );
}
