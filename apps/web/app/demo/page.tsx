"use client";

import { useRouter } from "next/navigation";
import { useState } from "react";
import { seedNationalDemo } from "../../lib/api";
import { ControlledDemoBadge, ErrorBanner } from "../../components/States";

export default function DemoPage() {
  const router = useRouter();
  const [busy, setBusy] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function run() {
    setBusy(true);
    setError(null);
    try {
      const { scan_id } = await seedNationalDemo();
      router.push(`/scans/${scan_id}`);
    } catch (e) {
      setError(e instanceof Error ? e.message : "Failed to seed national demo");
      setBusy(false);
    }
  }

  return (
    <main className="pageWrap">
      <div className="pageHeader">
        <div>
          <h1>National demo</h1>
          <p>A reliable, reproducible judge walkthrough using only repository-controlled fixture data.</p>
        </div>
        <ControlledDemoBadge />
      </div>

      <div className="card" style={{ maxWidth: 640 }}>
        <p>
          This loads <code>samples/national_demo</code> from the repository -- a deliberately constructed
          corpus containing RSA, AES-GCM and SHA-256 usage, a false-positive string/comment case,
          dependency evidence, binary evidence, certificate evidence, container evidence
          and an unresolved RSA-role case -- as a new scan under a project explicitly named{" "}
          <b>&ldquo;CipherSetu National Demo (CONTROLLED DEMO DATA)&rdquo;</b>. It is never presented as real
          enterprise data.
        </p>
        <p>
          Running it again is safe: it reuses the same demo project and simply adds another scan, so you can
          demonstrate rescan/diff/remediation flows across repeated runs.
        </p>
        {error && <ErrorBanner message={error} />}
        <button className="btn" disabled={busy} onClick={run}>
          {busy ? "Seeding demo scan…" : "Run national demo"}
        </button>
      </div>
    </main>
  );
}
