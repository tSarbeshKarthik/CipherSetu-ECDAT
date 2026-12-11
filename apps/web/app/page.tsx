"use client";

import Link from "next/link";
import { FormEvent, useEffect, useState } from "react";
import { createProject, listProjects } from "../lib/api";
import type { Project } from "../lib/types";
import { EmptyState, ErrorBanner, Loading } from "../components/States";

export default function ProjectsPage() {
  const [projects, setProjects] = useState<Project[] | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [name, setName] = useState("");
  const [creating, setCreating] = useState(false);

  function refresh() {
    listProjects()
      .then((r) => setProjects(r.projects))
      .catch((e) => setError(e instanceof Error ? e.message : "Failed to load projects"));
  }

  useEffect(refresh, []);

  async function submit(e: FormEvent) {
    e.preventDefault();
    if (!name.trim()) return;
    setCreating(true);
    setError(null);
    try {
      await createProject(name.trim());
      setName("");
      refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to create project");
    } finally {
      setCreating(false);
    }
  }

  return (
    <main className="pageWrap">
      <section className="hero" style={{ padding: "0 0 32px", margin: 0 }}>
        <p className="eyebrow">SIH 2026 · PS 26164 · NTRO</p>
        <h1>Know where your cryptography lives.</h1>
        <p className="lede">
          Static discovery across source, dependencies, binaries, containers and certificates -- correlated
          into a CBOM, quantum-risk order and a migration plan. Every value in this dashboard comes directly
          from the backend API.
        </p>
        <div className="btnRow" style={{ marginTop: 16 }}>
          <Link href="/demo" className="btn">
            Run the national demo
          </Link>
          <Link href="/quick-scan" className="btn btnSecondary">
            Quick one-off scan
          </Link>
          <Link href="/pqc-lab" className="btn btnGhost">
            PQC Migration Lab
          </Link>
        </div>
      </section>

      {error && <ErrorBanner message={error} />}

      <div className="pageHeader" style={{ marginTop: 30 }}>
        <div>
          <h1 style={{ fontSize: 20 }}>Projects</h1>
          <p>Each project holds a scan history so you can rescan and prove risk reduction over time.</p>
        </div>
      </div>

      <form onSubmit={submit} className="card formCard" style={{ marginBottom: 26 }}>
        <div className="field">
          <label>New project name</label>
          <input value={name} onChange={(e) => setName(e.target.value)} placeholder="e.g. payments-gateway" />
        </div>
        <button className="btn" disabled={creating || !name.trim()}>
          {creating ? "Creating…" : "Create project"}
        </button>
      </form>

      {projects === null && !error && <Loading label="Loading projects…" />}

      {projects !== null && projects.length === 0 && (
        <EmptyState
          title="No projects yet"
          body="Create a project above to start a scan history, or run the national demo for a controlled walkthrough."
        />
      )}

      {projects !== null && projects.length > 0 && (
        <div className="cardGrid">
          {projects.map((p) => (
            <Link key={p.project_id} href={`/projects/${p.project_id}`} className="card linkCard">
              <h3>{p.name}</h3>
              <div className="muted">Created {new Date(p.created_at).toLocaleString()}</div>
            </Link>
          ))}
        </div>
      )}
    </main>
  );
}
