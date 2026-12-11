// STATUS: WRITTEN BUT NOT EXECUTED IN THIS ENVIRONMENT -- see
// CIPHERSETU_RUNTIME_VERIFICATION_CHECKLIST.md.
//
// jsdom has no real layout/canvas engine for Cytoscape to run its cose layout
// against, so this test replaces the `cytoscape` module with a minimal fake that
// records event handlers and lets us invoke them directly -- exercising GraphView's
// own selection/rendering logic (the part CipherSetu owns) without needing a real
// graph renderer.
import { describe, expect, it, vi } from "vitest";
import { render, screen, waitFor } from "@testing-library/react";
import GraphView from "../components/GraphView";
import type { CryptoGraph } from "../lib/types";

type Handler = (evt: { target: unknown }) => void;

vi.mock("cytoscape", () => {
  const handlers: Record<string, Handler> = {};
  const fakeCy = {
    on: (event: string, selectorOrHandler: string | Handler, maybeHandler?: Handler) => {
      const key = typeof selectorOrHandler === "string" ? `${event}:${selectorOrHandler}` : event;
      handlers[key] = (maybeHandler ?? (selectorOrHandler as Handler));
    },
    nodes: () => ({ forEach: () => undefined }),
    edges: () => ({ forEach: () => undefined }),
    destroy: () => undefined,
    __handlers: handlers,
  };
  return { default: () => fakeCy, __fakeCy: fakeCy };
});

const graph: CryptoGraph = {
  nodes: [
    { id: "n1", label: "auth-service", type: "application" },
    { id: "n2", label: "RSA-2048 signature", type: "cryptographic-asset" },
  ],
  edges: [
    {
      source: "n1",
      target: "n2",
      relationship: "correlates-to",
      finding_id: "f-1",
      rule: "same-file-and-symbol correlation",
    },
  ],
};

describe("GraphView", () => {
  it("shows the correlation rule and finding_id when an edge is selected", async () => {
    render(<GraphView graph={graph} />);

    const cytoscapeModule = await import("cytoscape");
    const fakeCy = (cytoscapeModule as unknown as { __fakeCy: { __handlers: Record<string, Handler> } }).__fakeCy;

    await waitFor(() => expect(fakeCy.__handlers["tap:edge"]).toBeDefined());
    fakeCy.__handlers["tap:edge"]({
      target: { data: () => ({ source: "n1", target: "n2", relationship: "correlates-to", finding_id: "f-1", rule: "same-file-and-symbol correlation" }) },
    });

    expect(await screen.findByText(/WHY THIS CORRELATION EXISTS/)).toBeInTheDocument();
    expect(screen.getByText(/same-file-and-symbol correlation/)).toBeInTheDocument();
    expect(screen.getByText("f-1")).toBeInTheDocument();
  });

  it("renders an honest empty state when the scan produced zero graph nodes", () => {
    render(<GraphView graph={{ nodes: [], edges: [] }} />);
    expect(screen.getByText(/graph unavailable/i)).toBeInTheDocument();
  });
});
