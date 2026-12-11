"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import type { Core, ElementDefinition, NodeSingular, EdgeSingular } from "cytoscape";
import type { CryptoGraph, GraphEdge, GraphNode } from "../lib/types";
import { EmptyState } from "./States";

const NODE_COLORS: Record<string, string> = {
  application: "#163d5d",
  source: "#1264a3",
  dependency: "#6a8caf",
  binary: "#087f8c",
  container: "#5e4b86",
  certificate: "#a96808",
  "container-image": "#5e4b86",
  "image-layer": "#8f7ab0",
  library: "#237a57",
  "cryptographic-asset": "#b93832",
  "correlated-asset": "#0d2b45",
};

function colorFor(type: string): string {
  return NODE_COLORS[type] ?? "#7c8994";
}

type Selection =
  | { kind: "node"; data: GraphNode }
  | { kind: "edge"; data: GraphEdge }
  | null;

/** Cross-layer asset graph. RAW EVIDENCE (cryptographic-asset nodes, one per
 *  observed primitive/function/mode/key_size) is kept fully distinct from
 *  CORRELATED-ASSET nodes (logical groupings the backend only creates when a
 *  conservative rule actually matches -- see app/graph.py). Selecting a
 *  correlates-to edge shows the exact rule and finding_ids that justify it. */
export default function GraphView({ graph }: { graph: CryptoGraph }) {
  const containerRef = useRef<HTMLDivElement | null>(null);
  const cyRef = useRef<Core | null>(null);
  const [typeFilter, setTypeFilter] = useState<string>("all");
  const [selection, setSelection] = useState<Selection>(null);
  const [ready, setReady] = useState(false);

  const nodeTypes = useMemo(() => {
    const types = new Set<string>();
    graph.nodes.forEach((n) => types.add(n.type));
    return Array.from(types).sort();
  }, [graph.nodes]);

  useEffect(() => {
    let cancelled = false;
    if (!containerRef.current) return;

    import("cytoscape").then(({ default: cytoscape }) => {
      if (cancelled || !containerRef.current) return;

      const elements: ElementDefinition[] = [
        ...graph.nodes.map((n) => ({
          data: { ...n, id: n.id },
        })),
        ...graph.edges.map((e, i) => ({
          data: { ...e, id: `edge-${i}`, source: e.source, target: e.target },
        })),
      ];

      const cy = cytoscape({
        container: containerRef.current,
        elements,
        style: [
          {
            selector: "node",
            style: {
              "background-color": (ele: NodeSingular) => colorFor(ele.data("type")),
              label: "data(label)",
              color: "#18222c",
              "font-size": 9,
              "text-valign": "bottom",
              "text-margin-y": 4,
              width: 26,
              height: 26,
              "border-width": 1,
              "border-color": "#fff",
            },
          },
          {
            selector: "node[type='application']",
            style: { width: 40, height: 40, shape: "round-rectangle" },
          },
          {
            selector: "node[type='correlated-asset']",
            style: { shape: "diamond", width: 32, height: 32 },
          },
          {
            selector: "edge",
            style: {
              width: 1.4,
              "line-color": "#c7d3db",
              "target-arrow-color": "#c7d3db",
              "target-arrow-shape": "triangle",
              "curve-style": "bezier",
              "font-size": 8,
              color: "#8894a0",
            },
          },
          {
            selector: "edge[relationship='correlates-to']",
            style: { "line-color": "#0d2b45", "target-arrow-color": "#0d2b45", "line-style": "dashed" },
          },
          {
            selector: ":selected",
            style: { "border-width": 3, "border-color": "#b93832", "line-color": "#b93832" },
          },
        ],
        layout: { name: "cose", animate: false, padding: 30 },
      });

      cy.on("tap", "node", (evt) => {
        const data = evt.target.data();
        setSelection({ kind: "node", data });
      });
      cy.on("tap", "edge", (evt) => {
        const data = evt.target.data();
        setSelection({ kind: "edge", data });
      });
      cy.on("tap", (evt) => {
        if (evt.target === cy) setSelection(null);
      });

      cyRef.current = cy;
      setReady(true);
    });

    return () => {
      cancelled = true;
      cyRef.current?.destroy();
      cyRef.current = null;
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [graph]);

  useEffect(() => {
    const cy = cyRef.current;
    if (!cy) return;
    cy.nodes().forEach((n: NodeSingular) => {
      const visible = typeFilter === "all" || n.data("type") === typeFilter;
      n.style("display", visible ? "element" : "none");
    });
    cy.edges().forEach((e: EdgeSingular) => {
      const visible = e.source().style("display") !== "none" && e.target().style("display") !== "none";
      e.style("display", visible ? "element" : "none");
    });
  }, [typeFilter, ready]);

  if (graph.nodes.length === 0) {
    return <EmptyState title="Graph unavailable" body="This scan produced no graph nodes." />;
  }

  return (
    <div>
      <div className="graphToolbar">
        <select value={typeFilter} onChange={(e) => setTypeFilter(e.target.value)}>
          <option value="all">All node types</option>
          {nodeTypes.map((t) => (
            <option key={t} value={t}>
              {t}
            </option>
          ))}
        </select>
        <span className="loadingLine">
          {graph.nodes.length} nodes · {graph.edges.length} edges
        </span>
      </div>

      <div ref={containerRef} className="graphCanvas" />

      <div className="graphLegend">
        {Object.entries(NODE_COLORS).map(([type, color]) => (
          <span key={type}>
            <span className="legendSwatch" style={{ background: color }} />
            {type}
          </span>
        ))}
      </div>

      {selection && (
        <div className="graphSidePanel">
          {selection.kind === "node" ? (
            <>
              <p className="eyebrow">{selection.data.type === "correlated-asset" ? "CORRELATED LOGICAL ASSET" : "NODE"}</p>
              <h3 style={{ margin: "4px 0 10px" }}>{selection.data.label}</h3>
              {selection.data.type === "correlated-asset" ? (
                <>
                  <p>
                    <b>Correlation rule:</b> {String(selection.data.correlation_rule ?? "unknown")}
                  </p>
                  <p>
                    <b>Confidence:</b> {String(selection.data.confidence ?? "unknown")}
                  </p>
                  <p>
                    <b>Supporting evidence:</b> logical grouping inferred from multiple independent raw-evidence
                    findings across evidence layers -- never a substitute for the raw evidence itself.
                  </p>
                </>
              ) : (
                <p>
                  Type: <code>{selection.data.type}</code>
                  {selection.data.status ? ` · quantum status: ${String(selection.data.status)}` : ""}
                </p>
              )}
            </>
          ) : (
            <>
              <p className="eyebrow">EDGE — WHY THIS CORRELATION EXISTS</p>
              <p>
                <b>Relationship:</b> {selection.data.relationship}
              </p>
              {selection.data.finding_id && (
                <p>
                  <b>Finding:</b> <code>{selection.data.finding_id}</code>
                </p>
              )}
              {selection.data.rule && (
                <p>
                  <b>Rule:</b> {selection.data.rule}
                </p>
              )}
            </>
          )}
        </div>
      )}
    </div>
  );
}
