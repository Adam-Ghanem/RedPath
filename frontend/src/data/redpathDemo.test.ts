import { describe, expect, it } from "vitest";
import { attackPaths, coverageByTactic, findings, graphEdges, graphNodes, overallCoverage, scenarioHasCompleteDetail, scenarios } from "./redpathDemo";

describe("RedPath demo contracts", () => {
  it("provides weighted, explorable attack paths", () => {
    expect(attackPaths).toHaveLength(3);
    expect(attackPaths.every((path) => path.cost > 0 && path.nodeIds.length >= 3 && path.edgeIds.length >= 2)).toBe(true);
  });

  it("keeps graph references unique and path costs reproducible", () => {
    const nodes = new Set(graphNodes.map((node) => node.id));
    const edges = new Map(graphEdges.map((edge) => [edge.id, edge]));
    expect(nodes.size).toBe(graphNodes.length);
    expect(edges.size).toBe(graphEdges.length);
    for (const edge of graphEdges) {
      expect(nodes.has(edge.source) && nodes.has(edge.target)).toBe(true);
    }
    for (const path of attackPaths) {
      expect(path.edgeIds.length).toBe(path.nodeIds.length - 1);
      let cost = 0;
      path.edgeIds.forEach((id, index) => {
        const edge = edges.get(id);
        expect(edge).toBeDefined();
        expect(edge?.source).toBe(path.nodeIds[index]);
        expect(edge?.target).toBe(path.nodeIds[index + 1]);
        cost += edge?.weight ?? 0;
      });
      expect(cost).toBe(path.cost);
    }
    expect(findings.every((finding) => nodes.has(finding.asset))).toBe(true);
    expect(scenarios.every((scenario) => attackPaths.some((path) => path.id === scenario.pathId))).toBe(true);
  });

  it("derives the overall coverage score from tactic-level evidence", () => {
    expect(coverageByTactic).toHaveLength(4);
    expect(overallCoverage()).toBe(75);
  });

  it("keeps every safe playbook fully detailed and explicitly dry-run", () => {
    expect(scenarios).toHaveLength(4);
    expect(scenarios.every(scenarioHasCompleteDetail)).toBe(true);
    expect(scenarios.every((scenario) => scenario.reconPlan.every((command) => command.includes("dry-run")))).toBe(true);
  });
});
