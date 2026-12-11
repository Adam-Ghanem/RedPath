from __future__ import annotations

import math

import networkx as nx

from app.schemas.contracts import AttackEdge, AttackPath, GraphRequest, GraphResult

# Bound exact weighted centrality work on the legacy analysis endpoint.
MAX_GRAPH_NODES = 500
MAX_GRAPH_EDGES = 5_000


def _validate_graph(request: GraphRequest) -> None:
    if len(request.nodes) > MAX_GRAPH_NODES or len(request.edges) > MAX_GRAPH_EDGES:
        raise ValueError("Graph exceeds the legacy analysis size limit")
    node_ids = {node.id for node in request.nodes}
    if len(node_ids) != len(request.nodes):
        raise ValueError("Graph contains duplicate node identifiers")
    if request.source_node not in node_ids or request.target_node not in node_ids:
        raise ValueError("Graph source and target must reference declared nodes")
    relationships: set[tuple[str, str]] = set()
    for edge in request.edges:
        if edge.source not in node_ids or edge.target not in node_ids:
            raise ValueError("Graph edge references an undeclared node")
        if not math.isfinite(edge.weight) or edge.weight <= 0:
            raise ValueError("Graph edge weight must be finite and positive")
        key = (edge.source, edge.target)
        if key in relationships:
            raise ValueError("Legacy graph accepts only one relationship per directed node pair")
        relationships.add(key)


def analyze_attack_graph(request: GraphRequest) -> GraphResult:
    _validate_graph(request)
    graph = nx.DiGraph()
    for node in sorted(request.nodes, key=lambda node: node.id):
        graph.add_node(node.id, **node.model_dump())
    for edge in sorted(request.edges, key=lambda edge: (edge.source, edge.target)):
        graph.add_edge(edge.source, edge.target, weight=edge.weight, payload=edge.model_dump())

    paths: list[AttackPath] = []
    try:
        node_path = nx.dijkstra_path(graph, request.source_node, request.target_node, weight="weight")
        edge_payloads = [graph.edges[source, target]["payload"] for source, target in zip(node_path, node_path[1:])]
        paths.append(
            AttackPath(
                nodes=node_path,
                edges=[AttackEdge(**payload) for payload in edge_payloads],
                total_weight=float(nx.path_weight(graph, node_path, weight="weight")),
            )
        )
    except nx.NetworkXNoPath:
        pass

    centrality = nx.betweenness_centrality(graph, normalized=True, weight="weight")
    chokepoints = [
        {
            "node_id": node_id,
            "label": graph.nodes[node_id].get("label", node_id),
            "centrality": round(score, 4),
            "kind": graph.nodes[node_id].get("kind", "unknown"),
        }
        for node_id, score in sorted(centrality.items(), key=lambda item: (-item[1], item[0]))
        if score > 0
    ]
    return GraphResult(paths=paths, chokepoints=chokepoints)
