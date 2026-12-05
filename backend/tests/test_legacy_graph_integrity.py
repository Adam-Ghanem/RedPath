import pytest

from app.schemas.contracts import AttackEdge, AttackNode, GraphRequest
from app.services.graph_engine import MAX_GRAPH_NODES, analyze_attack_graph


def graph_request() -> GraphRequest:
    return GraphRequest(
        nodes=[
            AttackNode(id="a", label="Fixture A", kind="asset"),
            AttackNode(id="b", label="Fixture B", kind="asset"),
        ],
        edges=[AttackEdge(source="a", target="b", weight=1)],
        source_node="a",
        target_node="b",
    )


def test_unknown_endpoint_is_not_created_implicitly() -> None:
    request = graph_request()
    request.edges.append(AttackEdge(source="a", target="missing"))
    with pytest.raises(ValueError, match="undeclared node"):
        analyze_attack_graph(request)


def test_duplicate_node_is_not_silently_overwritten() -> None:
    request = graph_request()
    request.nodes.append(request.nodes[0].model_copy())
    with pytest.raises(ValueError, match="duplicate node"):
        analyze_attack_graph(request)


def test_parallel_relationship_is_not_silently_overwritten() -> None:
    request = graph_request()
    request.edges.append(AttackEdge(source="a", target="b", weight=2))
    with pytest.raises(ValueError, match="one relationship"):
        analyze_attack_graph(request)


def test_nonfinite_weight_is_rejected() -> None:
    request = graph_request()
    request.edges[0] = request.edges[0].model_copy(update={"weight": float("inf")})
    with pytest.raises(ValueError, match="finite"):
        analyze_attack_graph(request)


def test_oversized_graph_is_rejected_before_analysis() -> None:
    request = graph_request()
    request.nodes.extend(
        AttackNode(id=f"fixture-{index}", label="Synthetic node", kind="asset")
        for index in range(MAX_GRAPH_NODES)
    )
    with pytest.raises(ValueError, match="size limit"):
        analyze_attack_graph(request)


def test_missing_source_is_rejected() -> None:
    request = graph_request()
    request.source_node = "missing"
    with pytest.raises(ValueError, match="source and target"):
        analyze_attack_graph(request)


def test_valid_fixture_preserves_original_result() -> None:
    result = analyze_attack_graph(graph_request())
    assert result.paths[0].nodes == ["a", "b"]
    assert result.paths[0].total_weight == 1.0
