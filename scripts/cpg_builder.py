#!/usr/bin/env python3
"""
Queries and renders an externally supplied typed graph using NetworkX.
No AST, CFG or dataflow extraction is performed. Reachability is not taint proof.
"""

import argparse
import itertools
import html
import json
import os
import sys
from typing import Any, Dict, List, Optional

try:
    import networkx as nx
except ImportError:
    print("Error: networkx is required. Install via pip install networkx", file=sys.stderr)
    sys.exit(1)


class CPGGraph:
    def __init__(self):
        self.g = nx.MultiDiGraph()

    def add_node(self, node_id: str, label: str = "", node_type: str = "function", **attrs):
        """Thêm đỉnh vào đồ thị."""
        self.g.add_node(node_id, label=label or node_id, node_type=node_type, **attrs)

    def add_edge(self, src: str, dst: str, edge_type: str = "calls", **attrs):
        """Thêm cạnh nối có hướng vào đồ thị."""
        self.g.add_edge(src, dst, key=edge_type, edge_type=edge_type, **attrs)

    def load_from_dict(self, data: Dict[str, Any]):
        """Nạp đồ thị từ cấu trúc dictionary {nodes: [...], edges: [...]}."""
        if not isinstance(data, dict) or not isinstance(data.get("nodes"), list) or not isinstance(data.get("edges"), list):
            raise ValueError("Graph requires nodes and edges arrays")
        ids = [n.get("id") for n in data["nodes"] if isinstance(n, dict)]
        if len(ids) != len(data["nodes"]) or any(not isinstance(n, str) or not n for n in ids) or len(set(ids)) != len(ids):
            raise ValueError("Nodes require unique nonempty string ids")
        for e in data["edges"]:
            if not isinstance(e, dict) or (e.get("source") or e.get("from")) not in ids or (e.get("target") or e.get("to")) not in ids:
                raise ValueError("Every edge must reference declared nodes")
        if any(not isinstance(n.get("label", n["id"]), str) or not isinstance(n.get("type", "func"), str) for n in data["nodes"]):
            raise ValueError("Node label and type must be strings")
        if any(not isinstance(e.get("type", "calls"), str) for e in data["edges"]):
            raise ValueError("Edge type must be a string")
        for n in data.get("nodes", []):
            nid = n.get("id")
            if nid:
                attrs = {k: v for k, v in n.items() if k not in ("id", "label", "type")}
                self.add_node(nid, label=n.get("label", nid), node_type=n.get("type", "func"), **attrs)
        for e in data.get("edges", []):
            src = e.get("source") or e.get("from")
            dst = e.get("target") or e.get("to")
            if src and dst:
                edge_attrs = {k: v for k, v in e.items() if k not in ("source", "from", "target", "to", "type")}
                self.add_edge(src, dst, edge_type=e.get("type", "calls"), **edge_attrs)

    def find_all_paths(self, source: str, sink: str, max_depth: int = 10, max_paths: int = 1000) -> List[List[str]]:
        """Tìm mọi đường đi từ điểm Source tới điểm Sink."""
        if source not in self.g or sink not in self.g:
            return []
        if max_depth < 1 or max_paths < 1:
            raise ValueError("Depth and path limit must be positive")
        # Project parallel edge types to unique node paths; path existence is not dataflow proof.
        graph = nx.DiGraph(self.g)
        return list(itertools.islice(nx.all_simple_paths(graph, source, sink, cutoff=max_depth), max_paths))

    def backward_slice(self, target: str) -> List[str]:
        """Trích xuất lát cắt ngược (Tất cả các đỉnh tổ tiên có ảnh hưởng tới target)."""
        if target not in self.g:
            return []
        return list(nx.ancestors(self.g, target)) + [target]

    def forward_slice(self, source: str) -> List[str]:
        """Trích xuất lát cắt xuôi (Tất cả các đỉnh bị ảnh hưởng bởi source)."""
        if source not in self.g:
            return []
        return [source] + list(nx.descendants(self.g, source))

    def export_mermaid(self, highlight_nodes: Optional[List[str]] = None) -> str:
        """Xuất mã sơ đồ Mermaid để render trực tiếp trên UI của Hermes."""
        lines = ["graph TD"]
        highlight_set = set(highlight_nodes or [])
        node_ids = {node: f"n{i}" for i, node in enumerate(self.g.nodes)}

        # Định nghĩa các style
        lines.append("    classDef highlight fill:#ff7675,stroke:#d63031,stroke-width:2px,color:#fff;")
        lines.append("    classDef normal fill:#74b9ff,stroke:#0984e3,stroke-width:1px,color:#000;")
        lines.append("    classDef sink fill:#55efc4,stroke:#00b894,stroke-width:2px,color:#000;")

        # Render Nodes
        for node, data in self.g.nodes(data=True):
            lbl = html.escape(data.get("label", node), quote=True).replace("\n", " ").replace("\r", " ")
            safe_id = node_ids[node]
            ntype = data.get("node_type", "")
            
            if "sink" in ntype.lower() or "verify" in lbl.lower():
                lines.append(f'    {safe_id}["{lbl}"]:::sink')
            elif node in highlight_set:
                lines.append(f'    {safe_id}["{lbl}"]:::highlight')
            else:
                lines.append(f'    {safe_id}["{lbl}"]:::normal')

        # Render Edges
        for u, v, data in self.g.edges(data=True):
            safe_u = node_ids[u]
            safe_v = node_ids[v]
            etype = html.escape(data.get("edge_type", ""), quote=True).replace("\n", " ").replace("\r", " ")
            if etype and etype != "calls":
                lines.append(f'    {safe_u} -->|"{etype}"| {safe_v}')
            else:
                lines.append(f'    {safe_u} --> {safe_v}')

        return "\n".join(lines)


def self_test() -> bool:
    """Tự kiểm thử dựng đồ thị bản quyền và truy vết đường đi."""
    cpg = CPGGraph()
    mock_data = {
        "nodes": [
            {"id": "main", "label": "main()", "type": "entry"},
            {"id": "ui_login", "label": "UI_GetUserInput()", "type": "source"},
            {"id": "read_reg", "label": "Registry_ReadSerial()", "type": "source"},
            {"id": "hwid_gather", "label": "HWID_GetSMBIOS()", "type": "source"},
            {"id": "crypto_hash", "label": "Crypto_ComputeHash()", "type": "crypto"},
            {"id": "license_verify", "label": "License_VerifyToken()", "type": "sink"},
            {"id": "launch_app", "label": "App_ExecuteMainFeature()", "type": "feature"},
            {"id": "show_error", "label": "UI_ShowTrialExpired()", "type": "error"}
        ],
        "edges": [
            {"source": "main", "target": "ui_login", "type": "calls"},
            {"source": "ui_login", "target": "read_reg", "type": "calls"},
            {"source": "read_reg", "target": "hwid_gather", "type": "calls"},
            {"source": "hwid_gather", "target": "crypto_hash", "type": "dataflow"},
            {"source": "crypto_hash", "target": "license_verify", "type": "dataflow"},
            {"source": "license_verify", "target": "launch_app", "type": "valid_branch"},
            {"source": "license_verify", "target": "show_error", "type": "invalid_branch"}
        ]
    }

    cpg.load_from_dict(mock_data)
    paths = cpg.find_all_paths("ui_login", "license_verify")
    assert len(paths) >= 1, "Failed to find path from UI input to license verify"
    assert paths[0] == ["ui_login", "read_reg", "hwid_gather", "crypto_hash", "license_verify"]

    ancestors = cpg.backward_slice("license_verify")
    assert "hwid_gather" in ancestors
    assert "crypto_hash" in ancestors

    mermaid = cpg.export_mermaid(paths[0])
    assert "graph TD" in mermaid
    assert "License_VerifyToken" in mermaid
    print("CPG Builder Self-Test: PASS (Dataflow paths found & Mermaid diagram generated)")
    return True


def main():
    parser = argparse.ArgumentParser(description="CPG & Call Graph Builder (Truy vết luồng dữ liệu & Xuất Mermaid)")
    parser.add_argument("--json", "-j", help="File JSON chứa đồ thị {nodes: [...], edges: [...]}")
    parser.add_argument("--find-paths", action="store_true", help="Tìm đường đi giữa Source và Sink")
    parser.add_argument("--max-depth", type=int, default=10)
    parser.add_argument("--max-paths", type=int, default=1000)
    parser.add_argument("--source", "-s", help="Node bắt đầu")
    parser.add_argument("--sink", "-d", help="Node đích đến")
    parser.add_argument("--backward-slice", help="Node mục tiêu để trích xuất lát cắt ngược")
    parser.add_argument("--mermaid", action="store_true", help="Xuất sơ đồ Mermaid")
    parser.add_argument("--self-test", action="store_true", help="Chạy kiểm thử mẫu")
    args = parser.parse_args()

    if args.self_test:
        ok = self_test()
        sys.exit(0 if ok else 1)

    if not args.json:
        parser.print_help()
        sys.exit(1)

    with open(args.json, "r", encoding="utf-8") as f:
        data = json.load(f)

    cpg = CPGGraph()
    cpg.load_from_dict(data)

    if args.find_paths:
        if not args.source or not args.sink:
            print("Error: --find-paths requires --source and --sink", file=sys.stderr)
            sys.exit(1)
        paths = cpg.find_all_paths(args.source, args.sink, args.max_depth, args.max_paths)
        print(json.dumps({"source": args.source, "sink": args.sink, "total_paths": len(paths), "paths": paths,
                          "max_depth": args.max_depth, "max_paths": args.max_paths,
                          "limit_reached": len(paths) == args.max_paths, "scope": "reachability_any_edge_type"}, indent=2))
        if args.mermaid and paths:
            print("\nMermaid Diagram:\n" + cpg.export_mermaid(paths[0]))

    elif args.backward_slice:
        slice_nodes = cpg.backward_slice(args.backward_slice)
        print(json.dumps({"target": args.backward_slice, "slice_nodes": slice_nodes}, indent=2))
        if args.mermaid:
            print("\nMermaid Diagram:\n" + cpg.export_mermaid(slice_nodes))

    elif args.mermaid:
        print(cpg.export_mermaid())


if __name__ == "__main__":
    main()
