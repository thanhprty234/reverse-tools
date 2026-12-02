"""Probe an MCP stdio server: initialize + tools/list, print counts."""
import argparse
import json
import queue
import subprocess
import sys
import threading
import time


def parse_args(argv):
    parser = argparse.ArgumentParser(
        description="Probe an MCP stdio server: initialize handshake + tools/list."
    )
    parser.add_argument("--timeout", type=float, default=120.0,
                        help="Per-request timeout in seconds (default: 120)")
    parser.add_argument("--json", action="store_true",
                        help="Emit structured JSON summary")
    parser.add_argument("command", help="Server executable (e.g. node)")
    parser.add_argument("args", nargs=argparse.REMAINDER,
                        help="Script and arguments passed to the server")
    return parser.parse_args(argv)


def main(argv=None) -> int:
    ns = parse_args(sys.argv[1:] if argv is None else argv)
    cmd = [ns.command] + list(ns.args)

    p = subprocess.Popen(
        cmd,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
    )

    q: "queue.Queue[str | None]" = queue.Queue()

    def reader():
        try:
            for line in p.stdout:
                q.put(line)
        finally:
            q.put(None)

    threading.Thread(target=reader, daemon=True).start()

    def send(obj):
        p.stdin.write(json.dumps(obj) + "\n")
        p.stdin.flush()

    def recv_response(target_id: int, timeout: float):
        deadline = time.monotonic() + timeout
        notifications = []
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None, notifications, "timeout"
            try:
                line = q.get(timeout=remaining)
            except queue.Empty:
                return None, notifications, "timeout"
            if line is None:
                return None, notifications, "eof"
            text = line.strip()
            if not text:
                continue
            try:
                msg = json.loads(text)
            except json.JSONDecodeError:
                notifications.append(text[:200])
                continue
            if isinstance(msg, dict) and msg.get("id") == target_id:
                return msg, notifications, None
            notifications.append(msg)

    summary = {
        "ok": False,
        "serverInfo": None,
        "protocolVersion": None,
        "tool_count": 0,
        "sample": [],
        "error": None,
        "stderr": "",
    }

    init_ok = False
    tools_ok = False

    try:
        send({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "probe", "version": "1.1"},
            },
        })
        init_msg, _, init_err = recv_response(1, ns.timeout)
        if not ns.json:
            print("INIT RAW:", (json.dumps(init_msg) if init_msg else f"<{init_err}>")[:400])
        if init_msg and isinstance(init_msg.get("result"), dict):
            info = init_msg["result"]
            summary["serverInfo"] = info.get("serverInfo")
            summary["protocolVersion"] = info.get("protocolVersion")
            if not ns.json:
                print("serverInfo:", summary["serverInfo"])
                print("protocol:", summary["protocolVersion"])
            init_ok = True
        else:
            err_detail = init_msg.get("error") if isinstance(init_msg, dict) else init_err
            summary["error"] = f"initialize failed: {err_detail}"

        if init_ok:
            send({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}})
            send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            tools_msg, _, tools_err = recv_response(2, ns.timeout)
            if tools_msg and isinstance(tools_msg.get("result"), dict) and isinstance(tools_msg["result"].get("tools"), list):
                tools = tools_msg["result"]["tools"]
                summary["tool_count"] = len(tools)
                summary["sample"] = [t.get("name") for t in tools[:12] if isinstance(t, dict)]
                tools_ok = True
                if not ns.json:
                    print("TOOL COUNT:", summary["tool_count"])
                    print("sample:", summary["sample"])
            else:
                err_detail = tools_msg.get("error") if isinstance(tools_msg, dict) else tools_err
                summary["error"] = f"tools/list failed: {err_detail}"
                if not ns.json:
                    print("tools/list error:", summary["error"])
    finally:
        try:
            p.stdin.close()
        except Exception:
            pass
        try:
            p.wait(timeout=20)
        except Exception:
            p.kill()
        try:
            summary["stderr"] = (p.stderr.read() or "").strip()[:800]
        except Exception:
            pass

    summary["ok"] = bool(init_ok and tools_ok)
    if ns.json:
        print(json.dumps(summary, indent=2, ensure_ascii=False))
    elif summary["stderr"]:
        print("STDERR:", summary["stderr"])

    return 0 if summary["ok"] else 1


if __name__ == "__main__":
    sys.exit(main())
