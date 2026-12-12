"""Load MCP tool definitions from a JSON file.

Accepted shapes:
  {"server": "name", "tools": [ {name, description, inputSchema}, ... ]}
  {"tools": [ ... ]}          (the raw result of an MCP `tools/list` call)
  [ {name, description, ...}, ... ]
"""
import json
from pathlib import Path


def load_tools(path):
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    if isinstance(data, list):
        return "unknown", data
    if isinstance(data, dict) and isinstance(data.get("tools"), list):
        return data.get("server", "unknown"), data["tools"]
    raise ValueError("Unrecognized format: expected a list or an object with a 'tools' list")


def iter_text_fields(tool):
    """Yield (location, text) for every free-text field the model will see:
    the tool description plus every description/title inside the input schema."""
    if tool.get("description"):
        yield "description", tool["description"]

    def walk(node, loc):
        if isinstance(node, dict):
            for key, val in node.items():
                if key in ("description", "title") and isinstance(val, str):
                    yield f"{loc}.{key}", val
                else:
                    yield from walk(val, f"{loc}.{key}")
        elif isinstance(node, list):
            for i, item in enumerate(node):
                yield from walk(item, f"{loc}[{i}]")

    yield from walk(tool.get("inputSchema", {}), "inputSchema")
