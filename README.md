# pt-solver

![Python](https://img.shields.io/badge/python-3.9%2B-3776AB?logo=python&logoColor=white)
![MCP](https://img.shields.io/badge/MCP-compatible-blueviolet)
![Ruff](https://img.shields.io/endpoint?url=https://raw.githubusercontent.com/astral-sh/ruff/main/assets/badge/v2.json)

MCP server that lets AIs open, read, edit and solve Cisco Packet Tracer `.pka` activity files without touching the GUI.

## Tools

| Tool | What it does |
|---|---|
| `pt_summary` | Lists every device and cable in each network. For `.pka` files shows both the student network and the teacher answer network |
| `pt_instructions` | Returns the exam instructions text from a `.pka` |
| `pt_diff` | Compares the student network against the answer network — shows exactly which devices have wrong or missing IPs/gateways |
| `pt_check` | Same comparison as `pt_diff` but formatted as a pass/fail checklist |
| `pt_set_ip` | Sets the IP address and subnet mask on a device or a specific interface |
| `pt_set_gateway` | Sets the default gateway on a device (PCs, servers) |
| `pt_device_xml` | Returns the raw XML block for one device — use when `pt_set_ip` can't find an interface |
| `pt_decode` | Decodes a `.pkt`/`.pka` to plain XML for manual inspection |
| `pt_encode` | Encodes a modified XML file back to `.pkt`/`.pka` |

## Typical workflow

1. The AI calls `pt_instructions` to read the exam objective
2. The AI calls `pt_diff` to see which devices are misconfigured
3. The AI calls `pt_set_ip` and `pt_set_gateway` once per device
4. The AI calls `pt_check` to verify all objectives are met
5. User opens the `_edit.pka` file in Packet Tracer

Each edit tool writes to `<original>_edit.pka` by default and never overwrites the original. If the input already ends in `_edit` it is updated in place, so chaining multiple edits always stays in one file

## Installation

```
pip install mcp
```

**Add to Claude Code**

```
claude mcp add packet-tracer -- python /path/to/pt-solver/pt_mcp.py
```

**Add to ChatGPT Desktop (Mac)**

Edit `~/Library/Application Support/ChatGPT/mcp.json`:

```json
{
  "mcpServers": {
    "packet-tracer": {
      "command": "python",
      "args": ["/path/to/pt-solver/pt_mcp.py"]
    }
  }
}
```

**Any other MCP-compatible AI**

```json
{
  "mcpServers": {
    "packet-tracer": {
      "command": "python",
      "args": ["/path/to/pt-solver/pt_mcp.py"]
    }
  }
}
```

Verify it connected:

```
/mcp
```

Any client that supports the MCP standard can connect to this server the same way. Check your client's documentation for how to register a local MCP server and point it to `pt_mcp.py`

## CLI usage

```
python pt_mcp.py summary      exam.pka
python pt_mcp.py diff         exam.pka
python pt_mcp.py check        exam.pka
python pt_mcp.py instructions exam.pka
python pt_mcp.py decode       exam.pka exam.xml
python pt_mcp.py encode       exam.xml exam_new.pka
```

## Notes

- Pure Python, no extra packages beyond the MCP SDK
- The Twofish cipher is implemented in pure Python so decoding takes a few seconds
- Always close the file in Packet Tracer before writing to it
- `pt_set_ip` with an `interface` argument searches for the interface name inside the device XML. If it fails, use `pt_device_xml` to inspect the structure and report the exact tag names used

## DMCA

This project contains no Cisco software, firmware, or copyrighted assets. It operates solely on files that belong to the user. If you believe any content in this repository infringes your copyright, contact me via GitHub before filing a takedown, as the concern can likely be resolved without one

## Disclaimer

This tool is provided for educational and authorized testing purposes only. The user is solely responsible for how it is used. I assume no liability for any misuse, academic dishonesty, violation of institutional policies, or any damages arising from the use of this software. Use it only on files you own or have explicit permission to modify
