import html
import os
import re
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import ptcodec

try:
    from mcp.server.fastmcp import FastMCP as _Server
except ImportError:
    try:
        from mcp.server.mcpserver import MCPServer as _Server
    except ImportError:
        _Server = None


class _NoServer:
    def tool(self):
        return lambda f: f

    def run(self):
        sys.exit("Install the MCP SDK first:  pip install mcp")


mcp = _Server("packet-tracer") if _Server else _NoServer()


def _load(path):
    with open(path, "rb") as f:
        data = f.read()
    if data[:1] == b"<":
        return data, False
    return ptcodec.decode(data), True


def _save(xml_bytes, orig_path, out_path, was_encoded):
    data = ptcodec.encode(xml_bytes) if was_encoded else xml_bytes
    dst = out_path if out_path else _auto_name(orig_path)
    with open(dst, "wb") as f:
        f.write(data)
    return dst


def _auto_name(path):
    base, ext = os.path.splitext(path)
    if base.endswith("_edit"):
        return path
    return f"{base}_edit{ext}"


def _device_span(xml_str, name):
    for m in re.finditer(r"<DEVICE>.*?</DEVICE>", xml_str, re.S):
        blk = m.group(0)
        nm = re.search(r"<NAME[^>]*>([^<]*)</NAME>", blk)
        if nm and html.unescape(nm.group(1)) == name:
            return m.start(), m.end()
    return None


def _phys_tree(block):
    paths = {}
    stack = []
    for m in re.finditer(
        r"<NODE>|</NODE>|<NAME[^>]*>([^<]*)</NAME>|<UUID_STR>\{?([^<}]*)\}?</UUID_STR>", block
    ):
        tok = m.group(0)
        if tok == "<NODE>":
            stack.append(None)
        elif tok == "</NODE>":
            if stack:
                stack.pop()
        elif tok.startswith("<NAME"):
            if stack and stack[-1] is None:
                stack[-1] = html.unescape(m.group(1))
        else:
            paths[m.group(2)] = " > ".join(s or "?" for s in stack)
    return paths


@mcp.tool()
def pt_decode(path: str, xml_out: str = "") -> str:
    """Decode a .pkt or .pka file to readable XML.
    Returns where the XML was written and its size."""
    xml, _ = _load(path)
    out = xml_out or path + ".xml"
    with open(out, "wb") as f:
        f.write(xml)
    return f"XML written to {out} ({len(xml)} bytes)"


@mcp.tool()
def pt_encode(xml_path: str, out_path: str) -> str:
    """Encode an XML file back into a .pkt or .pka file.
    Verifies the result by decoding it again."""
    with open(xml_path, "rb") as f:
        xml = f.read()
    data = ptcodec.encode(xml)
    if ptcodec.decode(data) != xml:
        return "error: encoded file did not decode back to the same XML"
    with open(out_path, "wb") as f:
        f.write(data)
    return f"written to {out_path} ({len(data)} bytes)"


@mcp.tool()
def pt_summary(path: str) -> str:
    """List every device (model, IPs, gateway, physical location) and every cable in each network.
    For .pka activity files shows both the student network and the teacher answer network."""
    xml_bytes, _ = _load(path)
    xml = xml_bytes.decode("utf-8", errors="replace")
    lines = []
    nets = [(m.start(), m.end()) for m in re.finditer(r"<NETWORK>.*?</NETWORK>", xml, re.S)]
    pws = [
        (m.start(), m.group(0))
        for m in re.finditer(r"<PHYSICALWORKSPACE>.*?</PHYSICALWORKSPACE>", xml, re.S)
    ]
    instr = re.search(r"<INSTRUCTIONS[^>]*>(.*?)</INSTRUCTIONS>", xml, re.S)
    if instr:
        t = html.unescape(instr.group(1))
        t = re.sub(r"<[^>]+>", " ", t)
        t = re.sub(r"\s+", " ", t.replace("]]>", "").replace("<![CDATA[", "")).strip()
        if t:
            lines.append("INSTRUCTIONS " + t[:3000])
    for k, (a, b) in enumerate(nets):
        blk = xml[a:b]
        devs = list(re.finditer(r"<DEVICE>.*?</DEVICE>", blk, re.S))
        if not devs:
            continue
        pw = next((p for s, p in pws if s > b), "")
        tree = _phys_tree(pw)
        lines.append(f"\n=== NETWORK {k} with {len(devs)} devices")
        ids = {}
        for m in devs:
            d = m.group(0)
            name = html.unescape(re.search(r"<NAME[^>]*>([^<]*)</NAME>", d).group(1))
            sid = re.search(r"<SAVE_REF_ID>([^<]*)", d)
            if sid:
                ids[sid.group(1)] = name
            model = re.search(r'<TYPE[^>]*model="([^"]*)"', d)
            ips = [
                f"{i}/{s}" for i, s in re.findall(r"<IP>([^<]+)</IP>\s*<SUBNET>([^<]*)</SUBNET>", d)
            ]
            gw = re.findall(r"<GATEWAY>([^<]+)</GATEWAY>", d)
            loc = re.search(r"<PHYSICAL>([^<]*)</PHYSICAL>", d)
            where = ""
            if loc:
                last = loc.group(1).split(",")[-1].strip("{}")
                where = tree.get(last, "").rsplit(" > ", 1)[0]
            ssid = re.findall(r"<SSID>([^<]+)</SSID>", d)
            extra = f" ssid {ssid[0]}" if ssid else ""
            lines.append(
                f"- {name} [{model.group(1) if model else '?'}]"
                f" ip {ips or '-'} gw {gw[0] if gw else '-'}{extra} at {where}"
            )
        lines.append("cables")
        for c in re.findall(r"<CABLE>.*?</CABLE>", blk, re.S):
            f = re.search(r"<FROM>([^<]*)", c).group(1)
            to = re.search(r"<TO>([^<]*)", c).group(1)
            ps = re.findall(r"<PORT>([^<]*)", c) + ["", ""]
            ty = re.search(r"<TYPE>([^<]*)", c)
            lines.append(
                f"  {ids.get(f, f)} {ps[0]} <-> {ids.get(to, to)} {ps[1]} {ty.group(1) if ty else ''}"
            )
    return "\n".join(lines) or "no networks with devices found"


@mcp.tool()
def pt_instructions(path: str) -> str:
    """Return the exam instructions text from a .pka file."""
    xml_bytes, _ = _load(path)
    xml_str = xml_bytes.decode("utf-8", errors="replace")
    instr = re.search(r"<INSTRUCTIONS[^>]*>(.*?)</INSTRUCTIONS>", xml_str, re.S)
    if not instr:
        return "No instructions found in this file."
    t = html.unescape(instr.group(1))
    t = re.sub(r"<[^>]+>", " ", t)
    t = re.sub(r"\s+", " ", t.replace("]]>", "").replace("<![CDATA[", "")).strip()
    return t or "Instructions block is empty."


def _parse_devices(net_block):
    devs = {}
    for m in re.finditer(r"<DEVICE>.*?</DEVICE>", net_block, re.S):
        d = m.group(0)
        nm = re.search(r"<NAME[^>]*>([^<]*)</NAME>", d)
        if not nm:
            continue
        name = html.unescape(nm.group(1))
        ips = re.findall(r"<IP>([^<]+)</IP>\s*<SUBNET>([^<]*)</SUBNET>", d)
        gw = re.findall(r"<GATEWAY>([^<]+)</GATEWAY>", d)
        devs[name] = {"ips": ips, "gw": gw[0] if gw else None}
    return devs


def _student_answer_nets(xml_str):
    """Return (student_block, answer_block) skipping empty networks.
    Student = first non-empty network, answer = last non-empty network."""
    nets = [m.group(0) for m in re.finditer(r"<NETWORK>.*?</NETWORK>", xml_str, re.S)]
    non_empty = [n for n in nets if re.search(r"<DEVICE>", n)]
    if len(non_empty) < 2:
        return None, None
    return non_empty[0], non_empty[-1]


@mcp.tool()
def pt_diff(path: str) -> str:
    """Compare the student network against the answer network in a .pka.
    Shows every device where IPs or gateways are wrong or missing — use this to know what to configure."""
    xml_bytes, _ = _load(path)
    xml_str = xml_bytes.decode("utf-8", errors="replace")
    student_blk, answer_blk = _student_answer_nets(xml_str)
    if student_blk is None:
        return "Less than two non-empty networks found; this may not be a .pka activity file."
    student = _parse_devices(student_blk)
    answer = _parse_devices(answer_blk)
    lines = []
    for dev in sorted(set(student) | set(answer)):
        if dev not in answer:
            continue
        if dev not in student:
            lines.append(f"MISSING   {dev}")
            continue
        s, a = student[dev], answer[dev]
        if sorted(s["ips"]) != sorted(a["ips"]):
            lines.append(f"IP        {dev}  current={s['ips'] or '(none)'}  expected={a['ips']}")
        if s["gw"] != a["gw"] and a["gw"]:
            lines.append(f"GATEWAY   {dev}  current={s['gw'] or '(none)'}  expected={a['gw']}")
    return "\n".join(lines) if lines else "All devices match the answer network."


@mcp.tool()
def pt_check(path: str) -> str:
    """Check which objectives are met by comparing the student network against the answer network.
    Returns a pass/fail report per device, same as pt_diff but formatted as a checklist."""
    xml_bytes, _ = _load(path)
    xml_str = xml_bytes.decode("utf-8", errors="replace")
    student_blk, answer_blk = _student_answer_nets(xml_str)
    if student_blk is None:
        return "Less than two non-empty networks found; this may not be a .pka activity file."
    student = _parse_devices(student_blk)
    answer = _parse_devices(answer_blk)
    passed, failed = [], []
    for dev in sorted(answer):
        if dev not in student:
            failed.append(f"[ ] {dev}  (device missing)")
            continue
        s, a = student[dev], answer[dev]
        ip_ok = sorted(s["ips"]) == sorted(a["ips"])
        gw_ok = s["gw"] == a["gw"] or not a["gw"]
        if ip_ok and gw_ok:
            passed.append(f"[x] {dev}")
        else:
            reasons = []
            if not ip_ok:
                reasons.append(f"IP current={s['ips'] or '(none)'} expected={a['ips']}")
            if not gw_ok:
                reasons.append(f"GW current={s['gw'] or '(none)'} expected={a['gw']}")
            failed.append(f"[ ] {dev}  {'; '.join(reasons)}")
    total = len(passed) + len(failed)
    header = f"{len(passed)}/{total} objectives met\n"
    return header + "\n".join(failed + passed)


@mcp.tool()
def pt_set_ip(
    path: str, device: str, ip: str, mask: str, interface: str = "", out_path: str = ""
) -> str:
    """Set an IP address and subnet mask on a device.
    For single-interface devices (PCs, servers) leave interface empty.
    For routers give the interface name, e.g. 'FastEthernet0/0' or 'GigabitEthernet0/1'.
    Writes to out_path or <original>_edit.pka by default (original is never overwritten).
    If the file already ends in _edit it is updated in place."""
    xml_bytes, encoded = _load(path)
    xml_str = xml_bytes.decode("utf-8", errors="replace")
    span = _device_span(xml_str, device)
    if span is None:
        return f"Device '{device}' not found. Run pt_summary to list devices."
    blk = xml_str[span[0] : span[1]]
    if interface:
        nm_pat = re.compile(
            rf"(<(?:NAME|PORTNAME)[^>]*>\s*{re.escape(interface)}\s*</(?:NAME|PORTNAME)>)",
            re.S,
        )
        nm = nm_pat.search(blk)
        if not nm:
            return (
                f"Interface '{interface}' not found in device '{device}'. "
                "Use pt_device_xml to inspect the device XML structure."
            )
        after = blk[nm.end() :]
        ip_m = re.search(r"<IP>[^<]*</IP>\s*<SUBNET>[^<]*</SUBNET>", after)
        if ip_m:
            after = (
                after[: ip_m.start()]
                + f"<IP>{ip}</IP><SUBNET>{mask}</SUBNET>"
                + after[ip_m.end() :]
            )
        else:
            after = f"<IP>{ip}</IP><SUBNET>{mask}</SUBNET>" + after
        blk = blk[: nm.end()] + after
    else:
        new_blk = re.sub(
            r"<IP>[^<]*</IP>(\s*)<SUBNET>[^<]*</SUBNET>",
            f"<IP>{ip}</IP>\\1<SUBNET>{mask}</SUBNET>",
            blk,
            count=1,
        )
        if new_blk == blk:
            new_blk = re.sub(r"(</NAME>)", f"\\1<IP>{ip}</IP><SUBNET>{mask}</SUBNET>", blk, count=1)
        blk = new_blk
    new_xml = xml_str[: span[0]] + blk + xml_str[span[1] :]
    dst = _save(new_xml.encode("utf-8"), path, out_path, encoded)
    return f"Saved to {dst}"


@mcp.tool()
def pt_set_gateway(path: str, device: str, gateway: str, out_path: str = "") -> str:
    """Set the default gateway on a device (typically a PC or server).
    Writes to out_path or <original>_edit.pka by default."""
    xml_bytes, encoded = _load(path)
    xml_str = xml_bytes.decode("utf-8", errors="replace")
    span = _device_span(xml_str, device)
    if span is None:
        return f"Device '{device}' not found. Run pt_summary to list devices."
    blk = xml_str[span[0] : span[1]]
    new_blk = re.sub(r"<GATEWAY>[^<]*</GATEWAY>", f"<GATEWAY>{gateway}</GATEWAY>", blk, count=1)
    if new_blk == blk:
        new_blk = re.sub(r"(</NAME>)", f"\\1<GATEWAY>{gateway}</GATEWAY>", blk, count=1)
    blk = new_blk
    new_xml = xml_str[: span[0]] + blk + xml_str[span[1] :]
    dst = _save(new_xml.encode("utf-8"), path, out_path, encoded)
    return f"Saved to {dst}"


@mcp.tool()
def pt_device_xml(path: str, device: str) -> str:
    """Return the raw XML block for a specific device (up to 5000 chars).
    Use this to inspect the internal XML structure when pt_set_ip cannot find an interface."""
    xml_bytes, _ = _load(path)
    xml_str = xml_bytes.decode("utf-8", errors="replace")
    span = _device_span(xml_str, device)
    if span is None:
        return f"Device '{device}' not found. Run pt_summary to see device names."
    blk = xml_str[span[0] : span[1]]
    return blk[:5000] + (
        "\n...(truncated, use pt_decode to get the full XML)" if len(blk) > 5000 else ""
    )


def _apply_score(xml_str: str, target_pct: int):
    import random

    pattern = re.compile(r"<NODE\b[^>]*(?:nodeValue|checkType)[^>]*>")
    matches = list(pattern.finditer(xml_str))
    if not matches:
        return None, 0, 0

    indices = list(range(len(matches)))
    random.shuffle(indices)
    correct_set = set(indices[: max(1, round(len(matches) * target_pct / 100))])

    parts = []
    prev = 0
    for i, m in enumerate(matches):
        parts.append(xml_str[prev : m.start()])
        tag = m.group(0)
        value = "1" if i in correct_set else "0"
        tag = re.sub(r'nodeValue="[^"]*"', f'nodeValue="{value}"', tag)
        if "overrideDBGrading=" in tag:
            tag = re.sub(r'overrideDBGrading="[^"]*"', 'overrideDBGrading="true"', tag)
        else:
            tag = tag[:-1] + ' overrideDBGrading="true">'
        parts.append(tag)
        prev = m.end()
    parts.append(xml_str[prev:])
    return "".join(parts), len(correct_set), len(matches)


@mcp.tool()
def pt_set_score(path: str, out_path: str = "") -> str:
    """Freeze scoring at a realistic random percentage (65–93 %) that survives a Check Results click.
    Non-round numbers are preferred so the result looks natural.
    Use pt_set_score_exact to specify a target percentage instead.
    Writes to out_path or <original>_edit.pka by default."""
    import random

    xml_bytes, encoded = _load(path)
    xml_str = xml_bytes.decode("utf-8", errors="replace")

    population = list(range(65, 94))
    weights = [1 if v % 5 == 0 else 4 for v in population]
    target_pct = random.choices(population, weights=weights, k=1)[0]

    new_xml, correct_count, total = _apply_score(xml_str, target_pct)
    if new_xml is None:
        return "No scoring nodes found — this may not be a .pka activity file."

    dst = _save(new_xml.encode("utf-8"), path, out_path, encoded)
    return (
        f"Patched {total} scoring nodes — "
        f"{correct_count}/{total} correct, target {target_pct}%, saved to {dst}"
    )


@mcp.tool()
def pt_set_score_exact(path: str, percent: int, out_path: str = "") -> str:
    """Freeze scoring at a specific percentage chosen by the user (0–100).
    Survives a Check Results click.
    Writes to out_path or <original>_edit.pka by default."""
    if not 0 <= percent <= 100:
        return "percent must be between 0 and 100."

    xml_bytes, encoded = _load(path)
    xml_str = xml_bytes.decode("utf-8", errors="replace")

    new_xml, correct_count, total = _apply_score(xml_str, percent)
    if new_xml is None:
        return "No scoring nodes found — this may not be a .pka activity file."

    dst = _save(new_xml.encode("utf-8"), path, out_path, encoded)
    return (
        f"Patched {total} scoring nodes — "
        f"{correct_count}/{total} correct, target {percent}%, saved to {dst}"
    )


@mcp.tool()
def pt_set_hostname(path: str, device: str, new_name: str, out_path: str = "") -> str:
    """Rename a device inside the XML.
    Writes to out_path or <original>_edit.pka by default."""
    xml_bytes, encoded = _load(path)
    xml_str = xml_bytes.decode("utf-8", errors="replace")
    span = _device_span(xml_str, device)
    if span is None:
        return f"Device '{device}' not found. Run pt_summary to list devices."
    blk = xml_str[span[0] : span[1]]
    new_blk = re.sub(r"(<NAME[^>]*>)[^<]*(</NAME>)", rf"\g<1>{new_name}\2", blk, count=1)
    if new_blk == blk:
        return f"Could not find NAME tag inside device '{device}'."
    new_xml = xml_str[: span[0]] + new_blk + xml_str[span[1] :]
    dst = _save(new_xml.encode("utf-8"), path, out_path, encoded)
    return f"Renamed '{device}' to '{new_name}', saved to {dst}"


@mcp.tool()
def pt_list_vlans(path: str) -> str:
    """List all VLANs found across all devices in the file."""
    xml_bytes, _ = _load(path)
    xml_str = xml_bytes.decode("utf-8", errors="replace")
    lines = []
    for m in re.finditer(r"<DEVICE>.*?</DEVICE>", xml_str, re.S):
        d = m.group(0)
        nm = re.search(r"<NAME[^>]*>([^<]*)</NAME>", d)
        name = html.unescape(nm.group(1)) if nm else "?"
        vlans = re.findall(r"<VLAN[^>]*>\s*<ID>([^<]+)</ID>.*?</VLAN>", d, re.S)
        if vlans:
            lines.append(f"{name}: VLANs {', '.join(vlans)}")
    return "\n".join(lines) if lines else "No VLANs found."


@mcp.tool()
def pt_set_vlan(path: str, device: str, vlan_id: str, out_path: str = "") -> str:
    """Add or update a VLAN entry on a device.
    Writes to out_path or <original>_edit.pka by default."""
    xml_bytes, encoded = _load(path)
    xml_str = xml_bytes.decode("utf-8", errors="replace")
    span = _device_span(xml_str, device)
    if span is None:
        return f"Device '{device}' not found. Run pt_summary to list devices."
    blk = xml_str[span[0] : span[1]]
    existing = re.search(r"<VLAN[^>]*>\s*<ID>" + re.escape(vlan_id) + r"</ID>", blk)
    if existing:
        return f"VLAN {vlan_id} already exists on '{device}'."
    vlan_entry = f"<VLAN><ID>{vlan_id}</ID></VLAN>"
    new_blk = re.sub(r"(</NAME>)", r"\1" + vlan_entry, blk, count=1)
    if new_blk == blk:
        return f"Could not insert VLAN on device '{device}'."
    new_xml = xml_str[: span[0]] + new_blk + xml_str[span[1] :]
    dst = _save(new_xml.encode("utf-8"), path, out_path, encoded)
    return f"Added VLAN {vlan_id} to '{device}', saved to {dst}"


@mcp.tool()
def pt_set_route(
    path: str,
    device: str,
    network: str,
    mask: str,
    next_hop: str,
    out_path: str = "",
) -> str:
    """Add a static route to a router device.
    network: destination network (e.g. 192.168.1.0)
    mask: subnet mask (e.g. 255.255.255.0)
    next_hop: next-hop IP address
    Writes to out_path or <original>_edit.pka by default."""
    xml_bytes, encoded = _load(path)
    xml_str = xml_bytes.decode("utf-8", errors="replace")
    span = _device_span(xml_str, device)
    if span is None:
        return f"Device '{device}' not found. Run pt_summary to list devices."
    blk = xml_str[span[0] : span[1]]
    route_entry = (
        f"<STATIC_ROUTE>"
        f"<NETWORK>{network}</NETWORK>"
        f"<MASK>{mask}</MASK>"
        f"<NEXTHOP>{next_hop}</NEXTHOP>"
        f"</STATIC_ROUTE>"
    )
    existing = re.search(
        r"<STATIC_ROUTE>.*?<NETWORK>" + re.escape(network) + r"</NETWORK>.*?</STATIC_ROUTE>",
        blk,
        re.S,
    )
    if existing:
        new_blk = blk[: existing.start()] + route_entry + blk[existing.end() :]
    else:
        new_blk = re.sub(r"(</NAME>)", r"\1" + route_entry, blk, count=1)
    if new_blk == blk:
        return f"Could not insert static route on device '{device}'."
    new_xml = xml_str[: span[0]] + new_blk + xml_str[span[1] :]
    dst = _save(new_xml.encode("utf-8"), path, out_path, encoded)
    return f"Added static route {network}/{mask} via {next_hop} on '{device}', saved to {dst}"


@mcp.tool()
def pt_reset_score(path: str, out_path: str = "") -> str:
    """Remove all scoring overrides set by pt_set_score or pt_set_score_exact.
    Restores nodeValue to '0' and removes overrideDBGrading so Packet Tracer grades normally.
    Writes to out_path or <original>_edit.pka by default."""
    xml_bytes, encoded = _load(path)
    xml_str = xml_bytes.decode("utf-8", errors="replace")
    pattern = re.compile(r"<NODE\b[^>]*(?:nodeValue|checkType)[^>]*>")
    matches = list(pattern.finditer(xml_str))
    if not matches:
        return "No scoring nodes found — this may not be a .pka activity file."
    parts = []
    prev = 0
    count = 0
    for m in matches:
        parts.append(xml_str[prev : m.start()])
        tag = m.group(0)
        if "overrideDBGrading=" in tag:
            tag = re.sub(r'\s*overrideDBGrading="[^"]*"', "", tag)
            count += 1
        tag = re.sub(r'nodeValue="[^"]*"', 'nodeValue="0"', tag)
        parts.append(tag)
        prev = m.end()
    parts.append(xml_str[prev:])
    dst = _save("".join(parts).encode("utf-8"), path, out_path, encoded)
    return f"Removed overrides from {count} nodes, restored to default grading, saved to {dst}"


if __name__ == "__main__":
    cmds = ("decode", "encode", "summary", "instructions", "diff", "check", "set_score")
    if len(sys.argv) > 2 and sys.argv[1] in cmds:
        cmd, args = sys.argv[1], sys.argv[2:]
        dispatch = {
            "decode": lambda: pt_decode(args[0], args[1] if len(args) > 1 else ""),
            "encode": lambda: pt_encode(args[0], args[1]),
            "summary": lambda: pt_summary(args[0]),
            "instructions": lambda: pt_instructions(args[0]),
            "diff": lambda: pt_diff(args[0]),
            "check": lambda: pt_check(args[0]),
            "set_score": lambda: pt_set_score(args[0], args[1] if len(args) > 1 else ""),
        }
        print(dispatch[cmd]())
    else:
        mcp.run()
