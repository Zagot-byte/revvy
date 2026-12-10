"""get_data tool: read typed data at a global address."""
import json
from pathlib import Path
from revvy.tools.resolve import resolve, canon_addr

SCHEMA = {
    "name": "get_data",
    "description": "Read a global/data value at an address (tables, keys, configs).",
    "parameters": {
        "type": "object",
        "properties": {
            "addr": {"type": "string"},
            "count": {"type": "integer", "minimum": 1, "maximum": 256, "default": 64},
        },
        "required": ["addr"],
    },
}


def run(store, args: dict) -> str:
    addr_str = args.get("addr", "")
    count = min(256, max(1, int(args.get("count", 64))))

    # Resolve address
    addr = resolve(store, addr_str)
    if addr is None:
        # Try parsing as hex directly
        try:
            addr = canon_addr(addr_str)
        except Exception:
            return f"ERROR: invalid address {addr_str!r}"

    # Load blocks index
    blocks_path = Path(store.work_dir) / "data" / "blocks.json"
    if not blocks_path.exists():
        return "ERROR: data blocks not available for this binary."

    try:
        blocks = json.loads(blocks_path.read_text())
    except Exception as e:
        return f"ERROR: cannot read blocks.json: {e}"

    # Find block containing this address
    addr_int = int(addr, 16) if addr.startswith("0x") else int(addr, 16)
    target_block = None
    offset_in_block = 0

    for block in blocks:
        b_start = int(block.get("start", "0x0"), 16)
        b_size = block.get("size", 0)
        if b_start <= addr_int < b_start + b_size:
            target_block = block
            offset_in_block = addr_int - b_start
            break

    if target_block is None:
        return f"ERROR: address {addr} not in any initialised memory block."

    # Read binary data
    block_file = Path(store.work_dir) / "data" / target_block["file"]
    if not block_file.exists():
        return f"ERROR: block file {target_block['file']} not found."

    try:
        raw = block_file.read_bytes()
    except Exception as e:
        return f"ERROR: cannot read block file: {e}"

    data = raw[offset_in_block : offset_in_block + count]
    if not data:
        return f"ERROR: no data at offset {offset_in_block} in block."

    # Hexdump format
    lines = [f"DATA @{addr} ({len(data)} bytes)  block: {target_block.get('name', '?')}"]
    for i in range(0, len(data), 16):
        chunk = data[i:i+16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        ascii_part = "".join(chr(b) if 0x20 <= b < 0x7f else "." for b in chunk)
        lines.append(f"{addr_int + i:#010x}  {hex_part:<48}  {ascii_part}")

    return "\n".join(lines)
