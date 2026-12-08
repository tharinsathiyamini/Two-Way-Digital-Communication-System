"""
pdu_util.py - PDU helpers shared by all GNU Radio blocks (needs `pmt` only).

Every message in the system is a PDU: pair(meta dict, u8vector bytes).
    make_pdu({"typ": 1, "dst": 2}, b"data")  -> PMT
    parse_pdu(msg)                           -> (dict, bytes)
    make_json(obj) / parse_json(msg)         a Python object (dicts, lists, numbers, strings)
                                             as a PDU whose data is its JSON text. Used for the
                                             status messages of the dashboard: PMT lists are
                                             awkward and PMT symbols are never freed, a u8vector
                                             is neither.
"""

import json

import pmt


def make_pdu(meta: dict, data: bytes):
    data = bytes(data)
    return pmt.cons(pmt.to_pmt(dict(meta)), pmt.init_u8vector(len(data), list(data)))


def parse_pdu(msg):
    """-> (meta dict, bytes). Raises ValueError if msg is not a PDU."""
    if not pmt.is_pair(msg):
        raise ValueError("not a PDU (pair expected)")
    car, cdr = pmt.car(msg), pmt.cdr(msg)
    if not pmt.is_u8vector(cdr):
        raise ValueError("PDU data is not a u8vector")
    meta = pmt.to_python(car) if pmt.is_dict(car) else {}
    return (meta if isinstance(meta, dict) else {}), bytes(pmt.u8vector_elements(cdr))


def make_json(obj):
    return make_pdu({}, json.dumps(obj, separators=(",", ":")).encode("utf-8"))


def parse_json(msg):
    """-> the Python object of a make_json() PDU. Raises ValueError."""
    _, data = parse_pdu(msg)
    try:
        return json.loads(data.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"bad JSON PDU: {exc}") from exc
