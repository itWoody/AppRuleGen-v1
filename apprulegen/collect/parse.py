"""Разбор событий Windows (XML Event Log) в унифицированное представление."""
from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any

from ..util import iso_to_ts

CHANNELS = {
    "microsoft-windows-sysmon/operational": "sysmon",
    "security": "security",
    "system": "system",
}
CHANNEL_PATHS = {
    "sysmon": "Microsoft-Windows-Sysmon/Operational",
    "security": "Security",
    "system": "System",
}


def norm_channel(name: str) -> str:
    return CHANNELS.get((name or "").strip().lower(), (name or "").strip().lower())


def _local(tag: str) -> str:
    return tag.rsplit("}", 1)[-1]


def parse_event_xml(xml_text: str) -> dict | None:
    """XML события -> {'ts','host','channel','event_id','record_id','fields'}."""
    try:
        root = ET.fromstring(xml_text)
    except ET.ParseError:
        return None
    system = None
    data_node = None
    for child in root:
        name = _local(child.tag)
        if name == "System":
            system = child
        elif name in ("EventData", "UserData"):
            data_node = child
    if system is None:
        return None
    fields: dict[str, Any] = {}
    ev: dict[str, Any] = {"ts": 0.0, "host": "", "channel": "", "event_id": 0, "record_id": 0}
    for node in system:
        name = _local(node.tag)
        if name == "EventID":
            ev["event_id"] = int((node.text or "0").strip() or 0)
        elif name == "TimeCreated":
            st = node.attrib.get("SystemTime")
            if st:
                try:
                    ev["ts"] = iso_to_ts(st)
                except ValueError:
                    pass
        elif name == "EventRecordID":
            ev["record_id"] = int((node.text or "0").strip() or 0)
        elif name == "Channel":
            ev["channel"] = norm_channel(node.text or "")
            fields["Channel"] = (node.text or "").strip()
        elif name == "Computer":
            ev["host"] = (node.text or "").strip()
        elif name == "Provider":
            fields["Provider_Name"] = node.attrib.get("Name", "")
        elif name == "Security" and node.attrib.get("UserID"):
            fields.setdefault("UserID", node.attrib.get("UserID"))
    if data_node is not None:
        _collect_data(data_node, fields)
    fields["EventID"] = ev["event_id"]
    fields["Computer"] = ev["host"]
    ev["fields"] = fields
    return ev


def _collect_data(node, fields: dict) -> None:
    for child in node:
        name = _local(child.tag)
        if name == "Data":
            key = child.attrib.get("Name")
            val = (child.text or "").strip()
            if key:
                fields[key] = val
            else:
                fields.setdefault("Data", []).append(val)
        elif len(child):
            _collect_data(child, fields)
        else:
            fields[name] = (child.text or "").strip()


def from_flat(rec: dict) -> dict | None:
    """Плоская запись JSON (экспорт SIEM/Winlogbeat-подобный или формат СЗИ) -> событие."""
    if "fields" in rec and isinstance(rec["fields"], dict):
        fields = dict(rec["fields"])
        channel = norm_channel(rec.get("channel") or fields.get("Channel", ""))
        event_id = int(rec.get("event_id") or fields.get("EventID") or 0)
        host = rec.get("host") or fields.get("Computer", "")
        ts = rec.get("ts")
        if ts is None and rec.get("time"):
            ts = iso_to_ts(rec["time"])
    else:
        fields = {k: v for k, v in rec.items() if not k.startswith("_")}
        channel = norm_channel(rec.get("Channel") or rec.get("channel") or "")
        event_id = int(rec.get("EventID") or rec.get("event_id") or 0)
        host = rec.get("Computer") or rec.get("host") or ""
        t = rec.get("TimeCreated") or rec.get("UtcTime") or rec.get("@timestamp") or rec.get("time")
        ts = iso_to_ts(str(t)) if t else 0.0
    if not channel or not event_id:
        return None
    fields["EventID"] = event_id
    fields.setdefault("Computer", host)
    return {"ts": float(ts or 0.0), "host": host, "channel": channel, "event_id": event_id,
            "record_id": int(rec.get("record_id") or rec.get("EventRecordID") or 0), "fields": fields,
            "scenario": rec.get("_scenario") or rec.get("scenario")}
