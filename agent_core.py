"""
Drone Security Analyst Agent - Core Logic
Simulates processing of telemetry + video frame descriptions,
maintains context, logs events, raises alerts, and indexes frames.
"""

from __future__ import annotations

import sqlite3
from dataclasses import dataclass, field, asdict
from datetime import datetime, time
from typing import List, Dict, Optional, Any
import json
import re
from collections import defaultdict


@dataclass
class Telemetry:
    timestamp: str  # "HH:MM" or full ISO
    location: str   # e.g. "main_gate", "garage", "perimeter_north"
    altitude_m: float
    battery_pct: float = 95.0
    docked: bool = True


@dataclass
class Frame:
    frame_id: int
    timestamp: str
    description: str  # simulated vision output, e.g. "blue Ford F150 at main gate"
    telemetry: Telemetry
    objects: List[str] = field(default_factory=list)
    activity: Optional[str] = None


@dataclass
class EventLog:
    timestamp: str
    message: str
    objects: List[str]
    location: str
    severity: str = "info"  # info | warning | critical


@dataclass
class Alert:
    timestamp: str
    message: str
    rule_id: str
    location: str
    severity: str  # warning | critical
    acknowledged: bool = False


class FrameIndex:
    """Simple frame-by-frame index backed by SQLite for query by time or object."""

    def __init__(self, db_path: str = ":memory:"):
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        self._init_schema()

    def _init_schema(self):
        cur = self.conn.cursor()
        cur.execute("""
            CREATE TABLE IF NOT EXISTS frames (
                frame_id INTEGER PRIMARY KEY,
                timestamp TEXT,
                description TEXT,
                location TEXT,
                altitude REAL,
                objects TEXT,  -- JSON list
                activity TEXT
            )
        """)
        cur.execute("""
            CREATE TABLE IF NOT EXISTS object_index (
                object_name TEXT,
                frame_id INTEGER,
                timestamp TEXT,
                location TEXT,
                FOREIGN KEY(frame_id) REFERENCES frames(frame_id)
            )
        """)
        cur.execute("CREATE INDEX IF NOT EXISTS idx_obj ON object_index(object_name)")
        cur.execute("CREATE INDEX IF NOT EXISTS idx_ts ON frames(timestamp)")
        self.conn.commit()

    def add_frame(self, frame: Frame):
        cur = self.conn.cursor()
        objs_json = json.dumps(frame.objects)
        cur.execute(
            "INSERT OR REPLACE INTO frames VALUES (?, ?, ?, ?, ?, ?, ?)",
            (
                frame.frame_id,
                frame.timestamp,
                frame.description,
                frame.telemetry.location,
                frame.telemetry.altitude_m,
                objs_json,
                frame.activity,
            ),
        )
        for obj in frame.objects:
            cur.execute(
                "INSERT INTO object_index VALUES (?, ?, ?, ?)",
                (obj.lower(), frame.frame_id, frame.timestamp, frame.telemetry.location),
            )
        self.conn.commit()

    def query_by_object(self, object_name: str) -> List[Dict]:
        cur = self.conn.cursor()
        cur.execute(
            """
            SELECT f.frame_id, f.timestamp, f.description, f.location, f.objects
            FROM frames f
            JOIN object_index o ON f.frame_id = o.frame_id
            WHERE o.object_name LIKE ?
            ORDER BY f.timestamp
            """,
            (f"%{object_name.lower()}%",),
        )
        rows = cur.fetchall()
        return [
            {
                "frame_id": r[0],
                "timestamp": r[1],
                "description": r[2],
                "location": r[3],
                "objects": json.loads(r[4]) if r[4] else [],
            }
            for r in rows
        ]

    def query_by_time_range(self, start: str, end: str) -> List[Dict]:
        cur = self.conn.cursor()
        cur.execute(
            """
            SELECT frame_id, timestamp, description, location, objects
            FROM frames
            WHERE timestamp >= ? AND timestamp <= ?
            ORDER BY timestamp
            """,
            (start, end),
        )
        rows = cur.fetchall()
        return [
            {
                "frame_id": r[0],
                "timestamp": r[1],
                "description": r[2],
                "location": r[3],
                "objects": json.loads(r[4]) if r[4] else [],
            }
            for r in rows
        ]

    def all_frames(self) -> List[Dict]:
        cur = self.conn.cursor()
        cur.execute(
            "SELECT frame_id, timestamp, description, location, objects FROM frames ORDER BY timestamp"
        )
        rows = cur.fetchall()
        return [
            {
                "frame_id": r[0],
                "timestamp": r[1],
                "description": r[2],
                "location": r[3],
                "objects": json.loads(r[4]) if r[4] else [],
            }
            for r in rows
        ]


class SecurityAgent:
    """
    Agentic core: processes frames sequentially, keeps running context
    (vehicle counts, loitering trackers, last seen objects), applies rules,
    emits logs and alerts.
    """

    def __init__(self):
        self.index = FrameIndex()
        self.logs: List[EventLog] = []
        self.alerts: List[Alert] = []
        self.context: Dict[str, Any] = {
            "vehicle_entries": defaultdict(int),  # object -> count
            "person_seen_times": defaultdict(list),  # location -> list of timestamps
            "last_objects": [],
            "processed_frames": 0,
            "day_summary_objects": set(),
        }
        self.rules = self._define_rules()

    def _define_rules(self) -> List[Dict]:
        """Alert rules. Designed to be easy to extend."""
        return [
            {
                "id": "loitering_night",
                "description": "Person loitering near gate/perimeter after midnight / late night",
                "severity": "critical",
                "check": self._rule_loitering_night,
            },
            {
                "id": "vehicle_repeat",
                "description": "Same vehicle type seen multiple times (possible reconnaissance)",
                "severity": "warning",
                "check": self._rule_vehicle_repeat,
            },
            {
                "id": "unauthorized_night_vehicle",
                "description": "Vehicle near gate after 22:00",
                "severity": "critical",
                "check": self._rule_night_vehicle,
            },
            {
                "id": "person_near_critical",
                "description": "Person detected near main gate or garage during off-hours",
                "severity": "warning",
                "check": self._rule_person_critical_zone,
            },
        ]

    def _parse_hour(self, ts: str) -> int:
        # Accept "00:01", "12:00", "2024-01-01 00:01" etc.
        try:
            if " " in ts:
                ts = ts.split()[-1]
            return int(ts.split(":")[0])
        except Exception:
            return 12

    def _extract_objects(self, description: str) -> List[str]:
        """Lightweight object extraction from simulated vision text."""
        desc = description.lower()
        objects = []
        # Vehicles
        vehicle_patterns = [
            (r"\b(blue\s+ford\s+f[- ]?150|ford\s+f[- ]?150|blue\s+truck)\b", "blue Ford F150"),
            (r"\b(white\s+sedan|sedan)\b", "white sedan"),
            (r"\b(black\s+suv|suv)\b", "black SUV"),
            (r"\b(delivery\s+van|van)\b", "delivery van"),
            (r"\b(motorcycle|bike)\b", "motorcycle"),
            (r"\b(truck)\b", "truck"),
            (r"\b(car)\b", "car"),
        ]
        for pat, name in vehicle_patterns:
            if re.search(pat, desc):
                objects.append(name)
                break  # one primary vehicle

        # People / activity
        if re.search(r"\b(person|man|woman|individual|pedestrian)\b", desc):
            objects.append("person")
        if re.search(r"\b(loitering|standing|waiting)\b", desc):
            objects.append("loitering")
        if re.search(r"\b(dog|animal)\b", desc):
            objects.append("animal")
        if re.search(r"\b(package|box)\b", desc):
            objects.append("package")

        # Fallback generic
        if not objects and "empty" not in desc and "clear" not in desc:
            # try to grab nouns roughly
            words = re.findall(r"\b[a-z]{4,}\b", desc)
            objects = list(dict.fromkeys(words[:3]))  # unique, preserve order

        return objects

    def _infer_activity(self, description: str, objects: List[str]) -> Optional[str]:
        desc = description.lower()
        if "entering" in desc or "entered" in desc or "arrival" in desc:
            return "entry"
        if "leaving" in desc or "exiting" in desc or "departed" in desc:
            return "exit"
        if "loitering" in desc or "standing" in desc:
            return "loitering"
        if "person" in objects:
            return "presence"
        if any("truck" in o or "sedan" in o or "suv" in o or "van" in o or "car" in o for o in objects):
            return "vehicle_presence"
        return None

    def _rule_loitering_night(self, frame: Frame) -> Optional[str]:
        hour = self._parse_hour(frame.timestamp)
        if hour >= 0 and hour < 5:  # midnight window
            if "person" in frame.objects or "loitering" in frame.objects:
                if frame.telemetry.location in ("main_gate", "garage", "perimeter_north", "perimeter_south"):
                    return f"Person loitering near {frame.telemetry.location} at {frame.timestamp}"
        return None

    def _rule_vehicle_repeat(self, frame: Frame) -> Optional[str]:
        for obj in frame.objects:
            if any(k in obj.lower() for k in ("ford", "truck", "sedan", "suv", "van", "car")):
                count = self.context["vehicle_entries"][obj]
                if count >= 2:
                    return f"{obj} has been observed {count} times today (possible repeated activity)"
        return None

    def _rule_night_vehicle(self, frame: Frame) -> Optional[str]:
        hour = self._parse_hour(frame.timestamp)
        if hour >= 22 or hour < 5:
            for obj in frame.objects:
                if any(k in obj.lower() for k in ("ford", "truck", "sedan", "suv", "van", "car", "motorcycle")):
                    if frame.telemetry.location in ("main_gate", "garage"):
                        return f"Unauthorized vehicle activity ({obj}) at {frame.telemetry.location} during night hours ({frame.timestamp})"
        return None

    def _rule_person_critical_zone(self, frame: Frame) -> Optional[str]:
        hour = self._parse_hour(frame.timestamp)
        if hour < 6 or hour >= 20:
            if "person" in frame.objects and frame.telemetry.location in ("main_gate", "garage"):
                return f"Person detected near critical zone ({frame.telemetry.location}) at {frame.timestamp}"
        return None

    def process_frame(self, frame: Frame) -> Dict[str, Any]:
        """Main agent step: analyze one frame, update state, emit logs/alerts."""
        # Extract
        if not frame.objects:
            frame.objects = self._extract_objects(frame.description)
        if not frame.activity:
            frame.activity = self._infer_activity(frame.description, frame.objects)

        # Update context
        self.context["processed_frames"] += 1
        self.context["last_objects"] = frame.objects
        for obj in frame.objects:
            self.context["day_summary_objects"].add(obj)
            if any(k in obj.lower() for k in ("ford", "truck", "sedan", "suv", "van", "car")):
                if frame.activity in ("entry", "vehicle_presence", None):
                    self.context["vehicle_entries"][obj] += 1

        if "person" in frame.objects:
            self.context["person_seen_times"][frame.telemetry.location].append(frame.timestamp)

        # Index
        self.index.add_frame(frame)

        # Log
        log_msg = f"{frame.description.capitalize()} (location: {frame.telemetry.location}, alt: {frame.telemetry.altitude_m}m)"
        if frame.objects:
            log_msg = f"{', '.join(frame.objects)} spotted at {frame.telemetry.location}, {frame.timestamp}."
            if frame.activity:
                log_msg = f"{log_msg} Activity: {frame.activity}."
        log = EventLog(
            timestamp=frame.timestamp,
            message=log_msg,
            objects=frame.objects,
            location=frame.telemetry.location,
        )
        self.logs.append(log)

        # Evaluate rules
        new_alerts = []
        for rule in self.rules:
            msg = rule["check"](frame)
            if msg:
                alert = Alert(
                    timestamp=frame.timestamp,
                    message=msg,
                    rule_id=rule["id"],
                    location=frame.telemetry.location,
                    severity=rule["severity"],
                )
                self.alerts.append(alert)
                new_alerts.append(alert)

        return {
            "frame": frame,
            "log": log,
            "alerts": new_alerts,
            "context_snapshot": {
                "vehicle_entries": dict(self.context["vehicle_entries"]),
                "objects_seen_today": list(self.context["day_summary_objects"]),
            },
        }

    def process_sequence(self, frames: List[Frame]) -> None:
        for f in frames:
            self.process_frame(f)

    def get_summary(self) -> str:
        objs = ", ".join(sorted(self.context["day_summary_objects"])) or "none"
        vehicles = dict(self.context["vehicle_entries"])
        veh_str = ", ".join(f"{k}×{v}" for k, v in vehicles.items()) or "none"
        return (
            f"Processed {self.context['processed_frames']} frames. "
            f"Objects observed: {objs}. "
            f"Vehicle activity: {veh_str}. "
            f"Alerts raised: {len(self.alerts)}."
        )

    def answer_question(self, question: str) -> str:
        """Simple follow-up Q&A over the indexed data + context."""
        q = question.lower().strip()

        if "summary" in q or "overview" in q or "what happened" in q:
            return self.get_summary()

        if "object" in q or "what was" in q or "seen" in q or "detected" in q:
            objs = sorted(self.context["day_summary_objects"])
            if not objs:
                return "No objects were detected in the processed frames."
            return f"Objects detected across the video: {', '.join(objs)}."

        if "truck" in q or "ford" in q or "vehicle" in q:
            results = self.index.query_by_object("truck") + self.index.query_by_object("ford") + self.index.query_by_object("sedan")
            # dedup by frame_id
            seen = set()
            unique = []
            for r in results:
                if r["frame_id"] not in seen:
                    seen.add(r["frame_id"])
                    unique.append(r)
            if not unique:
                return "No truck or vehicle events found in the index."
            lines = [f"- Frame {r['frame_id']} @ {r['timestamp']}: {r['description']} ({r['location']})" for r in unique]
            return "Vehicle-related events:\n" + "\n".join(lines)

        if "alert" in q or "warning" in q:
            if not self.alerts:
                return "No alerts were raised."
            lines = [f"- [{a.severity.upper()}] {a.timestamp}: {a.message}" for a in self.alerts]
            return "Alerts:\n" + "\n".join(lines)

        if "person" in q or "loiter" in q:
            results = self.index.query_by_object("person")
            if not results:
                return "No person detections found."
            lines = [f"- Frame {r['frame_id']} @ {r['timestamp']}: {r['description']}" for r in results]
            return "Person-related frames:\n" + "\n".join(lines)

        if "gate" in q:
            results = [r for r in self.index.all_frames() if "gate" in r["location"]]
            lines = [f"- {r['timestamp']}: {r['description']}" for r in results]
            return "Activity near gate:\n" + ("\n".join(lines) if lines else "None recorded.")

        # Default: try object search
        for word in q.split():
            if len(word) > 3:
                results = self.index.query_by_object(word)
                if results:
                    lines = [f"- Frame {r['frame_id']} @ {r['timestamp']}: {r['description']}" for r in results]
                    return f"Matches for '{word}':\n" + "\n".join(lines)

        return (
            "I can answer questions about objects seen, alerts, vehicles, persons, "
            "or give a summary. Try: 'What objects were in the video?', 'Show truck events', "
            "'Any alerts?', or 'Summarize the day'."
        )


def make_demo_frames() -> List[Frame]:
    """Simulated day of monitoring a fixed property (docked drone)."""
    data = [
        # Morning
        (1, "06:15", "empty driveway, clear view of main gate", "main_gate", 12.0),
        (2, "07:42", "white sedan entering through main gate", "main_gate", 11.5),
        (3, "08:05", "blue Ford F150 parked near garage", "garage", 10.0),
        (4, "09:20", "person walking near perimeter fence", "perimeter_north", 15.0),
        (5, "10:55", "delivery van at main gate, driver unloading package", "main_gate", 12.0),
        # Midday
        (6, "12:00", "blue Ford F150 still at garage", "garage", 10.0),
        (7, "13:30", "clear, no activity at main gate", "main_gate", 12.0),
        (8, "15:10", "black SUV driving past perimeter", "perimeter_south", 14.0),
        # Evening / night
        (9, "18:45", "person near main gate, standing", "main_gate", 11.0),
        (10, "20:15", "blue Ford F150 leaving garage area", "garage", 10.5),
        (11, "22:40", "white sedan approaching main gate", "main_gate", 12.0),
        (12, "00:01", "person loitering near main gate at midnight", "main_gate", 11.5),
        (13, "00:45", "person still near main gate", "main_gate", 11.5),
        (14, "02:10", "empty, clear view", "main_gate", 12.0),
        (15, "03:30", "motorcycle near perimeter_north", "perimeter_north", 14.0),
    ]
    frames = []
    for fid, ts, desc, loc, alt in data:
        frames.append(
            Frame(
                frame_id=fid,
                timestamp=ts,
                description=desc,
                telemetry=Telemetry(timestamp=ts, location=loc, altitude_m=alt, battery_pct=90 - fid),
            )
        )
    return frames
