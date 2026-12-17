import streamlit as st
import sqlite3
import hashlib
import json
import csv
import io
from pathlib import Path
from datetime import datetime, timedelta

APP_DIR = Path(__file__).parent
DB_PATH = APP_DIR / "tracewise.db"
EVIDENCE_DIR = APP_DIR / "evidence"
EVIDENCE_DIR.mkdir(exist_ok=True)

DEMO_USERS = {
    "manufacturer": {"password": "demo123", "role": "Manufacturer"},
    "transporter": {"password": "demo123", "role": "Transporter"},
    "warehouse": {"password": "demo123", "role": "Warehouse"},
    "distributor": {"password": "demo123", "role": "Distributor"},
    "auditor": {"password": "demo123", "role": "Auditor"},
}

def db():
    conn = sqlite3.connect(DB_PATH, check_same_thread=False)
    conn.row_factory = sqlite3.Row
    return conn

def init_db():
    with db() as conn:
        conn.execute("""
        CREATE TABLE IF NOT EXISTS shipments (
            shipment_id TEXT PRIMARY KEY,
            product_name TEXT NOT NULL,
            batch_id TEXT NOT NULL,
            planned_quantity INTEGER NOT NULL,
            source TEXT NOT NULL,
            destination TEXT NOT NULL,
            expected_delivery TEXT,
            created_by TEXT NOT NULL,
            created_at TEXT NOT NULL
        )""")
        conn.execute("""
        CREATE TABLE IF NOT EXISTS events (
            event_id INTEGER PRIMARY KEY AUTOINCREMENT,
            shipment_id TEXT NOT NULL,
            checkpoint TEXT NOT NULL,
            event_type TEXT NOT NULL,
            participant TEXT NOT NULL,
            role TEXT NOT NULL,
            quantity INTEGER NOT NULL,
            location TEXT NOT NULL,
            event_time TEXT NOT NULL,
            notes TEXT,
            evidence_name TEXT,
            evidence_hash TEXT,
            package_condition TEXT NOT NULL DEFAULT 'Not inspected',
            seal_status TEXT NOT NULL DEFAULT 'Not inspected',
            condition_notes TEXT,
            created_at TEXT NOT NULL,
            FOREIGN KEY(shipment_id) REFERENCES shipments(shipment_id)
        )""")
        # Safe schema migration for databases created by earlier TRACEWISE versions.
        event_columns = {row[1] for row in conn.execute("PRAGMA table_info(events)").fetchall()}
        for column, definition in [
            ("package_condition", "TEXT NOT NULL DEFAULT 'Not inspected'"),
            ("seal_status", "TEXT NOT NULL DEFAULT 'Not inspected'"),
            ("condition_notes", "TEXT")
        ]:
            if column not in event_columns:
                conn.execute(f"ALTER TABLE events ADD COLUMN {column} {definition}")
        conn.execute("""
        CREATE TABLE IF NOT EXISTS alerts (
            alert_id INTEGER PRIMARY KEY AUTOINCREMENT,
            shipment_id TEXT NOT NULL,
            alert_type TEXT NOT NULL,
            severity TEXT NOT NULL,
            description TEXT NOT NULL,
            event_id INTEGER,
            created_at TEXT NOT NULL
        )""")
        conn.execute("""
        CREATE TABLE IF NOT EXISTS users (
            username TEXT PRIMARY KEY,
            role TEXT NOT NULL
        )""")
        for username, info in DEMO_USERS.items():
            conn.execute("INSERT OR IGNORE INTO users(username, role) VALUES(?,?)",
                         (username, info["role"]))
        conn.commit()

def reset_existing_data_once():
    """Clear previously stored shipment data and evidence once for this app release.

    A marker prevents wiping newly created records on every Streamlit rerun/startup.
    Demo user accounts are retained.
    """
    marker = APP_DIR / ".tracewise_data_reset_v1"
    if marker.exists():
        return
    with db() as conn:
        # Delete child records before shipments.
        for table in ("events", "alerts", "shipments"):
            conn.execute(f"DELETE FROM {table}")
        conn.commit()
    # Clear previously uploaded evidence files as part of the requested data reset.
    for evidence_file in EVIDENCE_DIR.iterdir():
        if evidence_file.is_file():
            evidence_file.unlink()
    marker.write_text("Existing TRACEWISE shipment data cleared once.\n", encoding="utf-8")

def seed_demo():
    with db() as conn:
        exists = conn.execute("SELECT 1 FROM shipments WHERE shipment_id='SHP1001'").fetchone()
        if exists:
            return
        now = datetime.now()
        conn.execute("""
        INSERT INTO shipments VALUES(?,?,?,?,?,?,?,?,?)
        """, ("SHP1001", "Smartphones", "BATCH2026", 100,
              "Chennai Manufacturing Unit", "Coimbatore Distribution Centre",
              (now + timedelta(days=2)).strftime("%Y-%m-%d"),
              "manufacturer", (now - timedelta(days=1)).isoformat(timespec="seconds")))
        sample = [
            ("Factory Dispatch", "Dispatch", "manufacturer", "Manufacturer", 100,
             "Chennai Manufacturing Unit", now - timedelta(hours=20), "Initial dispatch of 100 units."),
            ("Transport Collection", "Collection", "transporter", "Transporter", 100,
             "Chennai Manufacturing Unit", now - timedelta(hours=18), "Transporter confirms collection."),
            ("Warehouse Receiving", "Receiving", "warehouse", "Warehouse", 100,
             "Salem Transit Warehouse", now - timedelta(hours=12), "Warehouse confirms 100 units."),
            ("Warehouse Dispatch", "Dispatch", "warehouse", "Warehouse", 100,
             "Salem Transit Warehouse", now - timedelta(hours=8), "Warehouse dispatches 100 units."),
            ("Distributor Receiving", "Receiving", "distributor", "Distributor", 92,
             "Coimbatore Distribution Centre", now - timedelta(hours=2), "Only 92 units physically recorded."),
        ]
        for checkpoint, event_type, participant, role, qty, location, event_time, notes in sample:
            conn.execute("""
            INSERT INTO events(shipment_id, checkpoint, event_type, participant, role,
                quantity, location, event_time, notes, created_at)
            VALUES(?,?,?,?,?,?,?,?,?,?)
            """, ("SHP1001", checkpoint, event_type, participant, role, qty,
                  location, event_time.isoformat(timespec="seconds"), notes,
                  datetime.now().isoformat(timespec="seconds")))
        conn.commit()

def get_shipments():
    with db() as conn:
        return conn.execute("SELECT * FROM shipments ORDER BY created_at DESC").fetchall()

def get_shipment(shipment_id):
    with db() as conn:
        return conn.execute("SELECT * FROM shipments WHERE shipment_id=?", (shipment_id,)).fetchone()

def get_events(shipment_id):
    with db() as conn:
        return conn.execute("""
        SELECT * FROM events WHERE shipment_id=?
        ORDER BY event_time ASC, event_id ASC
        """, (shipment_id,)).fetchall()

def add_shipment(data):
    with db() as conn:
        conn.execute("""
        INSERT INTO shipments(shipment_id, product_name, batch_id, planned_quantity,
            source, destination, expected_delivery, created_by, created_at)
        VALUES(?,?,?,?,?,?,?,?,?)
        """, data)
        conn.commit()

def add_event(data):
    with db() as conn:
        conn.execute("""
        INSERT INTO events(shipment_id, checkpoint, event_type, participant, role,
            quantity, location, event_time, notes, evidence_name, evidence_hash,
            package_condition, seal_status, condition_notes, created_at)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
        """, data)
        conn.commit()

def sha256_bytes(data):
    return hashlib.sha256(data).hexdigest()

def analyse_shipment(shipment, events):
    """Rule-based quantity and package-integrity checks with earliest-source backtracking."""
    findings = []
    ordered = list(events)
    if not ordered:
        return findings, None

    # Each candidate represents the first checkpoint where a discrepancy was
    # recorded. The participant is the person who submitted that record, not
    # necessarily the person who caused the damage.
    backtracking_candidates = []
    previous = None

    bad_package_conditions = {
        "damaged", "cracked", "crushed", "wet", "tampered", "other"
    }
    bad_seal_statuses = {"broken", "missing", "tampered", "other"}

    for event in ordered:
        qty = int(event["quantity"])
        package_condition = (event["package_condition"] or "Not inspected").strip()
        seal_status = (event["seal_status"] or "Not inspected").strip()
        condition_notes = (event["condition_notes"] or "").strip()

        if previous is not None:
            prev_qty = int(previous["quantity"])
            if qty < prev_qty:
                diff = prev_qty - qty
                findings.append({
                    "severity": "High", "type": "Quantity decrease",
                    "checkpoint": event["checkpoint"], "event_id": event["event_id"],
                    "description": (
                        f"Quantity changed from {prev_qty} at {previous['checkpoint']} "
                        f"to {qty} at {event['checkpoint']}. {diff} unit(s) are unexplained."
                    )
                })
                backtracking_candidates.append({
                    "event": event, "type": "Quantity discrepancy",
                    "previous": previous
                })
            elif qty > prev_qty:
                findings.append({
                    "severity": "Medium", "type": "Quantity increase",
                    "checkpoint": event["checkpoint"], "event_id": event["event_id"],
                    "description": (
                        f"Quantity increased from {prev_qty} to {qty}. "
                        "Check whether an authorized addition or merged shipment explains it."
                    )
                })

        package_bad = package_condition.lower() in bad_package_conditions
        seal_bad = seal_status.lower() in bad_seal_statuses

        if package_bad:
            severity = "High" if package_condition.lower() in {
                "damaged", "tampered", "cracked", "crushed"
            } else "Medium"
            findings.append({
                "severity": severity, "type": "Package integrity issue",
                "checkpoint": event["checkpoint"], "event_id": event["event_id"],
                "description": (
                    f"Package condition was recorded as '{package_condition}' by "
                    f"{event['participant']} ({event['role']}) at {event['location']}. "
                    + (f"Inspection notes: {condition_notes}" if condition_notes
                       else "No additional inspection notes were provided.")
                )
            })
            backtracking_candidates.append({
                "event": event, "type": "Package integrity issue",
                "previous": previous
            })

        if seal_bad:
            findings.append({
                "severity": "High", "type": "Seal integrity issue",
                "checkpoint": event["checkpoint"], "event_id": event["event_id"],
                "description": (
                    f"Seal status was recorded as '{seal_status}' by "
                    f"{event['participant']} ({event['role']}) at {event['location']}."
                )
            })
            backtracking_candidates.append({
                "event": event, "type": "Seal integrity issue",
                "previous": previous
            })

        previous = event

    for event in ordered:
        if not (event["location"] or "").strip():
            findings.append({
                "severity": "Medium", "type": "Missing location",
                "checkpoint": event["checkpoint"], "event_id": event["event_id"],
                "description": "This checkpoint has no recorded location."
            })

    final_qty = int(ordered[-1]["quantity"])
    planned = int(shipment["planned_quantity"])
    if final_qty != planned and not any(f["type"] == "Quantity decrease" for f in findings):
        findings.append({
            "severity": "High" if final_qty < planned else "Medium",
            "type": "Final quantity differs from plan",
            "checkpoint": ordered[-1]["checkpoint"],
            "event_id": ordered[-1]["event_id"],
            "description": f"Planned quantity is {planned}, but final recorded quantity is {final_qty}."
        })

    # Select the earliest event-level anomaly, regardless of whether it is a
    # quantity, package-condition, or seal discrepancy.
    if backtracking_candidates:
        backtracking_candidates.sort(
            key=lambda item: (item["event"]["event_time"], item["event"]["event_id"])
        )
        candidate = backtracking_candidates[0]
        event = candidate["event"]
        previous = candidate["previous"]
        first_mismatch = {
            "checkpoint": event["checkpoint"],
            "event_time": event["event_time"],
            "participant": event["participant"],
            "role": event["role"],
            "location": event["location"],
            "quantity": event["quantity"],
            "mismatch_type": candidate["type"],
            "package_condition": event["package_condition"],
            "seal_status": event["seal_status"],
            "condition_notes": event["condition_notes"] or "",
            "previous_checkpoint": previous["checkpoint"] if previous else None,
            "previous_participant": previous["participant"] if previous else None,
            "previous_package_condition": previous["package_condition"] if previous else None,
            "previous_seal_status": previous["seal_status"] if previous else None,
        }
    else:
        first_mismatch = None

    return findings, first_mismatch

def create_csv(shipment, events, findings):
    output = io.StringIO()
    writer = csv.writer(output)
    writer.writerow(["TRACEWISE Shipment Investigation Report"])
    writer.writerow(["Shipment ID", shipment["shipment_id"]])
    writer.writerow(["Product", shipment["product_name"]])
    writer.writerow(["Batch", shipment["batch_id"]])
    writer.writerow(["Planned quantity", shipment["planned_quantity"]])
    writer.writerow(["Source", shipment["source"]])
    writer.writerow(["Destination", shipment["destination"]])
    writer.writerow([])
    writer.writerow(["Checkpoint", "Event Type", "Participant", "Role", "Quantity",
                     "Location", "Event Time", "Package Condition", "Seal Status",
                     "Integrity Notes", "Evidence SHA-256", "Notes"])
    for e in events:
        writer.writerow([e["checkpoint"], e["event_type"], e["participant"], e["role"],
                         e["quantity"], e["location"], e["event_time"],
                         e["package_condition"] or "Not inspected",
                         e["seal_status"] or "Not inspected",
                         e["condition_notes"] or "",
                         e["evidence_hash"] or "", e["notes"] or ""])
    writer.writerow([])
    writer.writerow(["Findings"])
    writer.writerow(["Severity", "Type", "Checkpoint", "Description"])
    for f in findings:
        writer.writerow([f["severity"], f["type"], f["checkpoint"], f["description"]])
    return output.getvalue().encode("utf-8-sig")

def main():
    st.set_page_config(page_title="TRACEWISE", page_icon="📦", layout="wide")
    init_db()
    reset_existing_data_once()

    st.markdown("""
    <style>
    :root { --tw-ink:#14213d; --tw-muted:#64748b; --tw-line:#e2e8f0; --tw-accent:#1769aa; }
    .main-title {font-size:2.15rem;font-weight:850;letter-spacing:.02em;color:var(--tw-ink);text-transform:uppercase;}
    .sub-title {color:var(--tw-muted);font-size:1rem;text-transform:uppercase;}
    div[data-testid="stMetric"] {background:#f8fafc;padding:16px;border-radius:14px;border:1px solid var(--tw-line);}
    div[data-testid="stMetricLabel"] p {font-weight:750;text-transform:uppercase;letter-spacing:.06em;font-size:.76rem;}
    div[data-testid="stCaptionContainer"] p {text-transform:uppercase;letter-spacing:.025em;font-size:.72rem;}
    div[data-testid="stAlert"] p {text-transform:uppercase;}
    h1,h2,h3,h4 {text-transform:uppercase;letter-spacing:.035em;font-weight:800 !important;}
    .stMarkdown p {text-transform:uppercase;}
    div[data-testid="stSidebar"] {background:#f5f8fc;border-right:1px solid var(--tw-line);}
    div[data-testid="stSidebar"] [data-testid="stMarkdownContainer"] p {font-weight:650;}
    div[role="radiogroup"] label p {font-weight:750;text-transform:uppercase;letter-spacing:.035em;font-size:.78rem;}
    div[role="radiogroup"] label {border:1px solid var(--tw-line);border-radius:10px;padding:9px 14px;background:white;}
    div[role="radiogroup"] label:has(input:checked) {border-color:var(--tw-accent);background:#eaf3fb;}
    .stButton>button, .stDownloadButton>button, button[kind="primary"] {font-weight:800;text-transform:uppercase;letter-spacing:.04em;border-radius:10px;}
    div[data-testid="stTextInput"] label, div[data-testid="stSelectbox"] label,
    div[data-testid="stNumberInput"] label, div[data-testid="stDateInput"] label,
    div[data-testid="stTimeInput"] label, div[data-testid="stTextArea"] label,
    div[data-testid="stFileUploader"] label {font-weight:750;text-transform:uppercase;letter-spacing:.025em;font-size:.78rem;}
    .login-panel {padding:1.5rem;border:1px solid var(--tw-line);border-radius:18px;background:white;}
    .brand-kicker {font-size:.78rem;font-weight:800;letter-spacing:.16em;color:var(--tw-accent);text-transform:uppercase;}
    </style>
    """, unsafe_allow_html=True)

    if "user" not in st.session_state:
        st.session_state.user = None

    if st.session_state.user is None:
        st.markdown('<div class="brand-kicker">SUPPLY CHAIN VISIBILITY & CONTROL</div>', unsafe_allow_html=True)
        st.title("TRACEWISE")
        st.subheader("SHIPMENT INTEGRITY MANAGEMENT")
        st.write("A centralized platform for shipment registration, checkpoint verification, package-condition monitoring and audit investigations.")
        left, right = st.columns([1.05, 1], gap="large")
        with left:
            st.markdown("### SECURE ACCOUNT ACCESS")
            with st.container(border=True):
                username = st.selectbox("ACCOUNT ROLE", list(DEMO_USERS.keys()), format_func=lambda value: value.upper())
                password = st.text_input("PASSWORD", type="password")
                if st.button("SIGN IN", type="primary", use_container_width=True):
                    if username in DEMO_USERS and password == DEMO_USERS[username]["password"]:
                        st.session_state.user = {"username": username, "role": DEMO_USERS[username]["role"]}
                        st.rerun()
                    else:
                        st.error("INVALID ACCOUNT OR PASSWORD. PLEASE TRY AGAIN.")
                st.caption("ACCESS IS PROVIDED THROUGH YOUR ASSIGNED ROLE CREDENTIALS.")
        with right:
            st.markdown("### PLATFORM MODULES")
            with st.container(border=True):
                st.markdown("**SHIPMENT REGISTRATION**\n\nCreate and maintain shipment master records.")
                st.divider()
                st.markdown("**CHECKPOINT REPORTING**\n\nRecord quantities, package conditions and seal inspections.")
                st.divider()
                st.markdown("**AUDIT & INVESTIGATION**\n\nReview discrepancies, trace the earliest recorded anomaly and export reports.")
        return

    user = st.session_state.user
    st.sidebar.markdown("# 📦 TRACEWISE")
    st.sidebar.caption("SHIPMENT INTEGRITY MANAGEMENT")
    st.sidebar.divider()
    st.sidebar.markdown("**SIGNED-IN ACCOUNT**")
    st.sidebar.write(user["username"].upper())
    st.sidebar.caption(user["role"].upper())
    if st.sidebar.button("SIGN OUT", use_container_width=True):
        st.session_state.user = None
        st.rerun()

    ROLE_PAGES = {
        "Manufacturer": ["Register Shipment", "Add Checkpoint Record", "Shipment History"],
        "Transporter": ["Add Checkpoint Record", "Shipment History"],
        "Warehouse": ["Add Checkpoint Record", "Shipment History"],
        "Distributor": ["Add Checkpoint Record", "Shipment History"],
        "Auditor": ["Dashboard", "Verify & Investigate", "Shipment History"],
    }
    pages = ROLE_PAGES.get(user["role"], ["Shipment History"])
    st.markdown('<div class="brand-kicker">WORKSPACE / ' + user["role"].upper() + '</div>', unsafe_allow_html=True)
    page = st.radio("WORKSPACE NAVIGATION", pages, horizontal=True, label_visibility="collapsed", format_func=lambda value: value.upper())
    st.divider()

    if page not in ROLE_PAGES.get(user["role"], []):
        st.error("ACCESS DENIED. YOUR ROLE IS NOT AUTHORIZED TO OPEN THIS PAGE.")
        st.stop()

    if page == "Dashboard":
        if not (user["role"] == "Auditor"):
            st.error("Access denied. Your role is not authorized to use this page.")
            st.stop()
        st.markdown('<div class="main-title">TRACEWISE Dashboard</div>', unsafe_allow_html=True)
        st.markdown('<div class="sub-title">Cross-Claim Verification and Shipment Integrity Monitoring</div>', unsafe_allow_html=True)
        shipments = get_shipments()
        all_events = []
        for s in shipments:
            all_events.extend(get_events(s["shipment_id"]))
        total_shipments = len(shipments)
        flagged = 0
        total_alerts = 0
        for s in shipments:
            findings, _ = analyse_shipment(s, get_events(s["shipment_id"]))
            if any(f["severity"] == "High" for f in findings):
                flagged += 1
            total_alerts += len(findings)
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Total shipments", total_shipments)
        c2.metric("Checkpoint records", len(all_events))
        c3.metric("Shipments requiring review", flagged)
        c4.metric("Findings", total_alerts)
        st.markdown("### RECENT SHIPMENTS")
        if shipments:
            rows = []
            for s in shipments:
                events = get_events(s["shipment_id"])
                findings, first = analyse_shipment(s, events)
                rows.append({
                    "Shipment ID": s["shipment_id"],
                    "Product": s["product_name"],
                    "Planned Qty": s["planned_quantity"],
                    "Latest Qty": events[-1]["quantity"] if events else "-",
                    "Records": len(events),
                    "Review": "Review required" if findings else "No rule triggered"
                })
            st.dataframe(rows, use_container_width=True, hide_index=True)
        else:
            st.info("NO SHIPMENTS REGISTERED YET.")
        st.info("TRACEWISE flags inconsistencies in submitted records. A flag is an investigation lead, not proof of theft or fraud.")

    elif page == "Register Shipment":
        if not (user["role"] == "Manufacturer"):
            st.error("Access denied. Your role is not authorized to use this page.")
            st.stop()
        st.title("REGISTER A NEW SHIPMENT")
        st.write("CREATE THE MASTER SHIPMENT RECORD. USE A UNIQUE SHIPMENT ID.")
        with st.form("shipment_form"):
            col1, col2 = st.columns(2)
            with col1:
                shipment_id = st.text_input("Shipment ID", placeholder="e.g. SHP1002")
                product = st.text_input("Product name", placeholder="e.g. Laptops")
                batch = st.text_input("Batch ID", placeholder="e.g. BATCH-A22")
                quantity = st.number_input("Planned quantity", min_value=1, value=50, step=1)
            with col2:
                source = st.text_input("Source location", placeholder="e.g. Chennai Factory")
                destination = st.text_input("Destination", placeholder="e.g. Bengaluru Warehouse")
                expected = st.date_input("Expected delivery date")
            submitted = st.form_submit_button("Create shipment", type="primary")
        if submitted:
            if not all([shipment_id.strip(), product.strip(), batch.strip(), source.strip(), destination.strip()]):
                st.error("Please fill in all required fields.")
            elif get_shipment(shipment_id.strip()):
                st.error("That shipment ID already exists. Please use a unique ID.")
            else:
                add_shipment((shipment_id.strip(), product.strip(), batch.strip(), int(quantity),
                              source.strip(), destination.strip(), str(expected),
                              user["username"], datetime.now().isoformat(timespec="seconds")))
                st.success(f"Shipment {shipment_id} created successfully.")
                st.caption("Next: use 'Add Checkpoint Record' to record dispatch and receiving events.")

    elif page == "Add Checkpoint Record":
        if not (user["role"] == "Manufacturer" or user["role"] == "Transporter" or user["role"] == "Warehouse" or user["role"] == "Distributor"):
            st.error("Access denied. Your role is not authorized to use this page.")
            st.stop()
        st.title("ADD SHIPMENT CHECKPOINT RECORD")
        shipments = get_shipments()
        if not shipments:
            st.warning("Register a shipment first.")
        else:
            ids = [s["shipment_id"] for s in shipments]
            selected_id = st.selectbox("Select shipment", ids)
            shipment = get_shipment(selected_id)
            st.caption(f"{shipment['product_name']} | Batch {shipment['batch_id']} | Planned quantity: {shipment['planned_quantity']}")
            with st.form("event_form"):
                c1, c2 = st.columns(2)
                with c1:
                    checkpoint = st.text_input("Checkpoint name", placeholder="e.g. Salem Warehouse Receiving")
                    checkpoint_options = {
                        "Manufacturer": ["Dispatch"],
                        "Transporter": ["Collection", "In Transit", "Delivery / Handover"],
                        "Warehouse": ["Receiving", "Dispatch"],
                        "Distributor": ["Final Receiving"],
                    }
                    event_type = st.selectbox("Event type", checkpoint_options[user["role"]])
                    quantity = st.number_input("Quantity recorded at this checkpoint", min_value=0, value=int(shipment["planned_quantity"]), step=1)
                    location = st.text_input("Location", placeholder="e.g. Salem Warehouse")
                with c2:
                    participant = st.text_input("Participant / organization", value=user["username"])
                    role = user["role"]
                    st.text_input("Participant role", value=role, disabled=True)
                    event_date = st.date_input("Event date", value=datetime.now().date())
                    event_time = st.time_input("Event time", value=datetime.now().time().replace(second=0, microsecond=0))
                notes = st.text_area("Notes / handover details", placeholder="Describe what was checked or handed over.")
                st.markdown("#### PRODUCT & PACKAGE INTEGRITY INSPECTION")
                package_condition = st.selectbox("Package condition", ["Intact", "Damaged", "Cracked", "Crushed", "Wet", "Tampered", "Other", "Not inspected"])
                seal_status = st.selectbox("Seal status", ["Intact", "Broken", "Missing", "Not inspected"])
                condition_notes = st.text_area("Integrity inspection notes", placeholder="Describe visible damage or condition (if any).")
                uploaded = st.file_uploader("Supporting evidence (optional)", type=["png", "jpg", "jpeg", "pdf", "txt"])
                save = st.form_submit_button("Submit checkpoint record", type="primary")
            if save:
                if not checkpoint.strip() or not location.strip() or not participant.strip():
                    st.error("Checkpoint, location and participant are required.")
                else:
                    evidence_name, evidence_hash = None, None
                    if uploaded is not None:
                        raw = uploaded.getvalue()
                        evidence_hash = sha256_bytes(raw)
                        safe_name = f"{selected_id}_{datetime.now().strftime('%Y%m%d%H%M%S')}_{Path(uploaded.name).name}"
                        (EVIDENCE_DIR / safe_name).write_bytes(raw)
                        evidence_name = safe_name
                    dt = datetime.combine(event_date, event_time).isoformat(timespec="seconds")
                    add_event((selected_id, checkpoint.strip(), event_type, participant.strip(),
                               role, int(quantity), location.strip(), dt, notes.strip(),
                               evidence_name, evidence_hash, package_condition, seal_status,
                               condition_notes.strip(), datetime.now().isoformat(timespec="seconds")))
                    st.success("Checkpoint record submitted.")
                    if evidence_hash:
                        st.caption(f"Evidence SHA-256: {evidence_hash}")
                    st.info("Checkpoint record and product integrity inspection saved. Detailed integrity evidence is available to Auditor role.")

    elif page == "Verify & Investigate":
        if not (user["role"] == "Auditor"):
            st.error("Access denied. Your role is not authorized to use this page.")
            st.stop()
        st.title("VERIFY & INVESTIGATE SHIPMENT")
        shipments = get_shipments()
        if not shipments:
            st.warning("No shipments available.")
        else:
            selected_id = st.selectbox("Select shipment to investigate",
                                       [s["shipment_id"] for s in shipments], key="verify_select")
            shipment = get_shipment(selected_id)
            events = get_events(selected_id)
            findings, first = analyse_shipment(shipment, events)
            a, b, c = st.columns(3)
            a.metric("Planned quantity", shipment["planned_quantity"])
            b.metric("Latest recorded quantity", events[-1]["quantity"] if events else 0)
            delta = int(shipment["planned_quantity"]) - int(events[-1]["quantity"]) if events else 0
            c.metric("Unexplained difference vs plan", delta)
            st.markdown("### CROSS-CLAIM & PACKAGE INTEGRITY VERIFICATION RESULTS")
            st.caption("Checks include quantity changes, package condition and seal status across consecutive checkpoints.")
            if findings:
                for f in findings:
                    if f["severity"] == "High":
                        st.error(f"**{f['severity']} – {f['type']}** | {f['checkpoint']}\n\n{f['description']}")
                    elif f["severity"] == "Medium":
                        st.warning(f"**{f['severity']} – {f['type']}** | {f['checkpoint']}\n\n{f['description']}")
                    else:
                        st.info(f"**{f['severity']} – {f['type']}** | {f['checkpoint']}\n\n{f['description']}")
            else:
                st.success("NO DISCREPANCY WAS DETECTED IN THE RECORDED SHIPMENT DATA.")
            st.markdown("### FRAUD SOURCE BACKTRACKING")
            if first:
                st.error(f"**Earliest recorded discrepancy: {first['mismatch_type']}**")
                st.write(f"**Checkpoint:** {first['checkpoint']}")
                st.write(f"**Location:** {first['location']}")
                st.write(f"**Recorded by:** {first['participant']} ({first['role']})")
                st.write(f"**Recorded time:** {first['event_time']}")
                st.write(f"**Package condition:** {first['package_condition']} | **Seal status:** {first['seal_status']}")
                if first['condition_notes']:
                    st.write(f"**Inspection notes:** {first['condition_notes']}")
                if first['previous_checkpoint']:
                    st.write(f"**Previous checkpoint:** {first['previous_checkpoint']} (recorded by {first['previous_participant']})")
                    st.write(f"**Previous integrity status:** Package: {first['previous_package_condition']} | Seal: {first['previous_seal_status']}")
                    if str(first['previous_package_condition']).lower() == "intact" and str(first['package_condition']).lower() != "intact":
                        st.warning("The previous checkpoint recorded the package as intact, while this checkpoint first recorded a non-intact condition.")
                    if str(first['previous_seal_status']).lower() == "intact" and str(first['seal_status']).lower() != "intact":
                        st.warning("The previous checkpoint recorded the seal as intact, while this checkpoint first recorded a non-intact seal.")
                else:
                    st.info("This is the first checkpoint record, so there is no earlier checkpoint to compare against.")
                st.caption("This identifies the earliest recorded inconsistent checkpoint and the account that submitted it. It does not prove that this person caused the damage; the issue may have occurred between inspections. Review timestamps and supporting evidence before assigning responsibility.")
            elif events:
                st.success("No quantity or package-integrity discrepancy was found in the recorded checkpoint inspections.")
                st.caption("This result applies only to submitted records. A package marked 'Not inspected' cannot be treated as confirmed intact.")
            else:
                st.info("No checkpoint records have been submitted.")
            st.markdown("### SHIPMENT EVENT TIMELINE")
            if events:
                display = []
                for e in events:
                    display.append({
                        "Time": e["event_time"], "Checkpoint": e["checkpoint"],
                        "Event": e["event_type"], "Participant": e["participant"],
                        "Role": e["role"], "Quantity": e["quantity"],
                        "Location": e["location"], "Package condition": e["package_condition"],
                        "Seal status": e["seal_status"], "Integrity notes": e["condition_notes"] or ""
                    })
                st.dataframe(display, use_container_width=True, hide_index=True)
            report = create_csv(shipment, events, findings)
            st.download_button("DOWNLOAD INVESTIGATION REPORT (CSV)", report,
                               file_name=f"{selected_id}_tracewise_report.csv",
                               mime="text/csv", type="primary")

    elif page == "Shipment History":
        if not (user["role"] == "Manufacturer" or user["role"] == "Transporter" or user["role"] == "Warehouse" or user["role"] == "Distributor" or user["role"] == "Auditor"):
            st.error("Access denied. Your role is not authorized to use this page.")
            st.stop()
        st.title("SHIPMENT HISTORY")
        shipments = get_shipments()
        if not shipments:
            st.info("NO SHIPMENT RECORDS FOUND.")
        else:
            selected_id = st.selectbox("Select shipment", [s["shipment_id"] for s in shipments],
                                       key="history_select")
            shipment = get_shipment(selected_id)
            events = get_events(selected_id)
            st.subheader(f"{shipment['shipment_id']} – {shipment['product_name']}")
            st.write(f"Batch: {shipment['batch_id']} | Planned quantity: {shipment['planned_quantity']}")
            st.write(f"Route: {shipment['source']} → {shipment['destination']}")
            if events:
                for e in events:
                    with st.expander(f"{e['event_time']} | {e['checkpoint']} | {e['quantity']} units"):
                        st.write(f"**Participant:** {e['participant']} ({e['role']})")
                        st.write(f"**Event:** {e['event_type']}")
                        st.write(f"**Location:** {e['location']}")
                        st.write(f"**Notes:** {e['notes'] or 'No notes'}")
                        if user["role"] == "Auditor":
                            st.write(f"**Package condition:** {e['package_condition']} | **Seal status:** {e['seal_status']}")
                            st.write(f"**Integrity inspection notes:** {e['condition_notes'] or 'None'}")
                        if e["evidence_hash"]:
                            st.code(e["evidence_hash"], language="text")
                            st.caption(f"Evidence file: {e['evidence_name']}")
            else:
                st.info("NO CHECKPOINT EVENTS RECORDED FOR THIS SHIPMENT.")

if __name__ == "__main__":
    main()
