
import os
import csv
import io
import json
from datetime import datetime, timezone
from xml.sax.saxutils import escape

from flask import (
    Flask,
    render_template,
    request,
    redirect,
    url_for,
    flash,
    send_file
)

from werkzeug.utils import secure_filename

from db import (
    init_db,
    get_dashboard_stats,
    get_recent_events,
    get_all_events,
    get_all_investigations,
    insert_events
)

from intelligence_engine import analyze_events

from investigation_store import (
    initialize_investigation_tables,
    create_investigation,
    get_investigation,
    get_investigation_events,
    get_available_events,
    link_event,
    add_investigation_note,
    get_investigation_notes,
    update_investigation_status
)


# --------------------------------------------------
# APPLICATION CONFIGURATION
# --------------------------------------------------

app = Flask(__name__)

app.secret_key = os.environ.get(
    "CYBERSCOPE_SECRET_KEY",
    os.environ.get(
        "CYBERCOPE_SECRET_KEY",
        "cyberscope-local-development-key"
    )
)

app.config["MAX_CONTENT_LENGTH"] = 2 * 1024 * 1024

ALLOWED_EXTENSIONS = {"csv", "json"}

ALLOWED_SEVERITIES = {
    "Low",
    "Medium",
    "High",
    "Critical"
}

ALLOWED_STATUSES = {
    "New",
    "Reviewed"
}

ALLOWED_PRIORITIES = {
    "Low",
    "Medium",
    "High",
    "Critical"
}

ALLOWED_CASE_STATUSES = {
    "Open",
    "In Progress",
    "Closed"
}

MAX_RECORDS = 1000


# --------------------------------------------------
# DATABASE INITIALIZATION
# --------------------------------------------------

init_db()
initialize_investigation_tables()


# --------------------------------------------------
# FILE VALIDATION
# --------------------------------------------------

def allowed_file(filename):

    return (
        "." in filename
        and filename.rsplit(".", 1)[1].lower()
        in ALLOWED_EXTENSIONS
    )


# --------------------------------------------------
# EVENT VALIDATION
# --------------------------------------------------

def validate_events(events):

    if not isinstance(events, list):
        raise ValueError("Invalid event data format.")

    if not events:
        raise ValueError("The uploaded file contains no events.")

    if len(events) > MAX_RECORDS:
        raise ValueError(
            f"Maximum {MAX_RECORDS} events are allowed per import."
        )

    validated_events = []

    required_fields = [
        "event_time",
        "source",
        "event_type",
        "severity",
        "description"
    ]

    optional_defaults = {
        "source_ip": "",
        "status": "New"
    }

    for index, event in enumerate(events, start=1):

        if not isinstance(event, dict):
            raise ValueError(
                f"Record {index}: Invalid event record."
            )

        clean_event = {}

        for field in required_fields:

            value = event.get(field)

            if value is None or not str(value).strip():
                raise ValueError(
                    f"Record {index}: Missing field '{field}'."
                )

            value = str(value).strip()

            if len(value) > 500:
                raise ValueError(
                    f"Record {index}: Field '{field}' is too long."
                )

            clean_event[field] = value

        severity = clean_event["severity"].title()

        if severity not in ALLOWED_SEVERITIES:
            raise ValueError(
                f"Record {index}: Invalid severity."
            )

        clean_event["severity"] = severity

        for field, default_value in optional_defaults.items():

            value = event.get(field, default_value)

            if value is None:
                value = default_value

            value = str(value).strip()

            if len(value) > 500:
                raise ValueError(
                    f"Record {index}: Field '{field}' is too long."
                )

            clean_event[field] = value

        if clean_event["status"] not in ALLOWED_STATUSES:
            raise ValueError(
                f"Record {index}: Status must be New or Reviewed."
            )

        validated_events.append(clean_event)

    return validated_events


# --------------------------------------------------
# READ CSV AND JSON FILES
# --------------------------------------------------

def read_uploaded_events(file):

    filename = file.filename

    if not filename or not allowed_file(filename):
        raise ValueError(
            "Only CSV and JSON files are supported."
        )

    file_content = file.read()

    if not file_content:
        raise ValueError("The uploaded file is empty.")

    try:
        content = file_content.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise ValueError("File must use UTF-8 encoding.")

    extension = filename.rsplit(".", 1)[1].lower()

    if extension == "csv":

        reader = csv.DictReader(io.StringIO(content))

        if not reader.fieldnames:
            raise ValueError("CSV file has no header row.")

        events = list(reader)

    elif extension == "json":

        try:
            data = json.loads(content)
        except json.JSONDecodeError:
            raise ValueError("Invalid JSON file format.")

        if isinstance(data, dict):
            events = data.get("events")
        else:
            events = data

    else:
        raise ValueError("Unsupported file format.")

    return validate_events(events)


# --------------------------------------------------
# DASHBOARD
# --------------------------------------------------

@app.route("/")
def home():

    stats = get_dashboard_stats()
    recent_events = get_recent_events()

    return render_template(
        "index.html",
        stats=stats,
        recent_events=recent_events
    )


# --------------------------------------------------
# EVENT EXPLORER
# --------------------------------------------------

@app.route("/events")
def events():

    search = request.args.get("search", "").strip()
    severity = request.args.get("severity", "").strip()

    if severity not in ALLOWED_SEVERITIES:
        severity = ""

    all_events = get_all_events(
        search=search,
        severity=severity
    )

    return render_template(
        "page.html",
        title="Event Explorer",
        icon="◈",
        description="Import, search and review security events.",
        events=all_events,
        search=search,
        severity=severity
    )


# --------------------------------------------------
# IMPORT SECURITY EVENTS
# --------------------------------------------------

@app.route("/import-events", methods=["POST"])
def import_events():

    uploaded_file = request.files.get("file")

    if uploaded_file is None or not uploaded_file.filename:

        flash("Please select a file to import.", "error")

        return redirect(url_for("events"))

    try:

        events_data = read_uploaded_events(uploaded_file)

        insert_events(events_data)

        flash(
            f"Successfully imported {len(events_data)} security events.",
            "success"
        )

    except ValueError as error:

        flash(str(error), "error")

    except Exception:

        app.logger.exception("Event import failed.")

        flash(
            "An unexpected error occurred during import.",
            "error"
        )

    return redirect(url_for("events"))


# --------------------------------------------------
# EVENT INTELLIGENCE
# --------------------------------------------------

@app.route("/intelligence")
def intelligence():

    stored_events = get_all_events()

    intelligence_results = analyze_events(stored_events)

    return render_template(
        "page.html",
        title="Event Intelligence",
        icon="🧠",
        description="Analyse security events and review intelligence findings.",
        intelligence_events=intelligence_results
    )


# --------------------------------------------------
# SECURITY EVENT TIMELINE
# --------------------------------------------------

@app.route("/timeline")
def timeline():

    search = request.args.get("search", "").strip()
    severity = request.args.get("severity", "").strip()

    if severity not in ALLOWED_SEVERITIES:
        severity = ""

    stored_events = get_all_events(
        search=search,
        severity=severity
    )

    timeline_events = sorted(
        stored_events,
        key=lambda event: event["event_time"]
    )

    return render_template(
        "page.html",
        title="Security Timeline",
        icon="◷",
        description="Explore security events in chronological order.",
        timeline_events=timeline_events,
        search=search,
        severity=severity
    )


# --------------------------------------------------
# INVESTIGATION CENTRE
# --------------------------------------------------

@app.route("/investigations")
def investigations():

    all_investigations = get_all_investigations()

    return render_template(
        "page.html",
        title="Investigation Centre",
        icon="⌕",
        description="Create cases, link security events and maintain analyst notes.",
        investigations=all_investigations
    )


# --------------------------------------------------
# CREATE INVESTIGATION
# --------------------------------------------------

@app.route("/investigations/create", methods=["POST"])
def create_investigation_route():

    title = request.form.get("title", "").strip()
    description = request.form.get("description", "").strip()
    priority = request.form.get("priority", "Medium").strip()

    if not title or len(title) > 150:

        flash(
            "Enter a case title between 1 and 150 characters.",
            "error"
        )

        return redirect(url_for("investigations"))

    if len(description) > 2000:

        flash(
            "Case description cannot exceed 2,000 characters.",
            "error"
        )

        return redirect(url_for("investigations"))

    if priority not in ALLOWED_PRIORITIES:

        flash("Invalid case priority.", "error")

        return redirect(url_for("investigations"))

    try:

        case_id = create_investigation(
            title,
            description,
            priority
        )

        flash(
            f"Investigation #{case_id} created successfully.",
            "success"
        )

        return redirect(
            url_for(
                "investigation_detail",
                investigation_id=case_id
            )
        )

    except Exception:

        app.logger.exception("Investigation creation failed.")

        flash(
            "Unable to create the investigation.",
            "error"
        )

        return redirect(url_for("investigations"))


# --------------------------------------------------
# INVESTIGATION DETAILS
# --------------------------------------------------

@app.route("/investigations/<int:investigation_id>")
def investigation_detail(investigation_id):

    case = get_investigation(investigation_id)

    if case is None:

        flash("Investigation case not found.", "error")

        return redirect(url_for("investigations"))

    linked_events = get_investigation_events(investigation_id)
    available_events = get_available_events(investigation_id)
    notes = get_investigation_notes(investigation_id)

    return render_template(
        "investigation_detail.html",
        case=case,
        linked_events=linked_events,
        available_events=available_events,
        notes=notes
    )


# --------------------------------------------------
# LINK EVENT TO INVESTIGATION
# --------------------------------------------------

@app.route(
    "/investigations/<int:investigation_id>/link-event",
    methods=["POST"]
)
def link_event_route(investigation_id):

    event_id = request.form.get("event_id", type=int)

    if event_id is None:

        flash("Select a valid security event.", "error")

        return redirect(
            url_for(
                "investigation_detail",
                investigation_id=investigation_id
            )
        )

    try:

        link_event(investigation_id, event_id)

        flash("Security event linked to investigation.", "success")

    except ValueError as error:

        flash(str(error), "error")

    except Exception:

        app.logger.exception("Event linking failed.")

        flash("Unable to link the security event.", "error")

    return redirect(
        url_for(
            "investigation_detail",
            investigation_id=investigation_id
        )
    )


# --------------------------------------------------
# ADD ANALYST NOTE
# --------------------------------------------------

@app.route(
    "/investigations/<int:investigation_id>/add-note",
    methods=["POST"]
)
def add_note_route(investigation_id):

    note = request.form.get("note", "").strip()

    if not note or len(note) > 2000:

        flash(
            "Enter a note between 1 and 2,000 characters.",
            "error"
        )

        return redirect(
            url_for(
                "investigation_detail",
                investigation_id=investigation_id
            )
        )

    try:

        add_investigation_note(
            investigation_id,
            note
        )

        flash("Analyst note added successfully.", "success")

    except ValueError as error:

        flash(str(error), "error")

    except Exception:

        app.logger.exception("Adding analyst note failed.")

        flash("Unable to add the analyst note.", "error")

    return redirect(
        url_for(
            "investigation_detail",
            investigation_id=investigation_id
        )
    )


# --------------------------------------------------
# UPDATE INVESTIGATION STATUS
# --------------------------------------------------

@app.route(
    "/investigations/<int:investigation_id>/update-status",
    methods=["POST"]
)
def update_case_status_route(investigation_id):

    status = request.form.get("status", "").strip()

    if status not in ALLOWED_CASE_STATUSES:

        flash("Invalid investigation status.", "error")

    else:

        try:

            update_investigation_status(
                investigation_id,
                status
            )

            flash("Investigation status updated.", "success")

        except ValueError as error:

            flash(str(error), "error")

        except Exception:

            app.logger.exception("Status update failed.")

            flash("Unable to update investigation status.", "error")

    return redirect(
        url_for(
            "investigation_detail",
            investigation_id=investigation_id
        )
    )


# --------------------------------------------------
# GENERATE INVESTIGATION PDF REPORT
# --------------------------------------------------

@app.route(
    "/investigations/<int:investigation_id>/report.pdf"
)
def download_investigation_report(investigation_id):

    case = get_investigation(investigation_id)

    if case is None:

        flash("Investigation case not found.", "error")

        return redirect(url_for("investigations"))

    linked_events = get_investigation_events(investigation_id)
    notes = get_investigation_notes(investigation_id)

    try:

        from reportlab.lib import colors
        from reportlab.lib.enums import TA_LEFT, TA_CENTER
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import (
            getSampleStyleSheet,
            ParagraphStyle
        )
        from reportlab.lib.units import mm
        from reportlab.platypus import (
            SimpleDocTemplate,
            Paragraph,
            Spacer,
            Table,
            TableStyle,
            KeepTogether
        )

    except ImportError:

        app.logger.exception("ReportLab is not installed.")

        flash(
            "PDF generation requires ReportLab. Install it using: "
            "python -m pip install reportlab",
            "error"
        )

        return redirect(
            url_for(
                "investigation_detail",
                investigation_id=investigation_id
            )
        )

    try:

        pdf_buffer = io.BytesIO()

        document = SimpleDocTemplate(
            pdf_buffer,
            pagesize=A4,
            rightMargin=18 * mm,
            leftMargin=18 * mm,
            topMargin=18 * mm,
            bottomMargin=18 * mm,
            title=f"CyberScope Investigation Report - Case {case['id']}",
            author="CyberScope"
        )

        styles = getSampleStyleSheet()

        title_style = ParagraphStyle(
            "CyberScopeTitle",
            parent=styles["Title"],
            fontName="Helvetica-Bold",
            fontSize=21,
            leading=26,
            textColor=colors.HexColor("#087E9B"),
            alignment=TA_LEFT,
            spaceAfter=5
        )

        subtitle_style = ParagraphStyle(
            "CyberScopeSubtitle",
            parent=styles["Normal"],
            fontSize=9,
            leading=13,
            textColor=colors.HexColor("#55717D"),
            spaceAfter=14
        )

        section_style = ParagraphStyle(
            "CyberScopeSection",
            parent=styles["Heading2"],
            fontName="Helvetica-Bold",
            fontSize=12,
            leading=16,
            textColor=colors.HexColor("#087E9B"),
            spaceBefore=12,
            spaceAfter=7
        )

        body_style = ParagraphStyle(
            "CyberScopeBody",
            parent=styles["BodyText"],
            fontSize=9,
            leading=14,
            textColor=colors.HexColor("#263D48"),
            spaceAfter=5
        )

        small_style = ParagraphStyle(
            "CyberScopeSmall",
            parent=styles["BodyText"],
            fontSize=7.5,
            leading=10,
            textColor=colors.HexColor("#425D68")
        )

        table_header_style = ParagraphStyle(
            "CyberScopeTableHeader",
            parent=small_style,
            fontName="Helvetica-Bold",
            textColor=colors.white
        )

        def safe_paragraph(value, style=body_style):

            if value is None or str(value).strip() == "":
                value = "Not provided"

            safe_text = escape(str(value))
            safe_text = safe_text.replace("\r\n", "\n")
            safe_text = safe_text.replace("\n", "<br/>")

            return Paragraph(safe_text, style)

        story = []

        generated_at = datetime.now(timezone.utc).strftime(
            "%Y-%m-%d %H:%M:%S UTC"
        )

        # Report heading
        story.append(
            Paragraph("CyberScope", title_style)
        )

        story.append(
            Paragraph(
                "SECURITY EVENT INVESTIGATION REPORT",
                subtitle_style
            )
        )

        story.append(
            Paragraph(
                f"Report generated: {escape(generated_at)}",
                small_style
            )
        )

        story.append(Spacer(1, 12))

        # Case information
        story.append(
            Paragraph("1. Investigation Overview", section_style)
        )

        overview_data = [
            [
                safe_paragraph("Investigation ID", table_header_style),
                safe_paragraph("Case Title", table_header_style)
            ],
            [
                safe_paragraph(f"#{case['id']}"),
                safe_paragraph(case["title"])
            ],
            [
                safe_paragraph("Priority", table_header_style),
                safe_paragraph("Status", table_header_style)
            ],
            [
                safe_paragraph(case["priority"]),
                safe_paragraph(case["status"])
            ],
            [
                safe_paragraph("Created At", table_header_style),
                safe_paragraph("Report Generated At", table_header_style)
            ],
            [
                safe_paragraph(case["created_at"]),
                safe_paragraph(generated_at)
            ]
        ]

        overview_table = Table(
            overview_data,
            colWidths=[85 * mm, 85 * mm]
        )

        overview_table.setStyle(
            TableStyle([
                (
                    "BACKGROUND",
                    (0, 0),
                    (-1, 0),
                    colors.HexColor("#087E9B")
                ),
                (
                    "BACKGROUND",
                    (0, 2),
                    (-1, 2),
                    colors.HexColor("#087E9B")
                ),
                (
                    "BACKGROUND",
                    (0, 4),
                    (-1, 4),
                    colors.HexColor("#087E9B")
                ),
                (
                    "BACKGROUND",
                    (0, 1),
                    (-1, 1),
                    colors.HexColor("#EAF8FB")
                ),
                (
                    "BACKGROUND",
                    (0, 3),
                    (-1, 3),
                    colors.HexColor("#EAF8FB")
                ),
                (
                    "BACKGROUND",
                    (0, 5),
                    (-1, 5),
                    colors.HexColor("#EAF8FB")
                ),
                (
                    "GRID",
                    (0, 0),
                    (-1, -1),
                    0.5,
                    colors.HexColor("#B8DCE5")
                ),
                (
                    "VALIGN",
                    (0, 0),
                    (-1, -1),
                    "TOP"
                ),
                (
                    "LEFTPADDING",
                    (0, 0),
                    (-1, -1),
                    8
                ),
                (
                    "RIGHTPADDING",
                    (0, 0),
                    (-1, -1),
                    8
                ),
                (
                    "TOPPADDING",
                    (0, 0),
                    (-1, -1),
                    7
                ),
                (
                    "BOTTOMPADDING",
                    (0, 0),
                    (-1, -1),
                    7
                )
            ])
        )

        story.append(overview_table)

        # Case description
        story.append(
            Paragraph("2. Case Description", section_style)
        )

        story.append(
            safe_paragraph(case["description"])
        )

        # Linked security events
        story.append(
            Paragraph(
                f"3. Linked Security Events ({len(linked_events)})",
                section_style
            )
        )

        if linked_events:

            event_rows = [[
                safe_paragraph("ID", table_header_style),
                safe_paragraph("Timestamp", table_header_style),
                safe_paragraph("Event Type", table_header_style),
                safe_paragraph("Source", table_header_style),
                safe_paragraph("Severity", table_header_style),
                safe_paragraph("Source IP", table_header_style)
            ]]

            for event in linked_events:

                event_rows.append([
                    safe_paragraph(event["id"], small_style),
                    safe_paragraph(event["event_time"], small_style),
                    safe_paragraph(event["event_type"], small_style),
                    safe_paragraph(event["source"], small_style),
                    safe_paragraph(event["severity"], small_style),
                    safe_paragraph(
                        event["source_ip"] or "—",
                        small_style
                    )
                ])

            event_table = Table(
                event_rows,
                colWidths=[
                    10 * mm,
                    35 * mm,
                    35 * mm,
                    30 * mm,
                    22 * mm,
                    28 * mm
                ],
                repeatRows=1
            )

            event_table.setStyle(
                TableStyle([
                    (
                        "BACKGROUND",
                        (0, 0),
                        (-1, 0),
                        colors.HexColor("#087E9B")
                    ),
                    (
                        "ROWBACKGROUNDS",
                        (0, 1),
                        (-1, -1),
                        [
                            colors.white,
                            colors.HexColor("#EAF8FB")
                        ]
                    ),
                    (
                        "GRID",
                        (0, 0),
                        (-1, -1),
                        0.4,
                        colors.HexColor("#B8DCE5")
                    ),
                    (
                        "VALIGN",
                        (0, 0),
                        (-1, -1),
                        "TOP"
                    ),
                    (
                        "LEFTPADDING",
                        (0, 0),
                        (-1, -1),
                        5
                    ),
                    (
                        "RIGHTPADDING",
                        (0, 0),
                        (-1, -1),
                        5
                    ),
                    (
                        "TOPPADDING",
                        (0, 0),
                        (-1, -1),
                        6
                    ),
                    (
                        "BOTTOMPADDING",
                        (0, 0),
                        (-1, -1),
                        6
                    )
                ])
            )

            story.append(event_table)

            story.append(Spacer(1, 6))

            story.append(
                Paragraph(
                    "Event descriptions are stored in CyberScope. "
                    "This report lists the linked event metadata.",
                    small_style
                )
            )

        else:

            story.append(
                safe_paragraph(
                    "No security events are linked to this investigation."
                )
            )

        # Analyst notes
        story.append(
            Paragraph(
                f"4. Analyst Notes ({len(notes)})",
                section_style
            )
        )

        if notes:

            for index, note in enumerate(notes, start=1):

                note_content = [
                    Paragraph(
                        f"Note {index}",
                        ParagraphStyle(
                            f"NoteHeading{index}",
                            parent=body_style,
                            fontName="Helvetica-Bold",
                            textColor=colors.HexColor("#087E9B"),
                            spaceAfter=3
                        )
                    ),
                    safe_paragraph(note["note"]),
                    Paragraph(
                        f"Recorded: {escape(str(note['created_at']))}",
                        small_style
                    ),
                    Spacer(1, 8)
                ]

                story.append(KeepTogether(note_content))

        else:

            story.append(
                safe_paragraph(
                    "No analyst notes have been recorded."
                )
            )

        # Report scope and disclaimer
        story.append(
            Paragraph("5. Report Scope", section_style)
        )

        story.append(
            safe_paragraph(
                "This document summarizes the investigation information, "
                "linked security event records and analyst notes currently "
                "stored in CyberScope. The report does not independently "
                "verify the events, confirm malicious activity, or replace "
                "a formal security assessment."
            )
        )

        story.append(Spacer(1, 12))

        story.append(
            Paragraph(
                "Generated by CyberScope Security Event Intelligence "
                "&amp; Investigation Platform",
                ParagraphStyle(
                    "CyberScopeFooterText",
                    parent=small_style,
                    alignment=TA_CENTER,
                    textColor=colors.HexColor("#55717D")
                )
            )
        )

        document.build(story)

        pdf_buffer.seek(0)

        safe_title = secure_filename(
            str(case["title"])
        ) or "investigation"

        filename = (
            f"CyberScope_Case_{case['id']}_{safe_title}.pdf"
        )

        return send_file(
            pdf_buffer,
            mimetype="application/pdf",
            as_attachment=True,
            download_name=filename
        )

    except Exception:

        app.logger.exception(
            "Investigation PDF generation failed."
        )

        flash(
            "Unable to generate the investigation PDF report.",
            "error"
        )

        return redirect(
            url_for(
                "investigation_detail",
                investigation_id=investigation_id
            )
        )


# --------------------------------------------------
# REPORTS
# --------------------------------------------------

@app.route("/reports")
def reports():

    return render_template(
        "page.html",
        title="Reports",
        icon="▤",
        description="Generate and review security investigation reports."
    )


# --------------------------------------------------
# SETTINGS
# --------------------------------------------------

@app.route("/settings")
def settings():

    return render_template(
        "page.html",
        title="Settings",
        icon="⚙",
        description="Configure CyberScope application preferences."
    )


# --------------------------------------------------
# FILE SIZE ERROR HANDLER
# --------------------------------------------------

@app.errorhandler(413)
def file_too_large(error):

    flash(
        "File is too large. Maximum allowed size is 2 MB.",
        "error"
    )

    return redirect(url_for("events"))


# --------------------------------------------------
# APPLICATION ENTRY POINT
# --------------------------------------------------

if __name__ == "__main__":

    app.run(
        host="127.0.0.1",
        port=5000,
        debug=True
    )
