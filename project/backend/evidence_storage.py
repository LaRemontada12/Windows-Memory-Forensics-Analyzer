import json
import sqlite3
from contextlib import closing

from database import DB_PATH


# Luu ket qua phan tich Volatility vao SQLite
def save_evidence(run_id: int, results: list) -> int:
    if not isinstance(results, list):
        raise ValueError("Analysis results must be a list")

    # Chuyen tung ban ghi thanh JSON
    records = []

    for index, record in enumerate(results):
        record_json = json.dumps(
            record,
            ensure_ascii=False
        )

        records.append((
            run_id,
            index,
            record_json
        ))

    # Luu du lieu vao bang evidence
    with closing(sqlite3.connect(DB_PATH)) as conn, conn:
        conn.executemany(
            """
            INSERT INTO evidence
            (run_id, record_index, record_json)
            VALUES (?, ?, ?)
            """,
            records
        )

    return len(records)


# Luu canh bao va lien ket den dung ban ghi evidence cua lan phan tich.
def save_findings(run_id: int, findings: list[dict]) -> int:
    if not findings:
        return 0

    with closing(sqlite3.connect(DB_PATH)) as conn, conn:
        conn.execute("PRAGMA foreign_keys = ON")
        conn.execute("BEGIN IMMEDIATE")

        run = conn.execute(
            """
            SELECT memory_images.case_id
            FROM analysis_runs
            JOIN memory_images ON memory_images.id = analysis_runs.image_id
            WHERE analysis_runs.id = ?
            """,
            (run_id,),
        ).fetchone()
        if run is None:
            raise ValueError(f"Analysis run {run_id} does not exist")
        case_id = run[0]

        evidence_rows = conn.execute(
            """
            SELECT record_index, id
            FROM evidence
            WHERE run_id = ? AND record_index IS NOT NULL
            """,
            (run_id,),
        ).fetchall()
        evidence_ids = dict(evidence_rows)
        if len(evidence_ids) != len(evidence_rows):
            raise ValueError(f"Analysis run {run_id} has duplicate record indexes")

        records = []
        for finding in findings:
            if finding["run_id"] != run_id:
                raise ValueError("Finding belongs to a different analysis run")

            record_index = finding["record_index"]
            evidence_id = evidence_ids.get(record_index)
            if evidence_id is None:
                raise ValueError(
                    f"Evidence record {record_index} was not found in run {run_id}"
                )

            records.append({
                "case_id": case_id,
                "rule_name": finding["rule_name"],
                "severity": finding.get("severity"),
                "description": finding["description"],
                "evidence_id": evidence_id,
                "match_key": finding.get("match_key", ""),
            })

        cursor = conn.executemany(
            """
            INSERT INTO findings
            (case_id, rule_name, severity, description, evidence_id, match_key)
            SELECT :case_id, :rule_name, :severity, :description, :evidence_id, :match_key
            WHERE NOT EXISTS (
                SELECT 1
                FROM findings
                WHERE rule_name = :rule_name
                  AND evidence_id = :evidence_id
                  AND match_key = :match_key
            )
            """,
            records,
        )
        return cursor.rowcount