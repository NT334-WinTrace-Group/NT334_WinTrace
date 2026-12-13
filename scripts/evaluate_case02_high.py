"""Sample a frozen CASE02 snapshot and aggregate real, optional human labels."""
import argparse
import csv
import hashlib
import json
import platform
import random
import sqlite3
from collections import Counter
from itertools import combinations
from pathlib import Path, PureWindowsPath

BLIND = """sample_id finding_id event_a_id event_b_id artifact_a artifact_b timestamp_a timestamp_b timestamp_semantics_a timestamp_semantics_b path_a path_b evidence_reference_a evidence_reference_b reviewer human_label reason raw_evidence_checked review_date""".split()
LABELS = {"SUPPORTED", "LIMITED", "UNSUPPORTED", "UNCERTAIN"}


def save_csv(path, rows, fields=None):
    with path.open("x", encoding="utf-8-sig", newline="") as handle:
        writer = csv.DictWriter(handle, fieldnames=fields or list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)


def sha(path):
    with path.open("rb") as handle:
        return hashlib.file_digest(handle, "sha256").hexdigest()


def sample(database, findings_file, output):
    findings = json.loads(findings_file.read_text(encoding="utf-8-sig"))
    high = sorted((f for f in findings if f["confidence_level"] == "HIGH"), key=lambda f: f["finding_id"])
    if len(findings) != 8734 or len(high) != 779:
        raise ValueError("Unexpected CASE02 snapshot counts")
    digests = {p.name: sha(p) for p in (database, findings_file)}
    selected = random.Random(42).sample(high, 30)
    with sqlite3.connect(database.resolve().as_uri() + "?mode=ro", uri=True) as connection:
        connection.row_factory = sqlite3.Row
        events = {r["event_id"]: dict(r) for r in connection.execute("SELECT * FROM events WHERE case_id='CASE02'")}

    output.mkdir(parents=True, exist_ok=False)
    worksheet, packet, ai, scoring = [], [], [], []
    sources, selected_source_rows = {}, {}
    for number, f in enumerate(selected, 1):
        identity = {"sample_id": number, "finding_id": f["finding_id"]}
        row, details = dict(identity), dict(identity)
        records, raw_paths, semantics, paths = [], [], [], []
        for side, event_id in zip("ab", f["event_ids"], strict=True):
            event = events[event_id]
            meta = json.loads(event["extra_attributes"])
            semantics.append(meta.get("semantic_class"))
            paths.append(event["target_path"])
            row.update({f"event_{side}_id": event_id, f"artifact_{side}": event["artifact_source"],
                        f"timestamp_{side}": event["timestamp"],
                        f"timestamp_semantics_{side}": f"{event['timestamp_type']} / {semantics[-1] or 'missing'}",
                        f"path_{side}": paths[-1], f"evidence_reference_{side}": event["evidence_reference"]})
            source = Path(meta["source_csv_path"])
            if source not in sources:
                if sha(source) != meta["source_csv_sha256"]:
                    raise ValueError(f"Unexpected parser CSV hash for {source}")
                with source.open(encoding="utf-8-sig", newline="") as stream:
                    sources[source] = list(csv.DictReader(stream))
            records.append((meta["source_csv_sha256"], meta["source_record"]))
            raw_paths.append(meta["raw_artifact_path"])
            source_row = sources[source][meta["source_record"] - 1]
            record_key = f"{meta['source_csv_sha256']}:{meta['source_record']}"
            details[f"source_record_{side}"] = record_key
            selected_source_rows[record_key] = {"source_csv": str(source), "row": source_row}
            raw_timestamp = source_row[meta["raw_timestamp_column"]].strip()
            if raw_timestamp != meta["raw_timestamp"]:
                raise ValueError(f"Parser row timestamp mismatch for {event_id}")
            evidence_meta = dict(meta)
            evidence_meta.pop("case_id", None)
            details[f"event_{side}_provenance_json"] = json.dumps(evidence_meta, ensure_ascii=False)
        base = dict(row)
        worksheet.append({key: row.get(key, "") for key in BLIND})
        same_raw = raw_paths[0].casefold() == raw_paths[1].casefold()
        kinds = set(semantics)
        references = []
        for side, event_id, other in zip("ab", f["event_ids"], paths[::-1], strict=True):
            meta = json.loads(events[event_id]["extra_attributes"])
            if PureWindowsPath(other).is_absolute():
                refs = meta.get("referenced_files", []) + meta.get("files_loaded_user", [])
                if any(PureWindowsPath(ref) == PureWindowsPath(other) for ref in refs):
                    references.append(side)
        details.update(base, seconds=f["time_delta_seconds"], same_raw_artifact=same_raw,
                       same_parser_record=records[0] == records[1], direct_reference_from=";".join(references))
        packet.append(details)
        metadata = bool(kinds & {"target_metadata", "registry_write_context", "registry_write_unattributed",
                                 "source_metadata", "destlist_entry_metadata"})
        parent_child = "Parent-child path" in f["explanation"]
        root = any(len(PureWindowsPath(path).parts) == 1 and PureWindowsPath(path).is_absolute() for path in paths)
        if references and not same_raw:
            suggested = "SUPPORTED"
            rationale = "A parser record contains an exact path reference to the other event; attribution and human action remain unresolved."
        elif same_raw or metadata or parent_child:
            suggested = "LIMITED"
            relation = "parent-child paths" if parent_child else "shared source or metadata"
            rationale = (
                f"{row['artifact_a']} and {row['artifact_b']} share {relation}; "
                f"the timestamp roles are {semantics[0] or 'missing'} and "
                f"{semantics[1] or 'missing'} ({f['time_delta_seconds']:g} s apart). "
                "This supports context; no independent, specific interaction was established."
            )
        else:
            suggested = "UNCERTAIN"
            rationale = "The available timestamps and paths leave the investigation relevance unresolved."
        ai.append({**identity, "ai_label": suggested, "rationale": rationale,
                   "evidence_basis": " | ".join(row[f"evidence_reference_{side}"] for side in "ab")})
        scoring.append({**identity, "score": f["confidence_score"], "matched_rules": ";".join(f["matched_rules"]),
                        "same_parser_record": records[0] == records[1],
                        "metadata_or_path_without_direct_reference": (metadata or parent_child) and not references,
                        "generic_root": root})
    save_csv(output/"case02_high_sample.csv", packet)
    save_csv(output/"case02_human_review.csv", worksheet, BLIND)
    save_csv(output/"case02_ai_review.csv", ai)
    save_csv(output/"case02_scores.csv", scoring)
    (output/"case02_source_records.json").write_text(
        json.dumps(selected_source_rows, ensure_ascii=False, indent=2), encoding="utf8"
    )
    (output/"sampling.json").write_text(json.dumps({"python": platform.python_version(), "seed":42,
         "method":"random.Random(42).sample(sorted(HIGH, key=finding_id), 30)", "sha256":digests,
         "finding_ids":[f["finding_id"] for f in selected]}, indent=2), encoding="utf8")


def read(path):
    with path.open(encoding="utf-8-sig", newline="") as handle:
        return list(csv.DictReader(handle))


def aggregate(package, labels):
    ai_by_id = {r["finding_id"]: r["ai_label"] for r in read(package/"case02_ai_review.csv")}
    reviewers = {}
    for file in labels:
        for row in read(file):
            reviewer, label, identity = (row[k].strip() for k in ("reviewer", "human_label", "finding_id"))
            if not label:
                continue
            if not reviewer or label not in LABELS or identity not in ai_by_id:
                raise ValueError(f"Invalid completed review row in {file}")
            rows = reviewers.setdefault(reviewer, {})
            if identity in rows:
                raise ValueError(f"Duplicate reviewer/finding: {reviewer}, {identity}")
            rows[identity] = label
    summaries = {}
    for reviewer, rows in sorted(reviewers.items()):
        disagreements = [{"finding_id": i, "human": label, "ai": ai_by_id[i]}
                         for i, label in rows.items() if label != ai_by_id[i]]
        summaries[reviewer] = {"distribution": dict(Counter(rows.values())),
                               "agreement": (len(rows)-len(disagreements))/len(rows),
                               "disagreements": disagreements}
    kappa = []
    for left, right in combinations(sorted(reviewers), 2):
        a, b = reviewers[left], reviewers[right]
        if len(a) < 2 or a.keys() != b.keys():
            continue
        n = len(a)
        ac, bc = Counter(a.values()), Counter(b.values())
        observed = sum(a[i] == b[i] for i in a)/n
        expected = sum(ac[label]*bc[label] for label in LABELS)/(n*n)
        kappa.append({"reviewers": [left,right], "n":n,
                      "kappa": (observed-expected)/(1-expected) if expected < 1 else None})
    scores = read(package/"case02_scores.csv")
    parser_pairs = {tuple(sorted((row["source_record_a"], row["source_record_b"])))
                    for row in read(package/"case02_high_sample.csv")}
    print(json.dumps({"reviewers":summaries, "kappa_same_reviewed_set":kappa,
                      "unique_parser_row_pairs":len(parser_pairs),
                      "findings_linking_distinct_parser_rows":sum(r["same_parser_record"]=="False" for r in scores),
                      "metadata_or_path_without_direct_reference":sum(r["metadata_or_path_without_direct_reference"]=="True" for r in scores)}, indent=2))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="mode", required=True)
    build = commands.add_parser("sample")
    for key in ("database", "findings_file", "output"):
        build.add_argument(key, type=Path)
    stats = commands.add_parser("aggregate")
    stats.add_argument("package", type=Path)
    stats.add_argument("labels", type=Path, nargs="+")
    args = parser.parse_args()
    if args.mode == "sample":
        csv.field_size_limit(2**31-1)
        sample(args.database, args.findings_file, args.output)
    else:
        aggregate(args.package, args.labels)
