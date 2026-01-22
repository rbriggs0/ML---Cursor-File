#!/usr/bin/env python3
import argparse
import csv
import os
import re
import sys
from collections import Counter, defaultdict


NUMERIC_THRESHOLD = 0.9


def _to_number(raw):
    if raw is None:
        return None
    text = str(raw).strip()
    if not text:
        return None

    cleaned = re.sub(r"[,$]", "", text)
    negative = False
    if cleaned.startswith("(") and cleaned.endswith(")"):
        negative = True
        cleaned = cleaned[1:-1]
    cleaned = cleaned.replace("%", "")

    try:
        value = float(cleaned)
    except ValueError:
        return None
    return -value if negative else value


def _open_csv(path):
    with open(path, "r", encoding="utf-8", newline="") as handle:
        sample = handle.read(4096)
        handle.seek(0)
        try:
            dialect = csv.Sniffer().sniff(sample)
        except csv.Error:
            dialect = csv.excel
        return list(csv.DictReader(handle, dialect=dialect))


def _column_stats(rows, headers):
    stats = {}
    for header in headers:
        stats[header] = {
            "non_empty": 0,
            "numeric_count": 0,
            "sum": 0.0,
            "min": None,
            "max": None,
            "counter": Counter(),
        }

    for row in rows:
        for header in headers:
            value = row.get(header)
            if value is None:
                continue
            value = str(value).strip()
            if value == "":
                continue
            bucket = stats[header]
            bucket["non_empty"] += 1
            number = _to_number(value)
            if number is not None:
                bucket["numeric_count"] += 1
                bucket["sum"] += number
                bucket["min"] = number if bucket["min"] is None else min(bucket["min"], number)
                bucket["max"] = number if bucket["max"] is None else max(bucket["max"], number)
            bucket["counter"][value] += 1

    return stats


def _infer_numeric_columns(stats):
    numeric = []
    categorical = []
    for header, details in stats.items():
        non_empty = details["non_empty"]
        numeric_count = details["numeric_count"]
        if non_empty == 0:
            categorical.append(header)
            continue
        ratio = numeric_count / non_empty
        if ratio >= NUMERIC_THRESHOLD:
            numeric.append(header)
        else:
            categorical.append(header)
    return numeric, categorical


def _pick_column(headers, keywords):
    lowered = {header: header.lower() for header in headers}
    for keyword in keywords:
        for header, header_lower in lowered.items():
            if header_lower == keyword:
                return header
    for keyword in keywords:
        for header, header_lower in lowered.items():
            if keyword in header_lower:
                return header
    return None


def _print_overview(title, rows, headers, stats, numeric_cols, categorical_cols, top_n):
    print("=" * 80)
    print(title)
    print("-" * 80)
    print(f"Rows: {len(rows)}")
    print(f"Columns ({len(headers)}): {', '.join(headers)}")
    print()

    if numeric_cols:
        print("Numeric columns:")
        for header in numeric_cols:
            details = stats[header]
            count = details["numeric_count"]
            if count == 0:
                continue
            mean = details["sum"] / count
            min_value = details["min"]
            max_value = details["max"]
            print(
                f"  - {header}: count={count}, mean={mean:.2f}, "
                f"min={min_value:.2f}, max={max_value:.2f}"
            )
        print()

    if categorical_cols:
        print("Top categorical values:")
        for header in categorical_cols:
            counter = stats[header]["counter"]
            if not counter:
                continue
            print(f"  - {header}: {counter.most_common(top_n)}")
        print()


def _print_top_salaries(path, headers, top_n):
    salary_col = _pick_column(headers, ["salary", "cap", "pay"])
    player_col = _pick_column(headers, ["player", "name"])
    team_col = _pick_column(headers, ["team", "franchise"])

    if not salary_col:
        print("No salary-like column detected.")
        return

    top_entries = []
    rows = _open_csv(path)
    for row in rows:
        salary_value = _to_number(row.get(salary_col))
        if salary_value is None:
            continue
        player_value = row.get(player_col, "").strip() if player_col else ""
        team_value = row.get(team_col, "").strip() if team_col else ""
        top_entries.append((salary_value, player_value, team_value))

    if not top_entries:
        print("No numeric salary values found.")
        return

    top_entries.sort(key=lambda item: item[0], reverse=True)
    print("Top salaries:")
    for salary, player, team in top_entries[:top_n]:
        label = " | ".join([value for value in [player, team] if value])
        if label:
            print(f"  - {label}: {salary:,.2f}")
        else:
            print(f"  - {salary:,.2f}")


def _print_network_summary(path, headers, top_n):
    src_col = _pick_column(headers, ["source", "src", "src_ip", "origin", "from"])
    dst_col = _pick_column(headers, ["destination", "dest", "dst", "dst_ip", "target", "to"])
    bytes_col = _pick_column(headers, ["bytes", "byte", "size"])
    packets_col = _pick_column(headers, ["packet", "packets", "pkt"])

    if not src_col or not dst_col:
        print("No obvious source/destination columns detected.")
        return

    edge_counts = Counter()
    src_counts = Counter()
    dst_counts = Counter()
    bytes_by_edge = defaultdict(float)
    packet_by_edge = defaultdict(float)

    rows = _open_csv(path)
    for row in rows:
        src = (row.get(src_col) or "").strip()
        dst = (row.get(dst_col) or "").strip()
        if not src or not dst:
            continue
        edge = (src, dst)
        edge_counts[edge] += 1
        src_counts[src] += 1
        dst_counts[dst] += 1

        if bytes_col:
            value = _to_number(row.get(bytes_col))
            if value is not None:
                bytes_by_edge[edge] += value
        if packets_col:
            value = _to_number(row.get(packets_col))
            if value is not None:
                packet_by_edge[edge] += value

    print("Top talkers (source):", src_counts.most_common(top_n))
    print("Top destinations:", dst_counts.most_common(top_n))
    print("Top edges by count:", edge_counts.most_common(top_n))

    if bytes_by_edge:
        top_bytes = sorted(bytes_by_edge.items(), key=lambda item: item[1], reverse=True)
        print("Top edges by bytes:", top_bytes[:top_n])
    if packet_by_edge:
        top_packets = sorted(packet_by_edge.items(), key=lambda item: item[1], reverse=True)
        print("Top edges by packets:", top_packets[:top_n])


def analyze(path, title, top_n):
    if not os.path.exists(path):
        print(f"Missing file: {path}")
        return None, None, None, None

    rows = _open_csv(path)
    if not rows:
        print(f"No rows found in {path}")
        return None, None, None, None

    headers = list(rows[0].keys())
    stats = _column_stats(rows, headers)
    numeric_cols, categorical_cols = _infer_numeric_columns(stats)
    _print_overview(title, rows, headers, stats, numeric_cols, categorical_cols, top_n)
    return rows, headers, stats, numeric_cols


def main():
    parser = argparse.ArgumentParser(
        description="Analyze NBA salaries and network traffic CSV files."
    )
    parser.add_argument(
        "--nba",
        default="data/nba_salaries.csv",
        help="Path to NBA salaries CSV (default: data/nba_salaries.csv)",
    )
    parser.add_argument(
        "--network",
        default="data/network_traffic__1_.csv",
        help="Path to network traffic CSV (default: data/network_traffic__1_.csv)",
    )
    parser.add_argument(
        "--top",
        type=int,
        default=10,
        help="Number of top values to show (default: 10)",
    )
    args = parser.parse_args()

    nba_rows, nba_headers, _, _ = analyze(args.nba, "NBA Salaries", args.top)
    if nba_headers:
        _print_top_salaries(args.nba, nba_headers, args.top)

    network_rows, network_headers, _, _ = analyze(
        args.network, "Network Traffic", args.top
    )
    if network_headers:
        _print_network_summary(args.network, network_headers, args.top)


if __name__ == "__main__":
    sys.exit(main())
