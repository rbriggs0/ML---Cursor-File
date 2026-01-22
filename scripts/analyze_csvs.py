#!/usr/bin/env python3
import argparse
import os
import sys

import pandas as pd


NUMERIC_THRESHOLD = 0.9


def _load_csv(path):
    try:
        return pd.read_csv(path, sep=None, engine="python")
    except Exception as exc:
        print(f"Failed to read {path}: {exc}")
        return None


def _normalize(series):
    return series.where(series.notna(), "").astype(str).str.strip()


def _to_numeric(series):
    text = _normalize(series)
    is_paren = text.str.startswith("(") & text.str.endswith(")")
    cleaned = text.str.replace(r"[,$]", "", regex=True)
    cleaned = cleaned.str.replace("%", "", regex=False)
    cleaned = cleaned.str.replace(r"^\((.*)\)$", r"\1", regex=True)
    numeric = pd.to_numeric(cleaned, errors="coerce")
    numeric = numeric.where(~is_paren, -numeric)
    return numeric, text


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


def _profile_columns(df):
    info = {}
    numeric_cols = []
    categorical_cols = []

    for column in df.columns:
        numeric, text = _to_numeric(df[column])
        non_empty = int(text.ne("").sum())
        numeric_count = int(numeric.notna().sum())
        info[column] = {
            "non_empty": non_empty,
            "numeric_count": numeric_count,
            "numeric": numeric,
            "text": text,
        }

        if non_empty == 0:
            categorical_cols.append(column)
            continue

        ratio = numeric_count / non_empty
        if ratio >= NUMERIC_THRESHOLD:
            numeric_cols.append(column)
        else:
            categorical_cols.append(column)

    return info, numeric_cols, categorical_cols


def _print_overview(title, df, info, numeric_cols, categorical_cols, top_n):
    print("=" * 80)
    print(title)
    print("-" * 80)
    print(f"Rows: {len(df)}")
    print(f"Columns ({len(df.columns)}): {', '.join(df.columns)}")
    print()

    if numeric_cols:
        print("Numeric columns:")
        for column in numeric_cols:
            details = info[column]
            count = details["numeric_count"]
            if count == 0:
                continue
            numeric = details["numeric"]
            mean = numeric.mean(skipna=True)
            min_value = numeric.min(skipna=True)
            max_value = numeric.max(skipna=True)
            print(
                f"  - {column}: count={count}, mean={mean:.2f}, "
                f"min={min_value:.2f}, max={max_value:.2f}"
            )
        print()

    if categorical_cols:
        print("Top categorical values:")
        for column in categorical_cols:
            text = info[column]["text"]
            top_values = text[text != ""].value_counts().head(top_n)
            if top_values.empty:
                continue
            print(f"  - {column}: {list(top_values.items())}")
        print()


def _print_top_salaries(df, headers, top_n):
    salary_col = _pick_column(headers, ["salary", "cap", "pay"])
    player_col = _pick_column(headers, ["player", "name"])
    team_col = _pick_column(headers, ["team", "franchise"])

    if not salary_col:
        print("No salary-like column detected.")
        return

    salary_numeric, _ = _to_numeric(df[salary_col])
    result = pd.DataFrame({"salary": salary_numeric})

    if player_col:
        result["player"] = _normalize(df[player_col])
    if team_col:
        result["team"] = _normalize(df[team_col])

    result = result.dropna(subset=["salary"])
    if result.empty:
        print("No numeric salary values found.")
        return

    result = result.sort_values("salary", ascending=False).head(top_n)
    print("Top salaries:")
    for _, row in result.iterrows():
        player = row["player"] if "player" in result.columns else ""
        team = row["team"] if "team" in result.columns else ""
        label_parts = [value for value in [player, team] if value]
        label = " | ".join(label_parts)
        if label:
            print(f"  - {label}: {row['salary']:,.2f}")
        else:
            print(f"  - {row['salary']:,.2f}")


def _print_network_summary(df, headers, top_n):
    src_col = _pick_column(headers, ["source", "src", "src_ip", "origin", "from"])
    dst_col = _pick_column(headers, ["destination", "dest", "dst", "dst_ip", "target", "to"])
    bytes_col = _pick_column(headers, ["bytes", "byte", "size"])
    packets_col = _pick_column(headers, ["packet", "packets", "pkt"])

    if not src_col or not dst_col:
        print("No obvious source/destination columns detected.")
        return

    src = _normalize(df[src_col])
    dst = _normalize(df[dst_col])
    edges = pd.DataFrame({"src": src, "dst": dst})
    edges = edges[(edges["src"] != "") & (edges["dst"] != "")]

    if edges.empty:
        print("No valid source/destination pairs found.")
        return

    src_counts = edges["src"].value_counts().head(top_n)
    dst_counts = edges["dst"].value_counts().head(top_n)
    edge_counts = edges.value_counts().head(top_n)

    print("Top talkers (source):", list(src_counts.items()))
    print("Top destinations:", list(dst_counts.items()))
    print("Top edges by count:", list(edge_counts.items()))

    if bytes_col:
        bytes_numeric, _ = _to_numeric(df[bytes_col])
        bytes_df = edges.copy()
        bytes_df["bytes"] = bytes_numeric.loc[edges.index]
        bytes_df = bytes_df.dropna(subset=["bytes"])
        if not bytes_df.empty:
            bytes_by_edge = (
                bytes_df.groupby(["src", "dst"])["bytes"]
                .sum()
                .sort_values(ascending=False)
                .head(top_n)
            )
            print("Top edges by bytes:", list(bytes_by_edge.items()))

    if packets_col:
        packets_numeric, _ = _to_numeric(df[packets_col])
        packets_df = edges.copy()
        packets_df["packets"] = packets_numeric.loc[edges.index]
        packets_df = packets_df.dropna(subset=["packets"])
        if not packets_df.empty:
            packets_by_edge = (
                packets_df.groupby(["src", "dst"])["packets"]
                .sum()
                .sort_values(ascending=False)
                .head(top_n)
            )
            print("Top edges by packets:", list(packets_by_edge.items()))


def analyze(path, title, top_n):
    if not os.path.exists(path):
        print(f"Missing file: {path}")
        return None, None, None

    df = _load_csv(path)
    if df is None or df.empty:
        print(f"No rows found in {path}")
        return None, None, None

    info, numeric_cols, categorical_cols = _profile_columns(df)
    _print_overview(title, df, info, numeric_cols, categorical_cols, top_n)
    return df, list(df.columns), numeric_cols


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

    nba_df, nba_headers, _ = analyze(args.nba, "NBA Salaries", args.top)
    if nba_headers:
        _print_top_salaries(nba_df, nba_headers, args.top)

    network_df, network_headers, _ = analyze(
        args.network, "Network Traffic", args.top
    )
    if network_headers:
        _print_network_summary(network_df, network_headers, args.top)


if __name__ == "__main__":
    sys.exit(main())
