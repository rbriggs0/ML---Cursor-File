# ML---Cursor-File

This repo includes a small analysis script for working with the NBA salaries
CSV and the network traffic CSV.

## Setup

The Slack links provided in the request require authentication, so download the
files locally and place them in the `data/` directory with these names:

- `data/nba_salaries.csv`
- `data/network_traffic__1_.csv`

If you use different paths, pass them as command line arguments.

Install the Python dependency:

```bash
python3 -m pip install pandas
```

## Run the analysis

```bash
python3 scripts/analyze_csvs.py \
  --nba data/nba_salaries.csv \
  --network data/network_traffic__1_.csv \
  --top 10
```

The script prints:

- row/column counts
- numeric summaries (count, mean, min, max)
- top categorical values
- inferred top salaries (if a salary column is detected)
- inferred top network edges/talkers (if source/destination columns are detected)