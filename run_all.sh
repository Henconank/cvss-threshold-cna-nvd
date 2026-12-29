#!/usr/bin/env bash
# Reproduces every number and figure of the paper from the exact data snapshot.
set -euo pipefail
cd "$(dirname "$0")"
fetch () {  # repo url, commit, target dir
  if [ ! -d "raw/$3" ]; then
    mkdir -p "raw/$3" && git -C "raw/$3" init -q && git -C "raw/$3" remote add origin "$1"
    git -C "raw/$3" fetch -q --depth 1 origin "$2" && git -C "raw/$3" checkout -q FETCH_HEAD
  fi
}
if [ ! -f data/pairs.csv ] || [ "${REBUILD:-0}" = "1" ]; then
  fetch https://github.com/CVEProject/cvelistV5 965c40f59cb6aeccd4cc796f5734c88e157fc68c cvelistV5
  fetch https://github.com/fkie-cad/nvd-json-data-feeds 21a9c7b904f386d15e9c2ff044dc37ed84712ac9 nvd
  python3 code/build_pairs.py raw data
fi
fetch https://github.com/CVEProject/cve-website b90954fbfe411b60e8c5905188bb36808cb344fe cve-website
python3 code/analyze.py data results raw
python3 code/figures.py results figures
[ -d raw/cvelistV5 ] && [ -d raw/nvd ] && python3 code/coverage.py raw results || true
echo "Done: results/results.json, figures/"
