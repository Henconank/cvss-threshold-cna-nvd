# Do vendors underscore vulnerabilities near the CVSS 7.0 and 9.0 thresholds?

Code and data for the article *“Do Vendors Underscore Vulnerabilities near the CVSS 7.0 and 9.0 Thresholds? Evidence from Paired CNA and NVD Scores”* (M. Aikimbayev, IITU, 2026).

## What is measured
For every CVE scored by both its CNA (cvelistV5) and the NVD (Primary, nvd@nist.gov) in the **same CVSS version** (3.1, else 3.0), the study checks whether the two scores fall on opposite sides of the cut-offs 7.0 (High) and 9.0 (Critical), and which source holds the lower score. Placebo cut-offs 6.0 and 8.0 and a below/above density ratio (CNA relative to NVD on the same CVEs) are used as controls. CNAs are typed with the official CNA list (Vendor / third-party: Researcher, Bug Bounty Provider, CERT / mixed / unknown).

## Data snapshot (29 December 2026)
| Source | Commit |
|---|---|
| CVEProject/cvelistV5 | 965c40f59cb6aeccd4cc796f5734c88e157fc68c (2026-12-29 14:16 UTC) |
| fkie-cad/nvd-json-data-feeds (NVD API 2.0 mirror) | 21a9c7b904f386d15e9c2ff044dc37ed84712ac9 (2026-12-29 13:06 UTC) |
| CVEProject/cve-website (CNAsList.json) | b90954fbfe411b60e8c5905188bb36808cb344fe (2026-12-22) |

## Reproduce
```bash
pip install -r requirements.txt
bash run_all.sh            # uses data/pairs.csv; REBUILD=1 bash run_all.sh rebuilds it from the raw repositories (~6 GB)
```

## Files
| Path | Content |
|---|---|
| `code/build_pairs.py` | builds `data/pairs.csv` from cvelistV5 and the NVD mirror |
| `code/analyze.py` | CNA typing, data checks, crossings, H1, H2, placebo contrast, robustness, metric divergence |
| `code/figures.py` | Fig. 1 and Fig. 2 |
| `code/coverage.py` | coverage checks of Section 2.1 (needs the raw repositories) → `results/coverage.json` |
| `data/pairs.csv` | 61,394 version-matched pairs (before the score/vector consistency filter) |
| `data/pairs_typed.csv` | the same with CNA group and recomputed scores |
| `results/results.json` | every number reported in the paper |
| `results/coverage.json` | coverage checks of Section 2.1 |
| `results/check_sample_30.csv` | random sample of 30 pairs (seed 2026) with NVD links for manual inspection |
| `figures/` | figures of the paper |

## Notes on ethics
Results describe observed divergence between two scoring sources, not intent. Individual CNAs are reported only with at least 100 crossing pairs and a Wilson confidence interval (`results.json → per_cna`).

## Licences and data terms (checked 29.12.2026)
- **Code:** MIT (`LICENSE`).
- **CVE records** (cvelistV5): used under the [CVE Program Terms of Use](https://www.cve.org/Legal/TermsOfUse); CVE content © The MITRE Corporation. The cvelistV5 README states that its content may be searched, downloaded and used per these terms.
- **NVD data** (mirror `fkie-cad/nvd-json-data-feeds`, which ships `LICENSES/nvd-tou.md` and `LICENSES/cve-tou.md`): used under the [NVD Terms of Use](https://nvd.nist.gov/developers/terms-of-use). *This product uses data from the NVD API but is not endorsed or certified by the NVD.*
- **CNA list** (`CVEProject/cve-website`, `CNAsList.json`): public page data of the CVE Program, same terms of use.
- **Python packages:** pandas, numpy, scipy, statsmodels, matplotlib (BSD-style licences); `cvss` 3.6 (LGPLv3+), used unmodified as a library.

## References
`references.bib` — all 41 references of the article in BibTeX (importable into Zotero), in citation order.
