"""Threshold analysis of CNA vs NVD CVSS v3.x pairs. All numbers in the paper come from results/results.json."""
import json, re, sys, os
import numpy as np, pandas as pd
from scipy import stats
from statsmodels.stats.proportion import proportion_confint
from statsmodels.stats.multitest import multipletests
from cvss import CVSS3

DATA = sys.argv[1] if len(sys.argv) > 1 else '../data'
RES = sys.argv[2] if len(sys.argv) > 2 else '../results'
RAW = sys.argv[3] if len(sys.argv) > 3 else '../raw'
os.makedirs(RES, exist_ok=True)
rng = np.random.default_rng(2026)
R = {}

d = pd.read_csv(f'{DATA}/pairs.csv', dtype={'version': str}); d['cna_types'] = d.cna_types.fillna('UNKNOWN').replace('', 'UNKNOWN')
# ---- CNA type from the cve.org list (exact shortName, then normalised name, then 3 documented aliases)
L = json.load(open(f'{RAW}/cve-website/src/assets/data/CNAsList.json'))
norm = lambda s: re.sub(r'[^a-z0-9]', '', str(s).lower())
by_norm = {norm(x['shortName']): sorted(x.get('CNA', {}).get('type', []) or []) for x in L}
alias = {'@huntrdev': '@huntr_ai', 'M-Files Corporation': 'M-Files', 'crafter': 'Crafter_CMS'}
def types_of(row):
    if row.cna_types != 'UNKNOWN':
        return row.cna_types.split('|')
    t = by_norm.get(norm(alias.get(row.cna, row.cna)))
    return t if t else ['UNKNOWN']
d['types'] = d.apply(types_of, axis=1)
THIRD = {'Researcher', 'Bug Bounty Provider', 'CERT'}
SELF = {'Vendor', 'Open Source', 'Hosted Service'}
def group(t):
    s = set(t)
    if s == {'UNKNOWN'} or not (s & (THIRD | SELF)):
        return 'unknown'
    if 'Vendor' in s and not (s & THIRD):
        return 'vendor'
    if (s & THIRD) and not (s & SELF):
        return 'third_party'
    return 'mixed'
d['group'] = d.types.apply(group)
d['strict_vendor'] = d.types.apply(lambda t: set(t) == {'Vendor'})

# ---- data checks: recompute base scores from vectors
def recompute(v):
    try:
        return float(CVSS3(v).scores()[0])
    except Exception:
        return np.nan
d['cna_recomp'] = d.cna_vector.apply(recompute)
d['nvd_recomp'] = d.nvd_vector.apply(recompute)
R['checks'] = dict(
    pairs=len(d),
    cna_score_matches_vector=float(np.mean(np.isclose(d.cna_recomp, d.cna_score))),
    nvd_score_matches_vector=float(np.mean(np.isclose(d.nvd_recomp, d.nvd_score))),
    cna_score_equals_nvd_copy=float(np.mean(d.cna_score == d.nvd_copy_of_cna_score)),
    version_counts=d.version.value_counts().to_dict(),
    group_counts=d.group.value_counts().to_dict(),
    n_cnas=int(d.cna.nunique()),
    n_cnas_by_group=d.groupby('group').cna.nunique().to_dict(),
    differ=int((d.cna_score != d.nvd_score).sum()),
    nvd_higher=int((d.nvd_score > d.cna_score).sum()),
    cna_higher=int((d.cna_score > d.nvd_score).sum()),
    years=[int(d.year.min()), int(d.year.max())])
bad = d[~np.isclose(d.cna_recomp, d.cna_score) | ~np.isclose(d.nvd_recomp, d.nvd_score)]
R['checks']['pairs_with_score_vector_mismatch'] = int(len(bad))
d = d[np.isclose(d.cna_recomp, d.cna_score) & np.isclose(d.nvd_recomp, d.nvd_score)].copy()
R['checks']['pairs_analysed'] = len(d); R['checks']['group_counts_analysed'] = d.group.value_counts().to_dict(); R['checks']['n_cnas_analysed'] = d.groupby('group').cna.nunique().to_dict(); R['checks']['mismatch_by_group'] = bad.group.value_counts().to_dict()
sample = d.sample(30, random_state=2026)[['cve', 'cna', 'group', 'version', 'cna_score', 'nvd_score', 'cna_vector', 'nvd_vector', 'nvd_copy_of_cna_score']]
sample['nvd_url'] = 'https://nvd.nist.gov/vuln/detail/' + sample.cve
sample.to_csv(f'{RES}/check_sample_30.csv', index=False)

def wilson(k, n):
    if n == 0: return [None, None]
    lo, hi = proportion_confint(k, n, method='wilson'); return [round(100*lo, 1), round(100*hi, 1)]
def pct(k, n): return round(100*k/n, 1) if n else None

def crossing(df, t):
    lo = np.minimum(df.cna_score, df.nvd_score); hi = np.maximum(df.cna_score, df.nvd_score)
    x = (lo < t) & (hi >= t)
    return x, x & (df.cna_score < t)          # crossing, crossing with CNA below

def mcnemar_like(b, c):                      # exact binomial test of symmetry, b vs c
    n = b + c
    return float(stats.binomtest(b, n, 0.5).pvalue) if n else None

def two_prop(k1, n1, k2, n2):
    p1, p2 = k1/n1, k2/n2; p = (k1+k2)/(n1+n2)
    z = (p1-p2)/np.sqrt(p*(1-p)*(1/n1+1/n2))
    se = np.sqrt(p1*(1-p1)/n1 + p2*(1-p2)/n2)
    return dict(diff_pp=round(100*(p1-p2), 1), ci_pp=[round(100*(p1-p2-1.96*se), 1), round(100*(p1-p2+1.96*se), 1)],
                z=round(float(z), 2), p_two_sided=float(2*stats.norm.sf(abs(z))), p_one_sided=float(stats.norm.sf(z)))

# ---- crossing counts by group and threshold
TH = [7.0, 9.0]; PLACEBO = [6.0, 8.0]
cross = {}
for g in ['vendor', 'third_party', 'mixed', 'unknown', 'all']:
    sub = d if g == 'all' else d[d.group == g]
    row = dict(pairs=len(sub))
    for t in TH + PLACEBO:
        x, low = crossing(sub, t)
        n, b = int(x.sum()), int(low.sum())
        row[str(t)] = dict(cross=n, share_of_pairs=pct(n, len(sub)), cna_lower=b, cna_higher=n-b,
                           share_cna_lower=pct(b, n), ci=wilson(b, n), p_symmetry=mcnemar_like(b, n-b))
    x7, l7 = crossing(sub, 7.0); x9, l9 = crossing(sub, 9.0)
    xa = x7 | x9; la = xa & (sub.cna_score < sub.nvd_score)
    row['7or9'] = dict(cross=int(xa.sum()), cna_lower=int(la.sum()), share_cna_lower=pct(int(la.sum()), int(xa.sum())),
                       ci=wilson(int(la.sum()), int(xa.sum())), p_symmetry=mcnemar_like(int(la.sum()), int(xa.sum()-la.sum())))
    cross[g] = row
R['crossing'] = cross

# ---- H1: vendor vs third-party, share of crossings with CNA lower
def h1(df_v, df_t):
    out = {}
    for key, ths in (('7or9', [7.0, 9.0]), ('7.0', [7.0]), ('9.0', [9.0]), ('6.0', [6.0]), ('8.0', [8.0])):
        res = []
        for df in (df_v, df_t):
            xs = np.zeros(len(df), bool)
            for t in ths: xs |= crossing(df, t)[0].values
            low = xs & (df.cna_score < df.nvd_score).values
            res.append((int(low.sum()), int(xs.sum())))
        (k1, n1), (k2, n2) = res
        out[key] = dict(vendor=[k1, n1, pct(k1, n1)], third_party=[k2, n2, pct(k2, n2)], **two_prop(k1, n1, k2, n2))
    return out
R['H1'] = h1(d[d.group == 'vendor'], d[d.group == 'third_party'])
R['H1']['supported'] = bool(R['H1']['7or9']['diff_pp'] > 0 and R['H1']['7or9']['p_one_sided'] < 0.05)

# ---- H2: excess just below the threshold (CNA vs NVD on the same CVEs), ratio of ratios with CVE bootstrap
def bunch(df, t, B=2000):
    lo, hi = round(t-0.5, 1), round(t+0.4, 1)
    def rr(c, n):
        cb, ca = ((c >= lo) & (c < t)).sum(), ((c >= t) & (c <= hi)).sum()
        nb, na = ((n >= lo) & (n < t)).sum(), ((n >= t) & (n <= hi)).sum()
        return cb, ca, nb, na
    c, n = df.cna_score.values, df.nvd_score.values
    cb, ca, nb, na = rr(c, n)
    est = (cb/ca)/(nb/na)
    idx = rng.integers(0, len(df), (B, len(df)))
    boot = []
    for i in range(B):
        x = rr(c[idx[i]], n[idx[i]]); boot.append(np.log((x[0]/x[1])/(x[2]/x[3])))
    boot = np.array(boot)
    p = float(min(1, 2*min((boot <= 0).mean(), (boot >= 0).mean())))
    return dict(window=[lo, hi], cna_below=int(cb), cna_above=int(ca), nvd_below=int(nb), nvd_above=int(na),
                ratio_cna=round(cb/ca, 3), ratio_nvd=round(nb/na, 3), ratio_of_ratios=round(float(est), 3),
                ci=[round(float(np.exp(np.percentile(boot, 2.5))), 3), round(float(np.exp(np.percentile(boot, 97.5))), 3)], p=p)
H2 = {}
tests = []
for g in ['third_party', 'vendor', 'mixed']:
    for t in TH + PLACEBO:
        r = bunch(d[d.group == g], t); H2[f'{g}@{t}'] = r; tests.append((f'{g}@{t}', r['p']))
adj = multipletests([p for _, p in tests], method='holm')[1]
for (k, _), a in zip(tests, adj): H2[k]['p_holm'] = float(a)
R['H2'] = H2
R['H2_third_party_excess_found'] = any(H2[f'third_party@{t}']['p_holm'] < 0.05 and H2[f'third_party@{t}']['ratio_of_ratios'] > 1 for t in TH)

# ---- robustness
rob = {}
top5 = d.cna.value_counts().head(5).index.tolist(); rob['top5_cnas'] = top5
rob['without_top5'] = h1(d[(d.group == 'vendor') & ~d.cna.isin(top5)], d[(d.group == 'third_party') & ~d.cna.isin(top5)])['7or9']
rob['strict_vendor'] = h1(d[d.strict_vendor], d[d.group == 'third_party'])['7or9']
rob['v31_only'] = h1(d[(d.group == 'vendor') & (d.version == '3.1')], d[(d.group == 'third_party') & (d.version == '3.1')])['7or9']
rob['mixed_vs_third'] = h1(d[d.group == 'mixed'], d[d.group == 'third_party'])['7or9']
yb = pd.cut(d.year, [0, 2020, 2021, 2022, 2023, 2024, 2025, 2026], labels=['<=2020', '2021', '2022', '2023', '2024', '2025', '2026'])
rob['by_year'] = {}
for y in yb.cat.categories:
    s = d[yb == y]
    try: rob['by_year'][y] = h1(s[s.group == 'vendor'], s[s.group == 'third_party'])['7or9']
    except ZeroDivisionError: pass
# bunching without the top-5 CNAs
rob['H2_without_top5'] = {f'{g}@{t}': bunch(d[(d.group == g) & ~d.cna.isin(top5)], t, B=1000) for g in ['third_party', 'vendor'] for t in TH}
R['robustness'] = rob

# ---- which vector metric diverges (crossing pairs at 7.0 or 9.0)
ORD = {'AV': 'PLAN', 'AC': 'HL', 'PR': 'HLN', 'UI': 'RN', 'S': 'UC', 'C': 'NLH', 'I': 'NLH', 'A': 'NLH'}  # low->high severity
def parse(v): return dict(p.split(':') for p in v.split('/')[1:])
xs = np.zeros(len(d), bool)
for t in TH: xs |= crossing(d, t)[0].values
cx = d[xs]
met = {}
for g in ['vendor', 'third_party', 'mixed', 'all']:
    s = cx if g == 'all' else cx[cx.group == g]
    pc, pn = s.cna_vector.apply(parse), s.nvd_vector.apply(parse)
    row = {}
    for m, order in ORD.items():
        cv = pc.apply(lambda x: x.get(m)); nv = pn.apply(lambda x: x.get(m))
        diff = cv != nv
        lower = sum(order.index(a) < order.index(b) for a, b in zip(cv[diff], nv[diff]))
        row[m] = dict(differs_pct=pct(int(diff.sum()), len(s)), cna_less_severe_pct_of_diff=pct(lower, int(diff.sum())))
    met[g] = dict(n=len(s), metrics=row)
R['metric_divergence'] = met

# ---- named CNAs (>=100 crossing pairs only, with Wilson CI)
per = []
for cna, s in d.groupby('cna'):
    x = np.zeros(len(s), bool)
    for t in TH: x |= crossing(s, t)[0].values
    n = int(x.sum())
    if n >= 100:
        k = int((x & (s.cna_score < s.nvd_score).values).sum())
        per.append(dict(cna=cna, group=s.group.iloc[0], pairs=len(s), crossings=n, cna_lower=k, share=pct(k, n), ci=wilson(k, n)))
R['per_cna'] = sorted(per, key=lambda r: -r['crossings'])

# ---- histogram data for figures
R['hist'] = {g: dict(cna=np.histogram(d[d.group == g].cna_score, bins=np.arange(-0.05, 10.1, 0.1))[0].tolist(),
                     nvd=np.histogram(d[d.group == g].nvd_score, bins=np.arange(-0.05, 10.1, 0.1))[0].tolist()) for g in ['vendor', 'third_party', 'mixed']}
d.drop(columns=['types']).to_csv(f'{DATA}/pairs_typed.csv', index=False)
json.dump(R, open(f'{RES}/results.json', 'w'), indent=1, default=lambda o: o.item() if hasattr(o, 'item') else str(o))
print(json.dumps({k: R[k] for k in ['checks', 'H1', 'H2_third_party_excess_found']}, indent=1, default=str)[:6000])

# ---- placebo contrast (exploratory): share CNA-lower at a real threshold minus at the neighbouring placebo threshold, CVE bootstrap
def share_low(df, t):
    x, low = crossing(df, t); n = x.sum(); return low.sum()/n if n else np.nan
def contrast(df, real, plac, B=2000):
    est = share_low(df, real) - share_low(df, plac)
    idx = rng.integers(0, len(df), (B, len(df)))
    bs = np.array([share_low(df.iloc[i], real) - share_low(df.iloc[i], plac) for i in idx])
    return dict(est_pp=round(100*float(est), 1), ci_pp=[round(100*float(np.percentile(bs, 2.5)), 1), round(100*float(np.percentile(bs, 97.5)), 1)])
PC = {}
for g in ['vendor', 'third_party', 'mixed']:
    s = d[d.group == g][['cna_score', 'nvd_score']].reset_index(drop=True)
    PC[g] = {'7.0-6.0': contrast(s, 7.0, 6.0), '9.0-8.0': contrast(s, 9.0, 8.0)}
R['placebo_contrast'] = PC
json.dump(R, open(f'{RES}/results.json', 'w'), indent=1, default=lambda o: o.item() if hasattr(o, 'item') else str(o))
print(json.dumps(PC, indent=1))

# ---- Holm correction over the 12 exact McNemar symmetry tests (3 groups x 4 cut-offs)
sym = [(g, t, R['crossing'][g][t]['p_symmetry']) for g in ['vendor', 'third_party', 'mixed'] for t in ['6.0', '7.0', '8.0', '9.0']]
adj = multipletests([p for _, _, p in sym], method='holm')[1]
R['symmetry_holm'] = {f'{g}@{t}': float(a) for (g, t, _), a in zip(sym, adj)}
json.dump(R, open(f'{RES}/results.json', 'w'), indent=1, default=lambda o: o.item() if hasattr(o, 'item') else str(o))
print(json.dumps(R['symmetry_holm'], indent=1))
