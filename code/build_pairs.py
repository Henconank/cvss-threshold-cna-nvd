"""Build CNA-vs-NVD CVSS pairs (same CVE, same CVSS version).
Inputs (one snapshot date): cvelistV5 clone, fkie-cad/nvd-json-data-feeds clone, cve-website CNAsList.json.
Output: data/pairs.csv (one row per CVE)."""
import json, glob, os, sys, csv
from multiprocessing import Pool

RAW = sys.argv[1] if len(sys.argv) > 1 else '../raw'
OUT = sys.argv[2] if len(sys.argv) > 2 else '../data'
os.makedirs(OUT, exist_ok=True)

def cna_metric(path):
    try:
        d = json.load(open(path, encoding='utf-8'))
    except Exception:
        return None
    md = d.get('cveMetadata', {})
    if md.get('state') != 'PUBLISHED':
        return None
    cna = d.get('containers', {}).get('cna', {})
    best = {}
    for m in cna.get('metrics', []) or []:
        for key, ver in (('cvssV3_1', '3.1'), ('cvssV3_0', '3.0')):
            if key in m and isinstance(m[key], dict) and 'baseScore' in m[key] and ver not in best:
                best[ver] = (float(m[key]['baseScore']), m[key].get('vectorString', ''))
    if not best:
        return None
    return (md.get('cveId'), md.get('assignerShortName'), md.get('assignerOrgId'),
            (md.get('datePublished') or '')[:10], best)

def nvd_metric(path):
    try:
        d = json.load(open(path, encoding='utf-8'))
    except Exception:
        return None
    met = d.get('metrics', {})
    out = {}
    sec = {}
    for key, ver in (('cvssMetricV31', '3.1'), ('cvssMetricV30', '3.0')):
        for m in met.get(key, []) or []:
            cd = m.get('cvssData', {})
            if m.get('source') == 'nvd@nist.gov' and m.get('type') == 'Primary':
                out[ver] = (float(cd['baseScore']), cd.get('vectorString', ''))
            elif m.get('type') == 'Secondary':
                sec.setdefault(ver, (float(cd['baseScore']), cd.get('vectorString', '')))
    if not out:
        return None
    return (d.get('id'), out, sec, d.get('vulnStatus'))

if __name__ == '__main__':
    cve_files = glob.glob(f'{RAW}/cvelistV5/cves/*/*/CVE-*.json')
    nvd_files = glob.glob(f'{RAW}/nvd/CVE-*/*/CVE-*.json')
    print('files', len(cve_files), len(nvd_files), flush=True)
    with Pool(2) as p:
        cna = {r[0]: r for r in p.imap_unordered(cna_metric, cve_files, chunksize=500) if r}
        nvd = {r[0]: r for r in p.imap_unordered(nvd_metric, nvd_files, chunksize=500) if r}
    print('CNA-scored v3.x', len(cna), 'NVD-scored v3.x', len(nvd), flush=True)
    types = {}
    for x in json.load(open(f'{RAW}/cve-website/src/assets/data/CNAsList.json')):
        types[x['shortName']] = sorted(x.get('CNA', {}).get('type', []) or [])
    rows = []
    stats = {'both_scored': 0, 'version_mismatch_only': 0}
    for cid, (cid_, short, org, pub, best) in cna.items():
        if cid not in nvd:
            continue
        stats['both_scored'] += 1
        _, nbest, sec, status = nvd[cid]
        ver = '3.1' if ('3.1' in best and '3.1' in nbest) else ('3.0' if ('3.0' in best and '3.0' in nbest) else None)
        if ver is None:
            stats['version_mismatch_only'] += 1
            continue
        cs, cv = best[ver]; ns, nv = nbest[ver]
        s2 = sec.get(ver, (None, ''))
        rows.append(dict(cve=cid, year=int(cid.split('-')[1]), pub_date=pub, cna=short,
                         cna_types='|'.join(types.get(short, ['UNKNOWN'])), version=ver,
                         cna_score=cs, nvd_score=ns, cna_vector=cv, nvd_vector=nv,
                         nvd_copy_of_cna_score=s2[0], nvd_status=status))
    rows.sort(key=lambda r: r['cve'])
    with open(f'{OUT}/pairs.csv', 'w', newline='') as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)
    stats.update(cna_scored=len(cna), nvd_scored=len(nvd), pairs=len(rows))
    json.dump(stats, open(f'{OUT}/build_stats.json', 'w'), indent=1)
    print(stats)
