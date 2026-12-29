"""Sample coverage checks reported in Section 2.1: pairs per shared CVSS version and NVD-internal (Primary vs Secondary) pairs."""
import json, glob, sys
from collections import Counter
from multiprocessing import Pool
RAW = sys.argv[1] if len(sys.argv) > 1 else 'raw'; RES = sys.argv[2] if len(sys.argv) > 2 else 'results'
CK = {'cvssV2_0': '2.0', 'cvssV3_0': '3.0', 'cvssV3_1': '3.1', 'cvssV4_0': '4.0'}
NK = {'cvssMetricV2': '2.0', 'cvssMetricV30': '3.0', 'cvssMetricV31': '3.1', 'cvssMetricV40': '4.0'}
CISA_ADP = '134c704f-9b21-4f2e-91b3-4a467353bcc0'
def cna(p):
    d = json.load(open(p))
    if d.get('cveMetadata', {}).get('state') != 'PUBLISHED': return None
    v = {ver for m in d.get('containers', {}).get('cna', {}).get('metrics', []) or [] for k, ver in CK.items() if isinstance(m.get(k), dict) and 'baseScore' in m[k]}
    return (d['cveMetadata']['cveId'], v) if v else None
def nvd(p):
    d = json.load(open(p)); pr, se, src = set(), set(), set()
    for k, ver in NK.items():
        for m in d.get('metrics', {}).get(k, []) or []:
            if m.get('source') == 'nvd@nist.gov' and m.get('type') == 'Primary': pr.add(ver)
            elif m.get('type') == 'Secondary': se.add(ver); src.add(m.get('source'))
    return d['id'], pr, bool(pr & se), CISA_ADP in src
if __name__ == '__main__':
    with Pool(2) as P:
        C = dict(x for x in P.imap_unordered(cna, glob.glob(f'{RAW}/cvelistV5/cves/*/*/CVE-*.json'), 500) if x)
        N = list(P.imap_unordered(nvd, glob.glob(f'{RAW}/nvd/CVE-*/*/CVE-*.json'), 500))
    prim = {i: pr for i, pr, _, _ in N if pr}
    shared = {k: C[k] & prim[k] for k in C if k in prim and C[k] & prim[k]}
    out = dict(cna_and_nvd_any_shared_version=len(shared),
               shared_versions=Counter(v for s in shared.values() for v in s),
               shared_only_v2_or_v4=sum(1 for s in shared.values() if not s & {'3.0', '3.1'}),
               nvd_internal_primary_secondary_shared=sum(1 for _, _, a, _ in N if a),
               nvd_internal_with_cisa_adp_secondary=sum(1 for _, _, a, b in N if a and b))
    json.dump(out, open(f'{RES}/coverage.json', 'w'), indent=1); print(out)
