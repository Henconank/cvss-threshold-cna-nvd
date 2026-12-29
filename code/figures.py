import json, sys, numpy as np, matplotlib
matplotlib.use('Agg'); import matplotlib.pyplot as plt
RES = sys.argv[1] if len(sys.argv) > 1 else '../results'; FIG = sys.argv[2] if len(sys.argv) > 2 else '../figures'
R = json.load(open(f'{RES}/results.json'))
plt.rcParams.update({'font.size': 9, 'font.family': 'DejaVu Sans'})
C_CNA, C_NVD = '#2a6f97', '#c8553d'
# Fig 1: score distributions, CNA vs NVD on the same CVEs
fig, ax = plt.subplots(1, 2, figsize=(7.2, 2.7), sharey=False)
edges = np.round(np.arange(0, 10.05, 0.1), 1)
for a, (g, title) in zip(ax, [('vendor', '(a) Vendor CNAs'), ('third_party', '(b) Third-party CNAs')]):
    h = R['hist'][g]
    a.step(edges, h['cna'], where='mid', color=C_CNA, lw=1, label='CNA score')
    a.step(edges, h['nvd'], where='mid', color=C_NVD, lw=1, label='NVD score')
    for t in (7.0, 9.0): a.axvline(t, color='k', ls='--', lw=0.7)
    for t in (6.0, 8.0): a.axvline(t, color='grey', ls=':', lw=0.7)
    a.set_title(title, fontsize=9); a.set_xlabel('CVSS v3.x base score'); a.set_xlim(1, 10)
ax[0].set_ylabel('CVEs per 0.1 bin'); ax[0].legend(frameon=False, fontsize=8)
fig.tight_layout(); fig.savefig(f'{FIG}/fig1_distributions.png', dpi=300)
# Fig 2: share of crossings where the CNA score is the lower one
fig, ax = plt.subplots(figsize=(7.2, 2.6))
groups = [('vendor', 'Vendor', '#2a6f97'), ('mixed', 'Mixed', '#7a7a7a'), ('third_party', 'Third-party', '#c8553d')]
ths = ['6.0', '7.0', '8.0', '9.0']
for j, (g, lab, col) in enumerate(groups):
    for i, t in enumerate(ths):
        c = R['crossing'][g][t]; x = i + (j - 1) * 0.22
        y, (lo, hi) = c['share_cna_lower'], c['ci']
        ax.errorbar(x, y, yerr=[[y - lo], [hi - y]], fmt='o', color=col, ms=4, capsize=2, label=lab if i == 0 else None)
ax.axhline(50, color='k', lw=0.6, ls=':')
ax.set_xticks(range(4)); ax.set_xticklabels(['6.0\n(placebo)', '7.0\n(High)', '8.0\n(placebo)', '9.0\n(Critical)'])
ax.set_ylabel('Crossings with CNA\nscore below, %'); ax.set_ylim(0, 102)
ax.legend(frameon=False, ncol=3, fontsize=8, loc='lower right')
fig.tight_layout(); fig.savefig(f'{FIG}/fig2_crossing_direction.png', dpi=300)
print('ok')
