"""Study IV (Phase 40 R2) checks and tables for TrustTwin-Guard V9.3. No model training.

Usage: python phase40_checks.py <Phase39 report zip> <Phase40 report dir or zip> [out_dir]
Writes detector_39_40.csv, worst_case_loss_avoided_39_40.csv, paired_40.csv,
tables/rich_detectors.tex and tables/rich_policies.tex.
"""
import sys, os, zipfile
import numpy as np, pandas as pd

def load(p, name):
    if p.endswith('.zip'):
        return pd.read_csv(zipfile.ZipFile(p).open(name))
    return pd.read_csv(os.path.join(p, name))

p39, p40 = sys.argv[1], sys.argv[2]; out = sys.argv[3] if len(sys.argv) > 3 else '.'
os.makedirs(os.path.join(out, 'tables'), exist_ok=True)
a39, a40 = load(p39, 'replay_per_recording.csv'), load(p40, 'replay_per_recording.csv')
d39, d40 = load(p39, 'detector_metrics.csv'), load(p40, 'detector_metrics.csv')
for a in (a39, a40):
    a['G'] = -a.DeltaPP
K = ['HeldFamily', 'SourceStation', 'Model', 'Recording', 'CapacityFraction', 'Policy', 'Seed', 'AuditBudget', 'DelaySlots', 'FlipProbability']
assert not a40.duplicated(K).any()
m = a39.merge(a40, on=K, suffixes=('39', '40'), validate='one_to_one')
assert len(m) == len(a40) and np.allclose(m.BenignOffered39, m.BenignOffered40) and np.allclose(m.AttackOffered39, m.AttackOffered40)

def det(d):
    g = d.groupby('Model')[['TP', 'TN', 'FP', 'FN', 'HeldAttackRows', 'HeldAttackTP']].sum()
    g['R'] = 100 * g.HeldAttackTP / g.HeldAttackRows; g['FPR'] = 100 * g.FP / (g.FP + g.TN)
    return g[['R', 'FPR']]
D = det(d39).join(det(d40), lsuffix='39', rsuffix='40')
cm = lambda a: a[a.Policy == 'ContextMultiQueueBudget'].groupby('Model').G.mean()
D['G39'], D['G40'] = cm(a39), cm(a40)
D.to_csv(os.path.join(out, 'detector_39_40.csv'))

# paired contrasts (family means, 10,000 percentile bootstrap resamples of the six families)
rng = np.random.default_rng(20261214); rows = []
def fam_ci(diff, fam):
    f = diff.groupby(fam).mean(); bs = [rng.choice(f.values, len(f)).mean() for _ in range(10000)]
    return f.mean(), *np.percentile(bs, [2.5, 97.5])
c = m[m.Policy == 'ContextMultiQueueBudget']; dd = c.G40 - c.G39
rows.append(('rich vs narrow CMQ-RA', dd.mean(), *fam_ci(dd, c.HeldFamily), (dd > 1e-4).sum(), (dd.abs() <= 1e-4).sum(), (dd < -1e-4).sum()))
x = a40.pivot_table(index=[k for k in K if k != 'Policy'], columns='Policy', values='G')
for comp in ['AdaptiveBudgetAQRG', 'MultiNonReleasingBudget', 'MultiBinaryBudget', 'BinaryBidirectionalBudget', 'MultiGreedyUnconstrained']:
    df = (x['ContextMultiQueueBudget'] - x[comp]).dropna()
    rows.append((f'CMQ-RA vs {comp}', df.mean(), *fam_ci(df, df.index.get_level_values('HeldFamily')),
                 (df > 1e-4).sum(), (df.abs() <= 1e-4).sum(), (df < -1e-4).sum()))
pd.DataFrame(rows, columns=['contrast', 'row_mean', 'family_mean', 'lo', 'hi', 'wins', 'ties', 'losses']).to_csv(os.path.join(out, 'paired_40.csv'), index=False)

# certified worst case and loss avoided (same definitions as fix_analyses.py)
PN = [('AdaptiveBudgetAQRG', 'AB-AQRG'), ('BinaryBidirectionalBudget', 'Binary bidirectional'), ('MultiBinaryBudget', 'Multi-queue binary'),
      ('MultiNonReleasingBudget', 'Multi-queue non-releasing'), ('ContextMultiQueueBudget', 'CMQ-RA'), ('MultiGreedyUnconstrained', 'Multi-greedy unconstrained')]
W = []
for st, a in (('III', a39), ('IV', a40)):
    a['cert'] = 100 * a.FinalWorstCaseLossBound / a.BenignOffered; a['obs'] = a.DeltaPP.clip(lower=0)
    assert (a.cert + 1e-8 >= a.obs).all(), 'observed loss above certified bound'
    a['fl'] = a.BenignOffered - a.ShadowFairBenignServed; a['gm'] = a.BenignServed - a.ShadowFairBenignServed
    for p, n in PN:
        s = a[a.Policy == p]
        W.append(dict(study=st, policy=n, gain=s.G.mean(), harm_rows=int(s.Harm.sum()), rows=len(s), obs_max=s.obs.max(),
                      cert_median=s.cert.median(), cert_max=s.cert.max(), cert_above_100=int((s.cert > 100).sum()),
                      pooled_avoid=100 * s.gm.sum() / s.fl.sum(), rec_avoid=100 * (s.gm / s.fl.where(s.fl > 0)).mean()))
W = pd.DataFrame(W); W.to_csv(os.path.join(out, 'worst_case_loss_avoided_39_40.csv'), index=False)

names = [('ContextHybrid', 'Context hybrid'), ('ContextHybridTargetCal', 'Context hybrid + cal.'), ('ContextTrees', 'Context trees'),
         ('ContextTreesTargetCal', 'Context trees + cal.'), ('RelativeHybridSourceTargetCal', 'Relative hybrid (S)'),
         ('RelativeHybridTargetCal', 'Relative hybrid (T)'), ('RelativeTreesSourceTargetCal', 'Relative trees (S)'), ('RelativeTreesTargetCal', 'Relative trees (T)')]
L = ['\\begin{tabular}{lrrrrrr}\\toprule', ' & \\multicolumn{3}{c}{Study III (3 features)} & \\multicolumn{3}{c}{Study IV (28 features)} \\\\',
     '\\cmidrule(lr){2-4}\\cmidrule(lr){5-7}', 'Detector & Recall & FPR & Gain & Recall & FPR & Gain \\\\ \\midrule']
for k, n in names:
    r = D.loc[k]; L.append(f'{n} & {r.R39:.2f} & {r.FPR39:.2f} & {r.G39:.3f} & {r.R40:.2f} & {r.FPR40:.2f} & {r.G40:.3f} \\\\')
open(os.path.join(out, 'tables', 'rich_detectors.tex'), 'w').write('\n'.join(L + ['\\bottomrule\\end{tabular}']) + '\n')
T = ['\\begin{tabular}{lrrrrr}\\toprule', 'Policy & Gain (pp) & Harm rows & Obs. max (pp) & Cert. max (pp) & Loss avoided (\\%) \\\\ \\midrule']
for _, w in W[W.study == 'IV'].iterrows():
    cmx = f'{w.cert_max:.1f}' if w.cert_max <= 100 else '$>$100'
    T.append(f'{w.policy} & {w.gain:.4f} & {w.harm_rows}/{w.rows} & {w.obs_max:.3f} & {cmx} & {w.pooled_avoid:.2f} / {w.rec_avoid:.2f} \\\\')
open(os.path.join(out, 'tables', 'rich_policies.tex'), 'w').write('\n'.join(T + ['\\bottomrule\\end{tabular}']) + '\n')
print(D.round(3).to_string()); print(pd.read_csv(os.path.join(out, 'paired_40.csv')).round(4).to_string())
