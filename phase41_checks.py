"""Study V (Phase 41) checks, budget sweep, ablation table and figure data for TrustTwin-Guard V9.5.

Usage: python phase41_checks.py <dir with the six Phase 41 report folders> <Phase 40 R2 report dir>
                                <Phase41_Complete_Verification dir> [out_dir]
The all-field sweep values (eps != 0.5%) and all score-based ranking metrics come from the
verification package (its analyze.py read the seven configurations and 84 score files); this
script cross-checks that package against the six ablation reports and recomputes everything
the reports contain. No model training.
"""
import sys, os, glob
import numpy as np, pandas as pd

B, R40, V = sys.argv[1:4]; out = sys.argv[4] if len(sys.argv) > 4 else '.'
os.makedirs(out, exist_ok=True)
K = ['HeldFamily', 'SourceStation', 'Model', 'Recording', 'CapacityFraction', 'Policy', 'Seed', 'AuditBudget', 'DelaySlots', 'FlipProbability']
rep, det = {}, {}
for d in sorted(glob.glob(os.path.join(B, '*_Report'))):
    c = os.path.basename(d).split('_')[2]
    a = pd.read_csv(os.path.join(d, 'replay_per_recording.csv')); a['G'] = -a.DeltaPP; rep[c] = a
    det[c] = pd.read_csv(os.path.join(d, 'detector_metrics.csv'))
a40 = pd.read_csv(os.path.join(R40, 'replay_per_recording.csv')); a40['G'] = -a40.DeltaPP
rep['full'] = a40; det['full'] = pd.read_csv(os.path.join(R40, 'detector_metrics.csv'))
order = ['full', 'noTTL', 'noTTLWin', 'noTransport', 'noVolume', 'noRate', 'noLossGap']
assert set(order) == set(rep)

# 1. checks on each ablation report
for c in order[1:]:
    a = rep[c]; assert not a.duplicated(K).any() and len(a) == 85344
    x = a.pivot_table(index=[k for k in K if k != 'Policy'], columns='Policy', values='G')
    assert (x['CMQ_eps0.0050'] - x['ContextMultiQueueBudget']).abs().max() == 0
    sw = a[a.Policy.str.startswith('CMQ_eps')]; e = sw.Policy.str[7:].astype(float)
    assert (sw.PeakWorstCaseBoundPPAll <= 100 * e + 1e-8).all()
    assert (100 * a.FinalWorstCaseLossBound / a.BenignOffered + 1e-8 >= a.DeltaPP.clip(lower=0)).all()
    m = a.merge(a40[K + ['BenignOffered', 'AttackOffered']], on=K, suffixes=('', '_40'), validate='one_to_one')
    assert len(m) == 61152 and np.allclose(m.BenignOffered, m.BenignOffered_40) and np.allclose(m.AttackOffered, m.AttackOffered_40)

# 2. budget sweep (ablations recomputed; cross-check with the package)
rows = []
for c in order:
    a = rep[c]
    sw = a[a.Policy.str.startswith('CMQ_eps') | ((c == 'full') & (a.Policy == 'ContextMultiQueueBudget'))].copy()
    sw['eps'] = np.where(sw.Policy == 'ContextMultiQueueBudget', 0.005, pd.to_numeric(sw.Policy.str[7:], errors='coerce'))
    sw['cert'] = 100 * sw.FinalWorstCaseLossBound / sw.BenignOffered
    for e, s in sw.groupby('eps'):
        rows.append(dict(config=c, eps=e, gain=s.G.mean(), harm=int(s.Harm.sum()), peak=s.PeakWorstCaseBoundPPAll.max(), cert_med=s.cert.median(), cert_max=s.cert.max()))
SW = pd.DataFrame(rows); SW.to_csv(os.path.join(out, 'budget_sweep.csv'), index=False)
rs = pd.read_csv(os.path.join(V, 'risk_sweep.csv'))
chk = rs.merge(SW, left_on=['Config', 'BudgetFraction'], right_on=['config', 'eps'])
assert np.allclose(chk.MeanGainPP, chk.gain) and (chk.Harm == chk.harm).all()
cc = []
for c in order[1:]:
    s = rep[c][rep[c].Policy.str.startswith('CMQ_eps')].copy(); s['eps'] = s.Policy.str[7:].astype(float)
    s['cert'] = 100 * s.FinalWorstCaseLossBound / s.BenignOffered; cc.append(s[['eps', 'cert']])
cs = pd.concat(cc).groupby('eps').cert.agg(median='median', p95=lambda x: x.quantile(.95), mx='max', above100=lambda x: int((x > 100).sum()))
cs.to_csv(os.path.join(out, 'certified_by_eps.csv'))

# 3. package operating points equal the reports' detector counts
op = pd.read_csv(os.path.join(V, 'original_operating_points.csv'))
mine = pd.concat([det[c].groupby('Model')[['TP', 'TN', 'FP', 'FN']].sum().reset_index().assign(Config=c) for c in order])
mm = op.merge(mine, on=['Config', 'Model'], suffixes=('', '_m')); assert len(mm) == 56
assert all((mm[k] == mm[k + '_m']).all() for k in ['TP', 'TN', 'FP', 'FN'])

# 4. CMQ-RA contrasts per feature set (family-level percentile bootstrap, 10,000 resamples)
C = []
for c in order:
    a = rep[c]; x = a.pivot_table(index=[k for k in K if k != 'Policy'], columns='Policy', values='G')
    for comp in ['AdaptiveBudgetAQRG', 'MultiNonReleasingBudget']:
        df = (x['ContextMultiQueueBudget'] - x[comp]).dropna(); f = df.groupby(level='HeldFamily').mean()
        rng = np.random.default_rng(20261214); bs = [rng.choice(f.values, len(f)).mean() for _ in range(10000)]
        C.append(dict(config=c, comp=comp, fam=f.mean(), lo=np.percentile(bs, 2.5), hi=np.percentile(bs, 97.5),
                      wins=int((df > 1e-4).sum()), losses=int((df < -1e-4).sum()),
                      cmq_gain=a[a.Policy == 'ContextMultiQueueBudget'].G.mean(), cmq_harm=int(a[a.Policy == 'ContextMultiQueueBudget'].Harm.sum())))
pd.DataFrame(C).to_csv(os.path.join(out, 'contrasts.csv'), index=False)

# 5. fold-level ranking summary (from the package)
fr = pd.read_csv(os.path.join(V, 'fold_ranking_metrics.csv'))
u = (fr.Family == 'udpflood') & (fr.Source == 2)
F = fr.groupby(['Config', 'Model']).apply(lambda g: pd.Series(dict(
    auc_udp2=g[u.loc[g.index]].AUC.iloc[0], auc_other_min=g[~u.loc[g.index]].AUC.min(),
    recall_fpr1_other_mean=g[~u.loc[g.index]].RecallAtFPR01.mean())))
F.to_csv(os.path.join(out, 'fold_auc_summary.csv'))
print(SW.round(4).to_string(index=False)); print(cs.round(2).to_string()); print(pd.DataFrame(C).round(4).to_string(index=False))
print(F.xs('ContextTrees', level='Model').round(3).to_string())
print('all checks passed')
