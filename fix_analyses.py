"""V9.2 revision analyses for TrustTwin-Guard. No model training.

Usage: python fix_analyses.py <dir with Phase 39 report zip> <recovered 5G-NIDD local_recovered dir> [out_dir]

Part A (from the saved Phase 39 report):
  certified worst-case benign loss per policy, benign loss avoided, held-out ICMP flood counts.
Part B (semi-synthetic stress test):
  real 5G-NIDD per-second arrivals, simulated detectors, CMQ-RA allocation (a Python port of
  greedyTransfer/replayMulti from the MATLAB code) under three queue disciplines:
  proportional (the proved model), FIFO within each group, and benign-biased overflow dropping.
"""
import sys, os, glob, zipfile
import numpy as np, pandas as pd

REPORT = 'TrustTwin_Phase39_BRDAIntegrated_20261212_220859_133_Report.zip'
PNAME = {'Fair': 'Proportional (Fair)', 'AlwaysPriority': 'Always priority', 'TagScorePriority': 'Tag score priority',
         'AdaptiveBudgetAQRG': 'AB-AQRG', 'BinaryBidirectionalBudget': 'Binary bidirectional',
         'MultiBinaryBudget': 'Multi-queue binary', 'MultiNonReleasingBudget': 'Multi-queue non-releasing',
         'ContextMultiQueueBudget': 'CMQ-RA', 'MultiGreedyUnconstrained': 'Multi-greedy unconstrained'}


# ---------------------------------------------------------------- Part A
def part_a(report_dir, out):
    z = zipfile.ZipFile(os.path.join(report_dir, REPORT))
    a = pd.read_csv(z.open('replay_per_recording.csv'))
    d = pd.read_csv(z.open('detector_metrics.csv'))
    a['Tot'] = a.BenignOffered + a.AttackOffered
    # certified bound on final benign loss, in pp of the recording's benign offered mass (E_T / A_B)
    a['cert_pp'] = 100 * a.FinalWorstCaseLossBound / a.BenignOffered
    a['obs_pp'] = a.DeltaPP.clip(lower=0)
    assert (a.cert_pp + 1e-8 >= a.obs_pp).all(), 'observed loss above certified bound'
    rows = []
    for p in PNAME:
        s = a[a.Policy == p]
        rows.append(dict(Policy=p, rows=len(s), observed_max_pp=s.obs_pp.max(),
                         certified_median_pp=s.cert_pp.median(), certified_p95_pp=s.cert_pp.quantile(.95),
                         certified_max_pp=s.cert_pp.max(),
                         rows_certified_above_100pp=int((s.cert_pp > 100).sum())))
    W = pd.DataFrame(rows)
    W.to_csv(os.path.join(out, 'certified_worst_case.csv'), index=False)
    a['fair_loss'] = a.BenignOffered - a.ShadowFairBenignServed
    a['gain_mass'] = a.BenignServed - a.ShadowFairBenignServed
    L = a.groupby('Policy').apply(lambda g: pd.Series(dict(
        pooled_loss_avoided_pct=100 * g.gain_mass.sum() / g.fair_loss.sum(),
        recording_mean_loss_avoided_pct=100 * (g.gain_mass / g.fair_loss.where(g.fair_loss > 0)).mean(),
        fair_benign_loss_pct=100 * g.fair_loss.sum() / g.BenignOffered.sum())), include_groups=False)
    L.to_csv(os.path.join(out, 'loss_avoided.csv'))
    ic = d[d.HeldFamily == 'icmpflood'].groupby(['Model', 'SourceStation'])[['HeldAttackRows', 'HeldAttackTP']].sum()
    ic['recall_pct'] = 100 * ic.HeldAttackTP / ic.HeldAttackRows
    ic.to_csv(os.path.join(out, 'icmp_heldout.csv'))
    # LaTeX table
    os.makedirs(os.path.join(out, 'tables'), exist_ok=True)
    with open(os.path.join(out, 'tables', 'worst_case.tex'), 'w') as h:
        h.write('\\begin{tabular}{lrrrrr}\\toprule\nPolicy & Obs. max (pp) & Cert. median (pp) & Cert. P95 (pp) & Cert. max (pp) & Loss avoided (\\%) \\\\ \\midrule\n')
        for _, r in W.iterrows():
            if r.Policy == 'Fair':
                continue
            cm = f'{r.certified_max_pp:.1f}' if r.certified_max_pp <= 100 else '$>$100'
            cp = f'{r.certified_p95_pp:.2f}' if r.certified_p95_pp <= 100 else '$>$100'
            la = L.loc[r.Policy]
            h.write(f'{PNAME[r.Policy]} & {r.observed_max_pp:.3f} & {r.certified_median_pp:.2f} & {cp} & {cm} & '
                    f'{la.pooled_loss_avoided_pct:.2f} / {la.recording_mean_loss_avoided_pct:.2f} \\\\\n')
        h.write('\\bottomrule\\end{tabular}\n')
    return W, L, ic


# ---------------------------------------------------------------- Part B
def greedy(base, totals, p, limit):
    take = base.copy(); room = np.maximum(0, totals - base); donor = base.copy(); mass = 0.0
    hi = np.argsort(-p, kind='stable'); lo = np.argsort(p, kind='stable'); i = j = 0; G = len(p)
    while i < G and j < G and mass < limit:
        a, b = hi[i], lo[j]
        if p[a] <= p[b] + 1e-12: break
        if room[a] <= 1e-12: i += 1; continue
        if donor[b] <= 1e-12: j += 1; continue
        dd = min(room[a], donor[b], limit - mass)
        if dd <= 0: break
        take[a] += dd; take[b] -= dd; room[a] -= dd; donor[b] -= dd; mass += dd
    return take, mass


def serve(q_old, new, take, disc):
    M = q_old + new; tot = M.sum(0)
    if disc == 'fifo':  # backlog first, then this slot's arrivals
        old = q_old.sum(0); s_old = np.minimum(take, old); s_new = take - s_old
        f_old = np.divide(s_old, old, out=np.zeros_like(old), where=old > 0)
        nt = new.sum(0); f_new = np.divide(s_new, nt, out=np.zeros_like(nt), where=nt > 0)
        served = q_old * f_old + new * np.minimum(f_new, 1)
    else:
        fr = np.divide(take, tot, out=np.zeros_like(tot), where=tot > 0); served = M * fr
    return served, np.maximum(0, M - served)


def overflow(left, buf, disc):
    l = left.sum()
    if l <= buf or l <= 0: return left, 1.0
    beta = buf / l
    if disc == 'benign_drop2':  # benign residual dropped at twice the attack rate
        D = l - buf; w = np.array([[2.0], [1.0]]) * left; drop = np.minimum(left, D * w / w.sum())
        short = D - drop.sum()
        if short > 1e-12:
            rem = left - drop; drop += rem * (short / rem.sum())
        return left - drop, beta
    return left * beta, beta


def run(ts, y, tpr, fpr, rho, disc, rng, adversarial=False, eps=0.005, budget=32, flip=0.05, delay=1):
    cut = 1 - fpr; n = len(y); mal = y
    s = rng.random(n); hit = rng.random(n) < tpr
    s[mal] = np.where(hit[mal], cut + (1 - cut) * rng.random(mal.sum()), cut * rng.random(mal.sum()))
    edges = np.unique(np.r_[0.25, 0.5, 0.75, 0.9, 0.99, cut]); g = np.searchsorted(edges, s, side='right'); K = len(edges) + 1
    slot = ts - ts.min(); S = slot.max() + 1
    A = np.zeros((S, 2, K)); np.add.at(A, (slot, mal.astype(int), g), 1.0)
    tot_t = A.sum((1, 2)); active = np.where(tot_t > 0)[0]
    q = {'ref': np.zeros((2, K)), 'cand': np.zeros((2, K))}; E = P = 0.0; offered = offB = 0.0
    sB = {'ref': 0.0, 'cand': 0.0}; maxviol = maxratio = maxH = peakE = 0.0; nviol = 0; prev = -2; buf = 0.0; Kh = []; Nh = []
    for t in active:
        if t != prev + 1:  # contiguous run starts: reset queues; first slot initialises only
            q['ref'][:] = 0; q['cand'][:] = 0; P = 0.0; buf = 2 * tot_t[t]; prev = t; Kh = []; Nh = []; continue
        inc = A[t]; c = rho * tot_t[t - 1]; prev = t
        offered += inc.sum(); offB += inc[0].sum()
        flat = inc.reshape(-1).astype(np.int64); m = min(budget, int(flat.sum()))
        draw = rng.multivariate_hypergeometric(flat, m).reshape(2, K) if m > 0 else np.zeros((2, K), int)
        fl = rng.binomial(draw, flip); Kh.append(draw[0] - fl[0] + fl[1]); Nh.append(draw.sum(0))
        if len(Kh) > delay:
            win = slice(max(0, len(Kh) - delay - 64), len(Kh) - delay)
            Ks = np.sum(Kh[win], axis=0); Ns = np.sum(Nh[win], axis=0)
        else:
            Ks = np.zeros(K); Ns = np.zeros(K)
        phat = (4 * 0.5 + Ks) / (4 + Ns)
        if adversarial: phat = 1 - phat
        res = {}
        for k in ('ref', 'cand'):
            M = q[k] + inc; totals = M.sum(0); T = totals.sum(); f = min(c, T) / T if T > 0 else 0.0; base = f * totals
            if k == 'ref': take, Z = base, 0.0
            else: take, Z = greedy(base, totals, phat, max(0.0, eps * offered - E + f * P))
            served, left = serve(q[k], inc, take, disc)
            q[k], beta = overflow(left, buf, disc); sB[k] += served[0].sum(); res[k] = (f, beta, Z)
        f, beta, Z = res['cand']; E = E - f * P + Z; P = beta * ((1 - f) * P + Z)
        H = sB['ref'] - sB['cand']; peakE = max(peakE, E / offered); maxH = max(maxH, H)
        if E > 1e-9: maxratio = max(maxratio, H / E)
        if H - E > 1e-9 * max(1, offered): nviol += 1; maxviol = max(maxviol, H - E)
    return dict(benign_offered=offB, offered=offered, gain_pp=100 * (sB['cand'] - sB['ref']) / offB,
                max_loss_pp_benign=100 * maxH / offB, max_H_over_E=maxratio, violating_slots=nviol,
                max_violation_pp_benign=100 * maxviol / offB, peak_envelope_pct=100 * peakE)


DET = {'moderate': (0.6, 0.05), 'weak': (0.2, 0.2), 'inverted': (0.05, 0.3)}


def part_b(rec_dir, out):
    rows = []
    for f in sorted(glob.glob(os.path.join(rec_dir, '*.csv'))):
        T = pd.read_csv(f, usecols=['LastTimeUnix', 'Label'])
        ts = np.floor(T.LastTimeUnix.values).astype(np.int64); y = T.Label.values == 'malicious'
        if y.all() or (~y).all(): continue
        for dn, (tpr, fpr) in DET.items():
            for rho in (0.5, 0.8):
                for disc in ('proportional', 'fifo', 'benign_drop2'):
                    for adv in (False, True):
                        r = run(ts, y, tpr, fpr, rho, disc, np.random.default_rng(40), adversarial=adv)
                        r.update(recording=os.path.basename(f)[:-4], detector=dn, capacity=rho, discipline=disc,
                                 estimator='adversarial' if adv else 'audit')
                        rows.append(r)
    R = pd.DataFrame(rows); R.to_csv(os.path.join(out, 'stress_test_rows.csv'), index=False)
    S = R.groupby(['estimator', 'discipline']).agg(
        runs=('gain_pp', 'size'), mean_gain_pp=('gain_pp', 'mean'), max_loss_pp_benign=('max_loss_pp_benign', 'max'),
        max_H_over_E=('max_H_over_E', 'max'), runs_violating=('violating_slots', lambda x: int((x > 0).sum())),
        max_violation_pp_benign=('max_violation_pp_benign', 'max'))
    S.to_csv(os.path.join(out, 'stress_test_summary.csv'))
    dn = {'proportional': 'Proportional (model)', 'fifo': 'FIFO within group', 'benign_drop2': 'Benign-biased drop'}
    with open(os.path.join(out, 'tables', 'stress.tex'), 'w') as h:
        h.write('\\begin{tabular}{llrrrrr}\\toprule\nEstimator & Discipline & Runs & Mean gain (pp) & Max loss (pp) & Max $H/E$ & Violating runs \\\\ \\midrule\n')
        for (est, disc), r in S.iterrows():
            h.write(f'{est.capitalize()} & {dn[disc]} & {int(r.runs)} & {r.mean_gain_pp:.3f} & {r.max_loss_pp_benign:.3f} & {r.max_H_over_E:.3f} & {int(r.runs_violating)} \\\\\n')
        h.write('\\bottomrule\\end{tabular}\n')
    return S


if __name__ == '__main__':
    report_dir, rec_dir = sys.argv[1], sys.argv[2]
    out = sys.argv[3] if len(sys.argv) > 3 else os.getcwd()
    os.makedirs(os.path.join(out, 'tables'), exist_ok=True)
    W, L, ic = part_a(report_dir, out); print(W.round(3).to_string(index=False)); print(L.round(3).to_string())
    print(part_b(rec_dir, out).round(4).to_string())
