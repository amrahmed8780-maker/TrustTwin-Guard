"""V9.4 additional experiments for TrustTwin-Guard (semi-synthetic, no model training).

Usage: python extra_experiments.py <recovered 5G-NIDD local_recovered dir> [out_dir]

E1  Conformal false-alarm gate as an external-style baseline. A threshold tau is set from benign
    calibration scores so that the benign flag rate is at most alpha (split-conformal quantile).
    Flows at or below tau get strict priority. A capped variant moves toward the same target but
    only as far as the CMQ-RA prefix budget allows.
E2  Adaptive attacker. In every slot a fraction phi of the attack arrivals is placed in the score
    group that the defender currently rates most benign (white-box attacker, same audit delay).
    Total arrivals are unchanged, so the matched-queue assumptions of Proposition 1 still hold.
E3  Run time of the sorted donor-recipient transfer, checked against a linear-programming solver.

All runs use real per-second arrivals and labels of the 18 mixed 5G-NIDD recordings and the
simulated detectors of the V9.2 stress test (fix_analyses.py), proportional fluid service,
capacity rho * previous-slot arrivals, buffer twice the run's first-slot workload, audit budget 32,
flip 0.05, delay 1, epsilon 0.005.
"""
import sys, os, glob, time
import numpy as np, pandas as pd

DET = {'moderate': (0.6, 0.05), 'weak': (0.2, 0.2), 'inverted': (0.05, 0.3)}
EPS = 0.005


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


def priority_take(totals, C, protected):
    """Strict priority to protected groups, proportional within each class of groups."""
    take = np.zeros_like(totals); pt = totals[protected].sum()
    if pt > 0:
        take[protected] = totals[protected] * min(1.0, C / pt)
    rest = C - take.sum(); ot = totals[~protected].sum()
    if rest > 1e-12 and ot > 0:
        take[~protected] = totals[~protected] * min(1.0, rest / ot)
    return take


def scores(y, tpr, fpr, rng):
    cut = 1 - fpr; n = len(y); s = rng.random(n); hit = rng.random(n) < tpr; m = y
    s[m] = np.where(hit[m], cut + (1 - cut) * rng.random(m.sum()), cut * rng.random(m.sum()))
    return s, cut


def run(ts, y, tpr, fpr, rho, rng, policies, phi=0.0, alpha=0.05, ncal=2000, budget=32, flip=0.05, delay=1):
    s, cut = scores(y, tpr, fpr, rng)
    cal = np.sort(rng.random(ncal))  # benign calibration scores (benign scores are U(0,1) in this simulator)
    tau = cal[min(ncal - 1, int(np.ceil((ncal + 1) * (1 - alpha))) - 1)]
    edges = np.unique(np.r_[0.25, 0.5, 0.75, 0.9, 0.99, cut, tau])
    g = np.searchsorted(edges, s, side='right'); K = len(edges) + 1
    protected = np.arange(K) <= np.searchsorted(edges, tau, side='right') - 1  # groups with scores <= tau
    slot = ts - ts.min(); S = slot.max() + 1
    A = np.zeros((S, 2, K)); np.add.at(A, (slot, y.astype(int), g), 1.0)
    tot_t = A.sum((1, 2)); active = np.where(tot_t > 0)[0]
    names = ['ref'] + list(policies)
    q = {k: np.zeros((2, K)) for k in names}; sB = {k: 0.0 for k in names}
    E = {k: 0.0 for k in policies}; P = {k: 0.0 for k in policies}
    maxratio = {k: 0.0 for k in policies}; viol = {k: 0 for k in policies}; maxH = {k: 0.0 for k in policies}
    offered = offB = 0.0; prev = -2; buf = 0.0; Kh = []; Nh = []; phat = np.full(K, 0.5)
    flagged_b = tot_b = 0.0
    for t in active:
        if t != prev + 1:
            for k in names: q[k][:] = 0
            for k in policies: P[k] = 0.0
            buf = 2 * tot_t[t]; prev = t; Kh = []; Nh = []; continue
        inc = A[t].copy(); c = rho * tot_t[t - 1]; prev = t
        if phi > 0:  # adaptive attacker: move phi of attack mass to the group rated most benign now
            tgt = int(np.argmax(phat)); mv = phi * inc[1]; inc[1] -= mv; inc[1, tgt] += mv.sum()
        offered += inc.sum(); offB += inc[0].sum(); flagged_b += inc[0, ~protected].sum(); tot_b += inc[0].sum()
        flat = np.round(inc.reshape(-1)).astype(np.int64); m = min(budget, int(flat.sum()))
        draw = rng.multivariate_hypergeometric(flat, m).reshape(2, K) if m > 0 else np.zeros((2, K), int)
        fl = rng.binomial(draw, flip); Kh.append(draw[0] - fl[0] + fl[1]); Nh.append(draw.sum(0))
        if len(Kh) > delay:
            win = slice(max(0, len(Kh) - delay - 64), len(Kh) - delay)
            Ks = np.sum(Kh[win], axis=0); Ns = np.sum(Nh[win], axis=0)
        else:
            Ks = np.zeros(K); Ns = np.zeros(K)
        phat = (4 * 0.5 + Ks) / (4 + Ns)
        for k in names:
            M = q[k] + inc; totals = M.sum(0); T = totals.sum(); f = min(c, T) / T if T > 0 else 0.0
            base = f * totals; C = base.sum()
            if k == 'ref':
                take = base
            else:
                L = max(0.0, EPS * offered - E[k] + f * P[k])
                if k == 'cmq':
                    take, _ = greedy(base, totals, phat, L)
                elif k == 'unconstrained':
                    take, _ = greedy(base, totals, phat, np.inf)
                elif k == 'gate':
                    take = priority_take(totals, C, protected)
                elif k == 'gate_capped':
                    tgt = priority_take(totals, C, protected); Zf = 0.5 * np.abs(tgt - base).sum()
                    take = base + (tgt - base) * (min(1.0, L / Zf) if Zf > 1e-12 else 0.0)
            fr = np.divide(take, totals, out=np.zeros_like(totals), where=totals > 0)
            served = M * fr; left = np.maximum(0, M - served); l = left.sum()
            beta = 1.0 if (l <= buf or l <= 0) else buf / l
            q[k] = left * beta; sB[k] += served[0].sum()
            if k != 'ref':
                Z = 0.5 * np.abs(take - base).sum()
                E[k] = E[k] - f * P[k] + Z; P[k] = beta * ((1 - f) * P[k] + Z)
        for k in policies:
            H = sB['ref'] - sB[k]; maxH[k] = max(maxH[k], H)
            if E[k] > 1e-9: maxratio[k] = max(maxratio[k], H / E[k])
            if H - E[k] > 1e-9 * max(1.0, offered): viol[k] += 1
    out = []
    for k in policies:
        out.append(dict(policy=k, gain_pp=100 * (sB[k] - sB['ref']) / offB, max_loss_pp=100 * maxH[k] / offB,
                        certified_pp=100 * E[k] / offB, peak_env_pct=None, max_H_over_E=maxratio[k],
                        violating_slots=viol[k], benign_flag_rate=100 * flagged_b / tot_b, tau=tau))
    return out


def recordings(rec_dir):
    for f in sorted(glob.glob(os.path.join(rec_dir, '*.csv'))):
        T = pd.read_csv(f, usecols=['LastTimeUnix', 'Label'])
        ts = np.floor(T.LastTimeUnix.values).astype(np.int64); y = T.Label.values == 'malicious'
        if y.all() or (~y).all(): continue
        yield os.path.basename(f)[:-4], ts, y


def e1_e2(rec_dir, out):
    rows = []
    for rec, ts, y in recordings(rec_dir):
        for dn, (tpr, fpr) in DET.items():
            for rho in (0.5, 0.8):
                for phi in (0.0, 0.25, 0.5, 1.0):
                    pol = ['cmq', 'unconstrained', 'gate', 'gate_capped']
                    for r in run(ts, y, tpr, fpr, rho, np.random.default_rng(41), pol, phi=phi):
                        r.update(recording=rec, detector=dn, capacity=rho, phi=phi); rows.append(r)
    R = pd.DataFrame(rows).drop(columns='peak_env_pct'); R.to_csv(os.path.join(out, 'extra_rows.csv'), index=False)
    return R


def e3(out, reps=2000, seed=7):
    from scipy.optimize import linprog
    rng = np.random.default_rng(seed); rows = []
    for K in (7, 32, 128, 1024):
        times = []; gap = 0.0
        for r in range(reps):
            totals = rng.exponential(1.0, K); f = rng.uniform(0.3, 0.9); base = f * totals; p = rng.random(K)
            L = rng.uniform(0, 0.5) * base.sum()
            t0 = time.perf_counter(); take, _ = greedy(base, totals, p, L); times.append(time.perf_counter() - t0)
            if r < 100 and K <= 128:  # optimality check against the LP of Eq. (11)-(12)
                # variables: u (K), a (K) with a >= |u - b|
                c = np.r_[-p, np.zeros(K)]
                Aub = np.block([[np.eye(K), -np.eye(K)], [-np.eye(K), -np.eye(K)], [np.zeros((1, K)), 0.5 * np.ones((1, K))]])
                bub = np.r_[base, -base, L]
                res = linprog(c, A_ub=Aub, b_ub=bub, A_eq=np.r_[np.ones(K), np.zeros(K)][None], b_eq=[base.sum()],
                              bounds=[(0, x) for x in totals] + [(0, None)] * K, method='highs')
                gap = max(gap, -res.fun - p @ take)
        tt = np.array(times) * 1e6
        rows.append(dict(groups=K, reps=reps, median_us=np.median(tt), p99_us=np.percentile(tt, 99), max_lp_gap=gap))
    T = pd.DataFrame(rows); T.to_csv(os.path.join(out, 'allocator_timing.csv'), index=False)
    return T


if __name__ == '__main__':
    rec_dir = sys.argv[1]; out = sys.argv[2] if len(sys.argv) > 2 else os.getcwd(); os.makedirs(out, exist_ok=True)
    print(e3(out).round(4).to_string(index=False))
    R = e1_e2(rec_dir, out)
    print(R.groupby(['phi', 'policy'])[['gain_pp', 'max_loss_pp', 'certified_pp', 'max_H_over_E', 'violating_slots']]
          .agg(['mean', 'max']).round(4).to_string())
