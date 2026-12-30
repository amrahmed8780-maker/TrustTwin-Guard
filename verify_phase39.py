"""Recalculate Phase39 metrics and compare source-only controls to Phase34.
Usage: python verify_phase39.py PHASE39_REPORT.zip PHASE34_REPORT.zip
Requires numpy and pandas. Writes CSV/JSON beside this script.
"""
import sys, zipfile, pathlib, hashlib, json
import numpy as np
import pandas as pd
p39,p34=map(pathlib.Path,sys.argv[1:3]); out=pathlib.Path(__file__).parent
with zipfile.ZipFile(p39) as z,zipfile.ZipFile(p34) as o:
 assert z.testzip() is None and o.testzip() is None
 rd=lambda x,n:pd.read_csv(x.open(n+'.csv'))
 r=rd(z,'replay_per_recording');old=rd(o,'replay_per_recording');d=rd(z,'detector_metrics');f=rd(z,'fold_manifest')
keys=list(r.columns[:10]); models=['ContextTrees','ContextHybrid'];a=r[r.Model.isin(models)].sort_values(keys).reset_index(drop=True);b=old[old.Model.isin(models)].sort_values(keys).reset_index(drop=True)
assert a.equals(b)
assert not r.duplicated(keys).any()
assert (d.Rows==d[['TP','TN','FP','FN']].sum(axis=1)).all()
assert f.loc[f.Role.isin(['Train','Calibration','TargetBenignReference','TargetBenignThreshold']),'HeldFamilyRows'].eq(0).all()
r['gain']=-r.DeltaPP;r['worst']=r.DeltaPP.clip(lower=0)
assert ((r.DeltaPP>1e-4).astype(int)==r.Harm).all()
q=r[r.Policy=='ContextMultiQueueBudget']; assert q.PeakWorstCaseBoundPPAll.le(.5+1e-8).all()
checks={'phase39_sha256':hashlib.sha256(p39.read_bytes()).hexdigest(),'phase34_sha256':hashlib.sha256(p34.read_bytes()).hexdigest(),'replay_rows':len(r),'exact_control_rows':len(a),'duplicates':int(r.duplicated(keys).sum()),'max_delta_pp_error':float((r.DeltaPP-100*(r.ShadowFairBenignServed-r.BenignServed)/r.BenignOffered.replace(0,np.nan)).abs().max()),'max_reported_bound_residual':float(r.MaxBoundResidual.max()),'max_capacity_mismatch':float(r.groupby(['HeldFamily','SourceStation','Recording','CapacityFraction']).ReservationSum.agg(lambda x:x.max()-x.min()).max()),'cmq_peak_bound_pp_all':float(q.PeakWorstCaseBoundPPAll.max()),'cmq_budget_violations':int(q.PeakWorstCaseBoundPPAll.gt(.5+1e-8).sum())}
for n in ['Benign','Attack']: checks[n+'_conservation_residual']=float((r[n+'Offered']-r[n+'Served']-r[n+'Dropped']-r[n+'Terminal']).abs().max())
(out/'verification.json').write_text(json.dumps(checks,indent=2))
for group,name in [(['Model'],'detector_aggregate'),(['Model','HeldFamily'],'detector_by_family'),(['Model','SourceStation'],'detector_by_station')]:
 t=d.groupby(group)[['TP','TN','FP','FN','HeldAttackRows','HeldAttackTP']].sum();t['HeldRecallPct']=100*t.HeldAttackTP/t.HeldAttackRows;t['FPRPct']=100*t.FP/(t.FP+t.TN);t.to_csv(out/(name+'.csv'))
for group,name in [(['Policy'],'policy_summary'),(['Model','Policy'],'detector_policy_summary'),(['Model','Policy','SourceStation'],'direction_policy_summary')]:
 r.groupby(group).agg(n=('gain','count'),mean_gain_pp=('gain','mean'),harm_count=('Harm','sum'),worst_harm_pp=('worst','max'),peak_bound_pp_all=('PeakWorstCaseBoundPPAll','max'),malicious_service_pct=('MaliciousServicePct','mean')).to_csv(out/(name+'.csv'))
ks=['HeldFamily','SourceStation','Recording','CapacityFraction','Seed','AuditBudget','DelaySlots','FlipProbability'];rng=np.random.default_rng(3910);res=[]
for m1,p1,m2,p2 in [('RelativeHybridTargetCal','ContextMultiQueueBudget','ContextHybrid','ContextMultiQueueBudget'),('RelativeHybridTargetCal','ContextMultiQueueBudget','RelativeHybridSourceTargetCal','ContextMultiQueueBudget'),('RelativeHybridTargetCal','ContextMultiQueueBudget','ContextHybridTargetCal','ContextMultiQueueBudget'),('RelativeHybridTargetCal','ContextMultiQueueBudget','RelativeHybridTargetCal','AdaptiveBudgetAQRG'),('RelativeHybridSourceTargetCal','ContextMultiQueueBudget','ContextHybrid','ContextMultiQueueBudget'),('RelativeTreesSourceTargetCal','ContextMultiQueueBudget','ContextHybrid','ContextMultiQueueBudget'),('RelativeTreesSourceTargetCal','ContextMultiQueueBudget','RelativeTreesSourceTargetCal','AdaptiveBudgetAQRG')]:
 a=r[(r.Model==m1)&(r.Policy==p1)];b=r[(r.Model==m2)&(r.Policy==p2)];j=a.merge(b,on=ks,suffixes=('_a','_b'),validate='one_to_one');assert len(j)==len(a)==len(b);v=j.assign(diff=j.gain_a-j.gain_b).groupby('HeldFamily')['diff'].mean().to_numpy();ci=np.percentile(rng.choice(v,(10000,len(v)),replace=True).mean(axis=1),[2.5,97.5]);res.append(dict(model_a=m1,policy_a=p1,model_b=m2,policy_b=p2,n_pairs=len(j),n_families=len(v),mean_difference_pp=v.mean(),ci_low=ci[0],ci_high=ci[1]))
pd.DataFrame(res).to_csv(out/'paired_family_bootstrap.csv',index=False)
