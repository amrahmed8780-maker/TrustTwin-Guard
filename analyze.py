import numpy as np,pandas as pd,zipfile,io,re,hashlib,json,sys
from pathlib import Path
from scipy.io import loadmat
from sklearn.metrics import roc_curve,roc_auc_score,average_precision_score
p=Path(sys.argv[1]) if len(sys.argv)>1 else Path('/mnt/data/TrustTwin_Phase41_Complete_Results.zip')
out=Path(__file__).parent
z=zipfile.ZipFile(p); assert z.testzip() is None
folds=[]; pooled=[]; calib=[]; checks=[]; sweeps=[]; ops=[]; compare=[]; families=[]
def cat(a): return np.concatenate([np.asarray(x).ravel() for x in a]) if a.dtype==object else a.ravel()
def calc(y,s):
 if len(np.unique(y))<2:return [np.nan]*5
 idx=np.argsort(s,kind='stable')[::-1]; sy=y[idx]; ss=s[idx]; ends=np.r_[np.flatnonzero(ss[:-1]!=ss[1:]),len(ss)-1]; tp=np.cumsum(sy)[ends]; fp=ends+1-tp; t=np.r_[0,tp/tp[-1]]; f=np.r_[0,fp/fp[-1]]; ap=np.sum(np.diff(t)*tp/(ends+1)); return [np.sum(np.diff(f)*(t[1:]+t[:-1])/2),ap,*[t[f<=v].max() for v in (.001,.005,.01)]]
def count(y,q):return int(np.sum(y&q)),int(np.sum(~y&q)),int(y.sum()),int((~y).sum())
def cv(s,a):return np.searchsorted(np.sort(a),s,side='left')/len(a)
for root in sorted({n.split('/')[0] for n in z.namelist()}):
 c=root.split('_')[2]; base=root+'/'; print(c,flush=True)
 assert z.read(base+'status.txt').decode().strip()=='PHASE41_SWEEP_ABLATION_COMPLETE'
 d=pd.read_csv(z.open(base+'detector_metrics.csv')); r=pd.read_csv(z.open(base+'replay_per_recording.csv')); m=pd.read_csv(z.open(base+'models.csv')); f=pd.read_csv(z.open(base+'fold_manifest.csv'))
 keys=list(r.columns[:10]); assert len(r)==85344 and len(d)==112 and len(m)==96 and not r.duplicated(keys).any()
 assert not (f.loc[f.Role.isin(['Train','Calibration','TargetBenignReference','TargetBenignThreshold']),'HeldFamilyRows']>0).any()
 b=(r.BenignOffered-r.BenignServed-r.BenignDropped-r.BenignTerminal).abs().max(); a=(r.AttackOffered-r.AttackServed-r.AttackDropped-r.AttackTerminal).abs().max()
 fair=r[r.Policy=='Fair'][keys[:5]+['BenignServed','ReservationSum']].rename(columns={'BenignServed':'fair','ReservationSum':'cap'})
 t=r.merge(fair,on=keys[:5],validate='many_to_one'); cap=(t.ReservationSum-t.cap).abs().max(); delta=(t.DeltaPP-100*(t.fair-t.BenignServed)/t.BenignOffered.replace(0,np.nan)).abs().max()
 sw=r[r.Policy.str.startswith('CMQ_eps')].copy(); sw['eps']=sw.Policy.str[7:].astype(float); violations=int((sw.PeakWorstCaseBoundPPAll>100*sw.eps+1e-8).sum()); assert violations==0
 basepol=r[r.Policy=='ContextMultiQueueBudget']; e5=sw[sw.eps==.005]; j=basepol.merge(e5,on=[k for k in keys if k!='Policy'],suffixes=('_a','_b')); assert len(j)==4032; e5err=(j.DeltaPP_a-j.DeltaPP_b).abs().max()
 for eps,g in sw.groupby('eps'):sweeps.append([c,eps,len(g),-g.DeltaPP.mean(),int(g.Harm.sum()),g.PeakWorstCaseBoundPPAll.max()])
 for model,g in d.groupby('Model'):
  sums=g[['TP','TN','FP','FN']].sum(); ops.append([c,model,*sums.tolist(),sums.TP/(sums.TP+sums.FN),sums.FP/(sums.FP+sums.TN)])
 accum={}; maxdiff=0; nmat=0
 for n in sorted(n for n in z.namelist() if n.startswith(base) and n.endswith('.mat')):
  nmat+=1; fam,src=re.search(r'/([^/]+)_BS(\d).mat$',n).groups();src=int(src); sc=loadmat(io.BytesIO(z.read(n)),simplify_cells=True)['SC']; y=cat(sc['y']).astype(bool); assert sc['source']==src
  for model,v in sc['score'].items():
   s=cat(v).astype(float); cal=np.asarray(sc['calBenign'][model],dtype=float).ravel(); assert len(s)==len(y) and np.isfinite(s).all() and np.isfinite(cal).all()
   g=d[(d.HeldFamily==fam)&(d.SourceStation==src)&(d.Model==model)]; assert g.Rows.sum()==len(y) and g.HeldAttackRows.sum()==y.sum() and g.TP.sum()==g.HeldAttackTP.sum()
   theta=sc['theta'][model]; tp,fp,pa,ne=count(y,s>theta); maxdiff=max(maxdiff,abs(tp-g.TP.sum()),abs(fp-g.FP.sum())); compare.append([c,fam,src,model,tp-int(g.TP.sum()),fp-int(g.FP.sum())]);
   vals=calc(y,s);folds.append([c,fam,src,model,pa,ne,*vals]); u=cv(s,cal);accum.setdefault(model,[]).append((y,s,u,src,fam))
   for alpha in [.001,.005,.01]:
    th=np.sort(cal)[len(cal)-int(np.floor(alpha*len(cal)))-1]; q=s>th; tp,fp,pa,ne=count(y,q);calib.append([c,fam,src,model,alpha,tp,fp,pa,ne,th,int((cal>th).sum()),len(cal)])
 assert nmat==12
 for model,ls in accum.items():
  for direction in [0,1,2]:
   ll=[v for v in ls if direction==0 or v[3]==direction];y=np.concatenate([v[0] for v in ll]);u=np.concatenate([v[2] for v in ll]);s=np.concatenate([v[1] for v in ll]);
   pooled.append([c,model,direction,len(y),int(y.sum()),*calc(y,u),*calc(y,s)])
 checks.append(dict(config=c,rows=len(r),scores=nmat,detector_rows=len(d),max_conservation=max(a,b),max_delta_error=delta,max_capacity_error=cap,sweep_violations=violations,eps005_repro_error=e5err,max_single_precision_confusion_delta=maxdiff))
cols=['AUC','AP','RecallAtFPR001','RecallAtFPR005','RecallAtFPR01']
F=pd.DataFrame(folds,columns=['Config','Family','Source','Model','Attack','Benign']+cols); F.to_csv(out/'fold_ranking_metrics.csv',index=False)
P=pd.DataFrame(pooled,columns=['Config','Model','Source','Rows','Attack']+['CalRank_'+v for v in cols]+['Raw_'+v for v in cols]);P.to_csv(out/'pooled_ranking_metrics.csv',index=False)
C=pd.DataFrame(calib,columns=['Config','Family','Source','Model','NominalFPR','TP','FP','Attack','Benign','Threshold','CalFP','CalN']);C.to_csv(out/'calibration_fold_metrics.csv',index=False)
A=[]
for direction in [0,1,2]:
 x=C if direction==0 else C[C.Source==direction];g=x.groupby(['Config','Model','NominalFPR'])[['TP','FP','Attack','Benign']].sum().reset_index();g['Source']=direction;g['Recall']=g.TP/g.Attack;g['FPR']=g.FP/g.Benign; A.append(g)
A=pd.concat(A); A.to_csv(out/'calibration_operating_points.csv',index=False)
S=pd.DataFrame(sweeps,columns=['Config','BudgetFraction','Rows','MeanGainPP','Harm','MaxBoundPP']);S.to_csv(out/'risk_sweep.csv',index=False)
O=pd.DataFrame(ops,columns=['Config','Model','TP','TN','FP','FN','Recall','FPR']);O.to_csv(out/'original_operating_points.csv',index=False)
pd.DataFrame(compare,columns=['Config','Family','Source','Model','TP_difference','FP_difference']).to_csv(out/'single_precision_check.csv',index=False)
(out/'verification.json').write_text(json.dumps(dict(archive_sha256=hashlib.sha256(p.read_bytes()).hexdigest(),checks=checks),indent=2,default=lambda x:x.item()))
print('TOP ORACLE rank',P[P.Source==0].sort_values('CalRank_RecallAtFPR01',ascending=False).head(12).to_string(index=False));print('TOP calibrated',A[(A.Source==0)&(A.FPR<=.01)].sort_values('Recall',ascending=False).head(12).to_string(index=False));print('TOP raw',P[P.Source==0].sort_values('Raw_RecallAtFPR01',ascending=False).head(6).to_string(index=False));print('checks',checks)
