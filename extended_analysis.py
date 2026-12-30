"""Post-hoc descriptive analyses of existing Phase 34/38/39 reports. No model fitting."""
from pathlib import Path
import zipfile,sys,math,json
import pandas as pd,numpy as np
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
root=Path(sys.argv[1]) if len(sys.argv)>1 else Path('/mnt/data'); out=Path(__file__).resolve().parent
files={34:'TrustTwin_Phase34_ContextMultiQueue_20261212_103003_701_Report.zip',38:'TrustTwin_Phase38_BenignRelativeTransfer_20261212_215556_178_Report.zip',39:'TrustTwin_Phase39_BRDAIntegrated_20261212_220859_133_Report.zip'}
zs={k:zipfile.ZipFile(root/f) for k,f in files.items()};assert all(z.testzip() is None for z in zs.values())
def read(k,n):return pd.read_csv(zs[k].open(n))
a=read(39,'replay_per_recording.csv'); b=read(34,'replay_per_recording.csv'); e=read(38,'external_adaptation_metrics.csv'); c=read(38,'per_capture_metrics.csv'); d=read(39,'detector_metrics.csv')
P={'AdaptiveBudgetAQRG':'AB-AQRG','BinaryBidirectionalBudget':'Binary bidirectional','MultiBinaryBudget':'MQ binary','MultiNonReleasingBudget':'MQ non-releasing','ContextMultiQueueBudget':'CMQ-RA','MultiGreedyUnconstrained':'MQ unconstrained','AuditRolling64':'Audit rolling','TagScoreBinaryBudget':'Tag binary budget','NonReleasingBudgetAdapter':'Two-tag non-releasing','BudgetedAQRGEWMA':'Budgeted AQRG EWMA'}
M={'ContextTrees':'Context trees','ContextHybrid':'Context hybrid','ContextTreesTargetCal':'Context trees + cal.','ContextHybridTargetCal':'Context hybrid + cal.','RelativeTreesSourceTargetCal':'Relative trees (S)','RelativeHybridSourceTargetCal':'Relative hybrid (S)','RelativeTreesTargetCal':'Relative trees (T)','RelativeHybridTargetCal':'Relative hybrid (T)'}
sel=list(P)[:6]; cm='ContextMultiQueueBudget'; ab='AdaptiveBudgetAQRG'; keys=['HeldFamily','SourceStation','Model','Recording','CapacityFraction','Seed','AuditBudget','DelaySlots','FlipProbability'];
assert not a.duplicated(keys+['Policy']).any(); assert len(a)==61152
for t in [a,b]:
 t['Gain']=-t.DeltaPP; t['Loss']=t.DeltaPP.clip(lower=0); t['HarmObserved']=t.DeltaPP>1e-4
 assert np.nanmax(abs(100*(t.BenignServed-t.ShadowFairBenignServed)/t.BenignOffered-t.Gain))<1e-8

def stats(x):
 v=x.Gain.dropna().to_numpy(); loss=np.maximum(-v,0); n=len(v);tail=np.sort(loss)[-math.ceil(.05*n):];
 return pd.Series(dict(n=n,gain=v.mean(),median=np.median(v),p05=np.quantile(v,.05),p95=np.quantile(v,.95),harm=(loss>1e-4).mean()*100,loss_tail95=tail.mean(),max_loss=loss.max(),peak=x.PeakWorstCaseBoundPPAll.max(),attack=x.MaliciousServicePct.mean(),util=x.UtilizationPct.mean(),audit_per_slot=x.AuditSamples.sum()/x.Slots.sum(),intervention_pct=100*x.PrioritySlots.sum()/x.Slots.sum(),partial_pct=100*x.PartialSlots.sum()/x.Slots.sum()))
risk=a[a.Policy.isin(P)].groupby('Policy').apply(stats,include_groups=False).reindex(P); risk.to_csv(out/'tables/extended_risk.csv')
sens=a[a.Policy.isin(sel)].groupby(['Policy','CapacityFraction','DelaySlots','FlipProbability']).apply(stats,include_groups=False).reset_index();sens.to_csv(out/'tables/extended_sensitivity.csv',index=False)
# paired comparison with identical audit budget and inputs
wide=a[a.Policy.isin(sel)].pivot(index=keys,columns='Policy',values='Gain');assert len(wide)==4032 and not wide.isna().any().any();
contrasts=[]; fam=[]
for p in sel:
 if p==cm:continue
 diff=wide[cm]-wide[p]; f=diff.groupby(level='HeldFamily').mean();loo=[f.drop(i).mean() for i in f.index];
 contrasts.append(dict(policy=p,n=len(diff),wins=(diff>1e-4).sum(),ties=(abs(diff)<=1e-4).sum(),losses=(diff< -1e-4).sum(),mean=diff.mean(),median=diff.median(),family_equal=f.mean(),loo_min=min(loo),loo_max=max(loo)))
 for k,v in f.items():fam.append(dict(policy=p,family=k,difference=v))
contr=pd.DataFrame(contrasts).set_index('policy');contr.to_csv(out/'tables/extended_paired.csv'); fam=pd.DataFrame(fam);fam.to_csv(out/'tables/extended_family_effects.csv',index=False)
# detector family/station macro vs pooled
f=d.groupby(['Model','HeldFamily'])[['HeldAttackTP','HeldAttackRows','FP','TN']].sum();f['recall']=100*f.HeldAttackTP/f.HeldAttackRows;f['fpr']=100*f.FP/(f.FP+f.TN);f.to_csv(out/'tables/extended_held_family.csv')
for t in [e]:
 t['BalancedAccuracy']=.5*(t.Recall+1-t.FPR)
 t['YoudenJ']=t.Recall-t.FPR
 for prev in [.001,.01,.05,.1]:t[f'PPV_{prev}']=prev*t.Recall/(prev*t.Recall+(1-prev)*t.FPR)
e.to_csv(out/'tables/extended_external.csv',index=False)
mac=c.groupby(['SourceStation','Model','Calibration']).apply(lambda x:pd.Series({'macro_recall':x.loc[x.Attack>0,'PositiveRate'].mean(),'macro_fpr':x.loc[x.Benign>0,'PositiveRate'].mean(),'min_attack':x.loc[x.Attack>0,'PositiveRate'].min(),'max_benign':x.loc[x.Benign>0,'PositiveRate'].max()}),include_groups=False).reset_index();mac.to_csv(out/'tables/extended_macro.csv',index=False)
# Table generation
bs=chr(92)
def table(name,header,rows,fmt):
 with open(out/'tables'/f'{name}.tex','w') as f:
  f.write(bs+'begin{tabular}{'+fmt+'}'+bs+'toprule\n'+ ' & '.join(header)+' '+bs*2+' '+bs+'midrule\n')
  for row in rows:f.write(' & '.join(map(str,row))+' '+bs*2+'\n')
  f.write(bs+'bottomrule'+bs+'end{tabular}\n')
table('tail_risk',['Policy','Mean','Median','5th pct.','95th pct.','Harm (\\%)','Tail loss','Max loss'],[[P[k],f'{r.gain:.4f}',f'{r["median"]:.4f}',f'{r.p05:.4f}',f'{r.p95:.4f}',f'{r.harm:.2f}',f'{r.loss_tail95:.4f}',f'{r.max_loss:.4f}'] for k,r in risk.iterrows()], 'lrrrrrrr')
table('matched_effects',['Comparator','Win','Tie','Loss','Mean','Median','Family mean','LOFO range'],[[P[k],int(r.wins),int(r.ties),int(r.losses),f'{r["mean"]:.4f}',f'{r["median"]:.4f}',f'{r.family_equal:.4f}',f'[{r.loo_min:.3f}, {r.loo_max:.3f}]'] for k,r in contr.iterrows()],'lrrrrrrl')
ss=sens[sens.Policy==cm];table('cmq_sensitivity',['Capacity','Delay','Flip (\\%)','Gain (pp)','Harm (\\%)','Tail loss (pp)','Peak (\\%)'],[[f'{r.CapacityFraction:.1f}',int(r.DelaySlots),int(100*r.FlipProbability),f'{r.gain:.4f}',f'{r.harm:.2f}',f'{r.loss_tail95:.4f}',f'{r.peak:.4f}'] for _,r in ss.iterrows()],'rrrrrrr')
ex=e[(e.SourceStation==2)&(e.Calibration=='TargetBenign5pct')].merge(mac,on=['SourceStation','Model','Calibration']);print('external variants',ex.Model.tolist())
EN={'AbsoluteTrees':'Absolute trees','AbsoluteContextTrees':'Absolute context trees','RelativeTreesSource':'Relative trees (S)','RelativeIForestSource':'Relative IF (S)','RelativeHybridSource':'Relative hybrid (S)','RelativeTreesTarget':'Relative trees (T)','RelativeIForestTarget':'Relative IF (T)','RelativeHybridTarget':'Relative hybrid (T)'}
table('external_macro',['Variant','Pooled R','Capture R','Pooled FPR','Capture FPR','BA','J'],[[EN.get(r.Model,r.Model),*[f'{100*v:.2f}' for v in [r.Recall,r.macro_recall,r.FPR,r.macro_fpr,r.BalancedAccuracy,r.YoudenJ]]] for _,r in ex.iterrows()],'lrrrrrr')
figdir=out/'figures';plt.rcParams.update({'font.size':9,'axes.spines.top':False,'axes.spines.right':False,'pdf.fonttype':42,'axes.grid':True,'grid.alpha':.18});palette=['#455a64','#8c6d31','#7063a7','#007f86','#1464a0','#ba4c38']
def save(n):plt.tight_layout();plt.savefig(figdir/f'{n}.pdf',bbox_inches='tight');plt.savefig(figdir/f'{n}.png',dpi=250,bbox_inches='tight');plt.close()
plt.figure(figsize=(7.3,3.5))
for p,color in zip(sel,palette):
 v=np.sort(a.loc[a.Policy==p,'Gain']);plt.plot(v,np.arange(1,len(v)+1)/len(v),label=P[p],color=color,lw=1.6)
plt.axvline(0,color='k',ls=':',lw=1);plt.xlim(-.85,6);plt.xlabel('Benign service gain (pp)');plt.ylabel('Empirical cumulative fraction');plt.legend(ncol=2,fontsize=8,loc='lower right');save('gain_ecdf')
plt.figure(figsize=(7.3,3.5));pivot=fam.pivot(index='family',columns='policy',values='difference').reindex(columns=[p for p in sel if p!=cm]);v=pivot.to_numpy();lim=max(abs(v.min()),abs(v.max()));plt.imshow(v,cmap='RdBu',vmin=-lim,vmax=lim,aspect='auto');plt.xticks(range(v.shape[1]),[P[k] for k in pivot.columns],rotation=20,ha='right');plt.yticks(range(v.shape[0]),pivot.index);plt.colorbar(label='CMQ-RA minus comparator (pp)');
for i in range(v.shape[0]):
 for j in range(v.shape[1]):plt.text(j,i,f'{v[i,j]:.2f}',ha='center',va='center',fontsize=8,color='white' if abs(v[i,j])>.65*lim else 'black')
save('family_contrasts')
plt.figure(figsize=(7.3,3.4));xx=np.arange(len(ex));plt.bar(xx-.19,ex.Recall*100,.38,label='Pooled recall',color='#1464a0');plt.bar(xx+.19,ex.macro_recall*100,.38,label='Capture-equal recall',color='#8cb8cc');plt.xticks(xx,[EN.get(m,m) for m in ex.Model],rotation=25,ha='right');plt.ylabel('Attack recall (%)');plt.ylim(0,100);plt.legend();save('capture_weighting')
plt.figure(figsize=(6.7,3.4));pr=np.logspace(-3,-.3,160)
for m,col in [('AbsoluteContextTrees','#686868'),('RelativeHybridSource','#aa6633'),('RelativeTreesTarget','#007f86'),('RelativeHybridTarget','#1464a0')]:
 r=ex[ex.Model==m].iloc[0];plt.plot(pr*100,100*pr*r.Recall/(pr*r.Recall+(1-pr)*r.FPR),label=EN[m],color=col,lw=1.7)
plt.xscale('log');plt.xlabel('Assumed attack prevalence (%)');plt.ylabel('Implied alert precision (%)');plt.legend(fontsize=8);save('prevalence_precision')
print('RISK\n',risk.round(5).to_string());print('CONTRASTS\n',contr.round(5).to_string());print('SENS\n',ss[['CapacityFraction','DelaySlots','FlipProbability','gain','harm','loss_tail95']].round(5).to_string(index=False));print('EXTERNAL\n',ex[['Model','Recall','FPR','macro_recall','macro_fpr','BalancedAccuracy','YoudenJ','PPV_0.01','PPV_0.001']].round(5).to_string(index=False));print('family\n',f['recall'].unstack().round(2).to_string());
