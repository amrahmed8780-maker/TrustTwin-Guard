"""Generate manuscript tables and figures from reported experiment archives. No model fitting."""
import pathlib, zipfile, hashlib, json, sys
import numpy as np, pandas as pd
import matplotlib
matplotlib.use('Agg')
import matplotlib.pyplot as plt
root=pathlib.Path(sys.argv[1] if len(sys.argv)>1 else '/mnt/data')
out=pathlib.Path(__file__).resolve().parent
(out/'figures').mkdir(exist_ok=True); (out/'tables').mkdir(exist_ok=True)
files={34:'TrustTwin_Phase34_ContextMultiQueue_20261212_103003_701_Report.zip',35:'TrustTwin_Phase35_ExternalTransfer_20261212_125009_220_Report.zip',36:'TrustTwin_Phase36C_ZeekReconstruction_20261212_165238_017236_Report.zip',361:'TrustTwin_Phase36D_ContextTransfer_20261212_172636_379_Report.zip',38:'TrustTwin_Phase38_BenignRelativeTransfer_20261212_215556_178_Report.zip',39:'TrustTwin_Phase39_BRDAIntegrated_20261212_220859_133_Report.zip'}
z={k:zipfile.ZipFile(root/v) for k,v in files.items()}; assert all(a.testzip() is None for a in z.values())
def rd(k,n):return pd.read_csv(z[k].open(n))
a=rd(39,'replay_per_recording.csv'); b=rd(34,'replay_per_recording.csv'); d=rd(39,'detector_metrics.csv'); d34=rd(34,'detector_metrics.csv'); e=rd(38,'external_adaptation_metrics.csv'); s=rd(38,'per_capture_metrics.csv'); f=rd(38,'per_class_metrics.csv');
keys=['HeldFamily','SourceStation','Model','Recording','CapacityFraction','Policy','Seed','AuditBudget','DelaySlots','FlipProbability']; assert len(a)==61152 and len(b)==38220 and not a.duplicated(keys).any(); paired=a[a.Model.isin(['ContextTrees','ContextHybrid'])].sort_values(keys).reset_index(drop=True); old=b[b.Model.isin(['ContextTrees','ContextHybrid'])].sort_values(keys).reset_index(drop=True); pd.testing.assert_frame_equal(paired,old,check_exact=True); assert len(paired)==15288
for t in [a,b]:
 for cl in ['Benign','Attack']:
  assert (t[cl+'Offered']-t[cl+'Served']-t[cl+'Dropped']-t[cl+'Terminal']).abs().max()<2e-8
 for n in ['BenignServicePct','DeltaPP']:
  x=100*(t.BenignServed if n=='BenignServicePct' else t.ShadowFairBenignServed-t.BenignServed)/t.BenignOffered.replace(0,np.nan)
  assert np.nanmax(np.abs(x-t[n]))<1e-8
assert ((a.loc[a.Policy=='ContextMultiQueueBudget','PeakWorstCaseBoundPPAll'])<=.5000000001).all()
for c,expr in [('Recall',e.TP/(e.TP+e.FN)),('FPR',e.FP/(e.FP+e.TN)),('F1',2*e.TP/(2*e.TP+e.FP+e.FN))]: assert np.max(np.abs(e[c]-expr))<1e-12
print('validation OK')
models={'ContextTrees':'Context trees','ContextHybrid':'Context hybrid','ContextTreesTargetCal':'Context trees + cal.','ContextHybridTargetCal':'Context hybrid + cal.','RelativeTreesSourceTargetCal':'Relative trees (S)','RelativeTreesTargetCal':'Relative trees (T)','RelativeHybridSourceTargetCal':'Relative hybrid (S)','RelativeHybridTargetCal':'Relative hybrid (T)','Logistic':'Logistic','BaggedTrees':'Bagged trees','ContextIForest':'Context IF','AbsoluteTrees':'Absolute trees','AbsoluteContextTrees':'Absolute context trees','RelativeTreesSource':'Relative trees (S)','RelativeTreesTarget':'BRDA trees (T)','RelativeIForestSource':'Relative IF (S)','RelativeIForestTarget':'Relative IF (T)','RelativeHybridSource':'Relative hybrid (S)','RelativeHybridTarget':'BRDA hybrid (T)'}
pol={'Fair':'Proportional (Fair)','AlwaysPriority':'Always priority','HistoricalGate':'Historical gate','AuditRolling64':'Audit rolling','AQRGRolling64':'AQRG rolling','AQRGEWMA':'AQRG EWMA','BudgetedAQRGEWMA':'Budgeted AQRG EWMA','AuditTagShareRolling64':'Audit tag share','TagScorePriority':'Tag score priority','TagScoreBinaryBudget':'Tag score binary budget','AdaptiveBudgetAQRG':'AB-AQRG','ScoreProportionalAdapter':'Score proportional','NonReleasingBudgetAdapter':'Two-tag non-releasing','BinaryBidirectionalBudget':'Binary bidirectional','MultiGreedyUnconstrained':'Multi-greedy unconstrained','MultiBinaryBudget':'Multi-queue binary','MultiNonReleasingBudget':'Multi-queue non-releasing','ContextMultiQueueBudget':'CMQ-RA'}
order=list(pol)
def savefig(name):
 plt.tight_layout();plt.savefig(out/'figures'/f'{name}.pdf',bbox_inches='tight');plt.savefig(out/'figures'/f'{name}.png',dpi=220,bbox_inches='tight');plt.close()
plt.rcParams.update({'font.size':9,'axes.spines.top':False,'axes.spines.right':False,'pdf.fonttype':42,'axes.grid':True,'grid.alpha':.2})
def detector_stats(df):
 t=df.groupby('Model')[['TP','TN','FP','FN','HeldAttackRows','HeldAttackTP']].sum();t['Recall']=100*t.HeldAttackTP/t.HeldAttackRows;t['FPR']=100*t.FP/(t.FP+t.TN);return t
D=detector_stats(d); D34=detector_stats(d34)
def agg(df):
 t=df.assign(Gain=-df.DeltaPP,ObservedHarm=df.DeltaPP>1e-4).groupby('Policy').agg(n=('Policy','size'),gain=('Gain','mean'),harm=('ObservedHarm','sum'),worst=('DeltaPP','max'),bound=('PeakWorstCaseBoundPPAll','max'),attack=('MaliciousServicePct','mean'));return t
P=agg(a);P34=agg(b); print(P.to_string())
# Tables, deterministic order
with open(out/'tables'/'policies.tex','w') as h:
 h.write('\\begin{tabular}{lrrrrrr}\\toprule\nPolicy & Rows & Gain (pp) & Harm & Max harm (pp) & Peak envelope (\\%) & Attack served (\\%) \\\\ \\midrule\n')
 for k in order:
  r=P.loc[k];h.write(f'{pol[k]} & {int(r.n):,} & {r.gain:.4f} & {int(r.harm):,} & {max(0,r.worst):.4f} & {r.bound:.4f} & {r.attack:.2f} '+r'\\'+'\n')
 h.write('\\bottomrule\\end{tabular}\n')
with open(out/'tables'/'held_detectors.tex','w') as h:
 h.write('\\begin{tabular}{lrrr}\\toprule\nDetector & Recall (\\%) & FPR (\\%) & CMQ gain (pp) \\\\ \\midrule\n')
 for k in D.index:
  r=D.loc[k];g=-a[(a.Model==k)&(a.Policy=='ContextMultiQueueBudget')].DeltaPP.mean();h.write(f'{models[k]} & {r.Recall:.2f} & {r.FPR:.2f} & {g:.4f} '+r'\\'+'\n')
 h.write('\\bottomrule\\end{tabular}\n')
with open(out/'tables'/'external.tex','w') as h:
 h.write('\\begin{tabular}{lrrr}\\toprule\nDetector & Recall (\\%) & FPR (\\%) & AUROC \\\\ \\midrule\n')
 for _,r in e[(e.SourceStation==2)&(e.Calibration=='TargetBenign5pct')].iterrows():h.write(f'{models[r.Model]} & {100*r.Recall:.2f} & {100*r.FPR:.2f} & {r.ROCAUC:.4f} '+r'\\'+'\n')
 h.write('\\bottomrule\\end{tabular}\n')
# Figures 1..8 data-derived.
sel=['AdaptiveBudgetAQRG','BinaryBidirectionalBudget','MultiBinaryBudget','MultiNonReleasingBudget','ContextMultiQueueBudget','MultiGreedyUnconstrained']; y=np.arange(len(sel)); fig,ax=plt.subplots(figsize=(7,3.0)); ax.barh(y-.17,P34.loc[sel,'gain'],.32,label='Phase 34',color='#90a4ae');ax.barh(y+.17,P.loc[sel,'gain'],.32,label='Phase 39',color='#176b87');ax.set_yticks(y,[pol[k] for k in sel]);ax.invert_yaxis();ax.set_xlabel('Mean benign-service gain vs proportional (pp)');ax.legend(loc='lower right');savefig('policy_gain')
fig,ax=plt.subplots(figsize=(6.8,3.4));x=P.loc[sel,'harm']/P.loc[sel,'n']*100;ax.scatter(x,P.loc[sel,'gain'],s=55,c=['#617a91','#617a91','#617a91','#617a91','#087c75','#d97706']);
offsets=[(5,-12),(5,4),(6,-13),(7,4),(5,15),(5,4)]
for k,offset in zip(sel,offsets):ax.annotate(pol[k],(x[k],P.loc[k,'gain']),xytext=offset,textcoords='offset points',fontsize=8)
ax.set_xlim(-1,34);ax.set_xlabel('Observed harm frequency (%)');ax.set_ylabel('Mean gain (pp)');savefig('tradeoff')
fig,ax=plt.subplots(figsize=(7,3.7)); y=np.arange(len(D));ax.barh(y-.17,D.Recall,.33,label='Held-family recall',color='#176b87');ax.barh(y+.17,D.FPR,.33,label='Benign FPR',color='#d97706');ax.set_yticks(y,[models[k] for k in D.index]);ax.invert_yaxis();ax.set_xlabel('Percent');ax.legend();savefig('held_detection')
q=e[(e.SourceStation==2)&(e.Calibration=='TargetBenign5pct')].set_index('Model');fig,ax=plt.subplots(figsize=(7,3.7));y=np.arange(len(q));ax.barh(y-.17,q.Recall*100,.33,label='Recall',color='#176b87');ax.barh(y+.17,q.FPR*100,.33,label='FPR',color='#d97706');ax.set_yticks(y,[models[k] for k in q.index]);ax.invert_yaxis();ax.set_xlabel('Percent');ax.legend();savefig('external_detection')
q=f[(f.SourceStation==2)&(f.Model=='RelativeHybridTarget')&(f.Calibration=='TargetBenign5pct')&(f.Category!='benign')].sort_values('PositiveRate');fig,ax=plt.subplots(figsize=(6.5,4.2));ax.barh(np.arange(len(q)),100*q.PositiveRate,color='#176b87');ax.set_yticks(np.arange(len(q)),q.AttackType.str.replace('_',' '),fontsize=7.5);ax.set_xlabel('Recall (%)');savefig('external_family')
selm=['RelativeHybridSourceTargetCal','RelativeHybridTargetCal'];q=d.groupby(['Model','SourceStation'])[['HeldAttackTP','HeldAttackRows','FP','TN']].sum();fig,ax=plt.subplots(figsize=(6.5,2.9)); lbl=[]; r=[];p=[]
for m in selm:
 for st in [1,2]:
  v=q.loc[(m,st)];lbl.append(models[m]+f', BS{st} to BS{3-st}');r.append(100*v.HeldAttackTP/v.HeldAttackRows);p.append(100*v.FP/(v.FP+v.TN))
y=np.arange(len(lbl));ax.barh(y-.17,r,.33,label='Recall',color='#176b87');ax.barh(y+.17,p,.33,label='FPR',color='#d97706');ax.set_yticks(y,lbl);ax.invert_yaxis();ax.set_xlabel('Percent');ax.legend();savefig('direction_shift')
q=a[a.Policy=='ContextMultiQueueBudget'].pivot_table(index='Model',columns=['CapacityFraction','FlipProbability'],values='DeltaPP',aggfunc=lambda x:-x.mean());fig,ax=plt.subplots(figsize=(7,3.6));im=ax.imshow(q.values,aspect='auto',cmap='YlGnBu');ax.set_yticks(np.arange(len(q)),[models[k] for k in q.index]);ax.set_xticks(np.arange(len(q.columns)),[f'{int(c*100)}% / {int(n*100)}%' for c,n in q.columns],rotation=30,ha='right');ax.set_xlabel('Capacity fraction / audit flip rate');
for i in range(q.shape[0]):
 for j in range(q.shape[1]):ax.text(j,i,f'{q.iloc[i,j]:.2f}',ha='center',va='center',fontsize=7,color='white' if q.iloc[i,j]>q.values.max()*.68 else 'black')
fig.colorbar(im,ax=ax,label='Mean gain (pp)');savefig('sensitivity')
# coverage figure
fig,ax=plt.subplots(figsize=(5.5,2.5));x=[170865,1552952];m=[44184,1253345];y=np.arange(2);ax.barh(y,[100,100],color='#d5dce0');ax.barh(y,100*np.array(m)/x,color='#176b87');ax.set_yticks(y,['Benign','Malicious']);ax.set_xlim(0,100);ax.set_xlabel('Publisher-table coverage (%)');
for i in range(2):ax.text(100*m[i]/x[i]+1,i,f'{100*m[i]/x[i]:.1f}%',va='center');savefig if False else None
savefig('alignment_coverage')
# Pipeline-specific audit sensitivity, same model, same policy, same budgets.
q=a[(a.Policy=='ContextMultiQueueBudget') & a.Model.isin(['ContextHybrid','RelativeTreesSourceTargetCal','RelativeHybridSourceTargetCal','RelativeHybridTargetCal'])].groupby(['Model','FlipProbability']).DeltaPP.mean().unstack();fig,ax=plt.subplots(figsize=(6.3,2.9));
for m,r in q.iterrows():ax.plot(100*q.columns,-r,marker='o',label=models[m]);ax.set_xlabel('Audit label-flip probability (%)');ax.set_ylabel('Mean gain (pp)')
ax.legend(fontsize=8,loc='best');savefig('audit_noise')
# statistical comparisons from verified package, preserve exact report.
boot=pd.read_csv(root/'Phase39_Verification'/'paired_family_bootstrap.csv'); labels=['Target hybrid vs context hybrid','Target hybrid vs source relative hybrid','Target hybrid vs target-cal. context','CMQ vs AB-AQRG (target hybrid)','Source relative hybrid vs context','Source relative trees vs context','CMQ vs AB-AQRG (source trees)'];fig,ax=plt.subplots(figsize=(7.1,3.2));y=np.arange(len(boot));ax.errorbar(boot.mean_difference_pp,y,xerr=[boot.mean_difference_pp-boot.ci_low,boot.ci_high-boot.mean_difference_pp],fmt='o',color='#176b87',capsize=3);ax.axvline(0,color='gray',ls='--');ax.set_yticks(y,labels);ax.invert_yaxis();ax.set_xlabel('Family-level paired gain difference (pp), exploratory 95% CI');savefig('paired_intervals')
# Evidence hashes and metrics for traceability
summary={'archives':{v:hashlib.sha256((root/v).read_bytes()).hexdigest() for v in files.values()},'phase39_rows':len(a),'phase34_rows':len(b),'exact_control_rows':len(paired),'max_reported_bound_residual':float(a.MaxBoundResidual.max()),'cmq_peak_budget_pct':float(P.loc['ContextMultiQueueBudget','bound'])};(out/'verification.json').write_text(json.dumps(summary,indent=2));P.to_csv(out/'tables'/'all_policy_results.csv');D.to_csv(out/'tables'/'held_detector_results.csv');e.to_csv(out/'tables'/'all_external_results.csv',index=False)
