function TrustTwin_Phase35_ExternalTransfer(root)
% Exploratory external transfer of STATIC detector ablation, NOT Phase34 temporal model.
% No target fitting, threshold selection or fabricated temporal replay.
if nargin<1, root=pwd; end
root=char(root); recovery=fullfile(root,'TrustTwin_Fresh_Raw_Rebuild');
out=fullfile(root,['TrustTwin_Phase35_ExternalTransfer_' char(datetime('now','Format','yyyyMMdd_HHmmss_SSS'))]);
mkdir(out); report=fullfile(out,'report'); mkdir(report); local=fullfile(out,'local_models'); mkdir(local);
diary(fullfile(report,'run_log.txt'));
try
 mp=fullfile(recovery,'report','recovery_manifest.csv');
 assert(sha(mp)=="d3f7ef8b6ad27b38800ee561a8d4544c5c270d90728568ca630812f137a20574",'Unexpected recovery manifest');
 R=readtable(mp,'TextType','string'); assert(height(R)==20&&sum(R.Rows)==1215890&&all(R.Status=="VERIFIED_RESTRICTED"));
 D=cell(height(R),1); cal=logical(R.CalibrationRecording); F=table();
 for k=1:height(R)
  f=fullfile(recovery,'local_recovered',R.Recording(k)+".csv"); assert(sha(f)==R.RecoveredSHA256(k),'Recovered file changed');
  T=readSelected(f,["Dur","SrcPkts","DstPkts"],["Proto","Label"]);
  x=T{:,{'Dur','SrcPkts','DstPkts'}}; y=T.Label=="malicious";
  assert(height(T)==R.Rows(k)&&all(ismember(T.Label,["benign","malicious"]))&&sum(y)==R.Malicious(k)&&all(isfinite(x)&x>=0,'all'));
  D{k}=struct('x',log1p(x),'p',proto(T.Proto),'y',y);
  F=[F;table(R.Recording(k),R.Station(k),cal(k),height(T),sum(y),R.RecoveredSHA256(k),'VariableNames',{'Recording','Station','Calibration','Rows','AttackRows','SHA256'})]; %#ok<AGROW>
 end
 writetable(F,fullfile(report,'source_manifest.csv'));
 models=cell(2,1); C=table(); names=["Logistic","BaggedTrees","StaticIForest","StaticHybrid"];
 for s=1:2
  [x,p,y]=combine(D,find(R.Station==s&~cal)); [xc,pc,yc]=combine(D,find(R.Station==s&cal));
  assert(any(y)&&any(~y)&&any(yc)&&any(~yc));
  M=struct(); M.med=median(x,1); M.mu=mean(x,1); M.sig=std(x,0,1); M.sig(M.sig<1e-8)=1; M.dict=unique(p); M.lo=prctile(x,.1,1); M.hi=prctile(x,99.9,1);
  X=encode(x,p,M); V=encode(xc,pc,M);
  rng(20261129,'twister'); M.lr=fitclinear(X,double(y),'Learner','logistic','Regularization','ridge','Lambda',1e-4,'ClassNames',[0;1],'Solver','lbfgs');
  rng(20261129,'twister'); M.bag=fitcensemble(X,double(y),'Method','Bag','NumLearningCycles',50,'Learners',templateTree('MaxNumSplits',127,'MinLeafSize',20),'ClassNames',[0;1]);
  rng(20261129,'twister'); M.forest=iforest(X(~y,:),'NumLearners',100,'NumObservationsPerLearner',min(256,nnz(~y)),'ContaminationFraction',0);
  b=score(M.bag,V); [~,a]=isanomaly(M.forest,V); a=a(:); M.refTree=b(~yc); M.refIF=a(~yc);
  Q=[score(M.lr,V),b,a,max(rankref(b,M.refTree),rankref(a,M.refIF))]; M.threshold=zeros(1,4);
  for j=1:4
   neg=sort(Q(~yc,j),'descend'); M.threshold(j)=neg(floor(.05*numel(neg))+1); q=Q(:,j)>M.threshold(j);
   C=[C;table(s,names(j),numel(y),nnz(y),numel(yc),M.threshold(j),mean(q(yc)),mean(q(~yc)),'VariableNames',{'SourceStation','Model','TrainRows','TrainAttack','CalRows','Threshold','CalTPR','CalFPR'})]; %#ok<AGROW>
  end
  save(fullfile(local,sprintf('BS%d_static_models.mat',s)),'M','-v7.3'); models{s}=M;
 end
 writetable(C,fullfile(report,'source_calibration.csv')); clear D X V x xc Q M
 % Only now read external feature and label rows.
 E=table(); A=table(); U=table(); I=table();
 for dataset=["NetsLab","NSD"]
  if dataset=="NetsLab"
   f=onefile(fullfile(root,'Datasets','NetsLab-5GORAN-IDD'),'Network_Dataset.csv');
   T=readSelected(f,["duration","src_pkts","dst_pkts","traffic_type"],["proto","attack_type","attack_category"]);
   x=T{:,{'duration','src_pkts','dst_pkts'}}; p=proto(T.proto); a=lower(strip(T.attack_type)); c=lower(strip(T.attack_category)); y=T.traffic_type==1;
   assert(all(ismember(T.traffic_type,[0 1]))&&all(~ismissing(a)&~ismissing(c))&&all(y==(a~="benign"))&&all(y==(c~="benign"))&&height(T)==1723817&&nnz(~y)==170865);
   known=true(size(y));
  else
   f=onefile(fullfile(root,'5G-NSD'),'Dataset.csv'); assert(sha(f)=="f1469875abe803861126853a5a1709e616acf3503929c86d2edcddd416d8a55c",'Unexpected NSD CSV');
   T=readSelected(f,["Flow Duration","Tot Fwd Pkts","Tot Bwd Pkts"],["Protocol","Attack Class","Attack Subclass"]);
   x=[T.('Flow Duration')*1e-6,T.('Tot Fwd Pkts'),T.('Tot Bwd Pkts')]; p=proto(T.Protocol); c=lower(strip(T.('Attack Class'))); a=lower(strip(T.('Attack Subclass'))); y=c~="normal"; known=c~="unknown";
   allowed=["normal","application layer","botnet","ddos","dos","fingerprinting attack","injection","mitm","port scanning","sqli","tcp exhaution attack","unknown","web attack"];
   assert(all(ismember(c,allowed))&&all(~ismissing(a)&strlength(a)>0)&&all(y==(a~="normal"))&&height(T)==3957580&&nnz(~y)==136848&&nnz(~known)==105770);
  end
  clear T; bad=~isfinite(x)|x<0; x(bad)=NaN; x=log1p(x); n=numel(y); h=sha(f);
  I=[I;table(dataset,n,nnz(~y),nnz(y),nnz(~known),nnz(bad(:,1)),nnz(bad(:,2)),nnz(bad(:,3)),h,'VariableNames',{'Dataset','Rows','Benign','Attack','UnknownClass','BadDuration','BadForwardPackets','BadReversePackets','SHA256'})]; %#ok<AGROW>
  [g,gc,ga]=findgroups(c,a); assert(all(isfinite(g))); ng=numel(gc); counts=accumarray(g,1,[ng 1]); attacks=accumarray(g,double(y),[ng 1]);
  for s=1:2
   M=models{s}; Z=x; for j=1:3,Z(bad(:,j),j)=M.med(j);end
   outside=any(Z<M.lo|Z>M.hi,2); unknownProto=~ismember(p,M.dict); Q=zeros(n,4);
   for first=1:100000:n
    ix=first:min(first+99999,n); V=encode(Z(ix,:),p(ix),M); b=score(M.bag,V); [~,v]=isanomaly(M.forest,V); v=v(:);
    Q(ix,:)=[score(M.lr,V),b,v,max(rankref(b,M.refTree),rankref(v,M.refIF))];
   end
   U=[U;table(dataset,s,n,nnz(any(bad,2)),nnz(unknownProto),nnz(outside),nnz(any(bad,2)|unknownProto|outside),'VariableNames',{'Dataset','SourceStation','Rows','MissingNumeric','UnknownProtocol','OutsideMarginalSupport','AnyFlag'})]; %#ok<AGROW>
   for j=1:4
    q=Q(:,j)>M.threshold(j); scopes="All";if dataset=="NSD",scopes=["All","ExcludeUnknown"];end
    for scope=scopes
     take=true(n,1);if scope=="ExcludeUnknown",take=known;end
     yy=y(take); qq=q(take); v=Q(take,j); tp=nnz(yy&qq);tn=nnz(~yy&~qq);fp=nnz(~yy&qq);fn=nnz(yy&~qq);
     [~,~,~,auc]=perfcurve(yy,v,true); recall=tp/(tp+fn); fpr=fp/(fp+tn); precision=tp/max(tp+fp,1); f1=2*tp/max(2*tp+fp+fn,1);
     E=[E;table(dataset,s,names(j),scope,nnz(take),tp,tn,fp,fn,recall,fpr,precision,f1,(recall+1-fpr)/2,auc,'VariableNames',{'Dataset','SourceStation','Model','Scope','Rows','TP','TN','FP','FN','Recall','FPR','Precision','F1','BalancedAccuracy','ROCAUC'})]; %#ok<AGROW>
    end
    hits=accumarray(g,double(q),[ng 1]); A=[A;table(repmat(dataset,ng,1),repmat(s,ng,1),repmat(names(j),ng,1),gc,ga,counts,attacks,hits,hits./counts,'VariableNames',{'Dataset','SourceStation','Model','Class','Subclass','Rows','AttackRows','PredictedAttack','PositiveRate'})]; %#ok<AGROW>
   end
  end
  writetable(E,fullfile(report,'external_metrics.csv')); writetable(A,fullfile(report,'per_class_metrics.csv')); writetable(U,fullfile(report,'support_diagnostic.csv')); writetable(I,fullfile(report,'target_manifest.csv')); clear x Z Q p c a y g known bad
 end
 % Inventory potential timestamp-bearing captures (metadata only, no flow identities).
 paths=[string(fullfile(root,'Datasets','NetsLab-5GORAN-IDD')),string(fullfile(root,'Datasets','RRC-Signalling-Storm'))]; H=table();
 for base=paths
  dd=dir(fullfile(base,'**','*'));dd=dd(~[dd.isdir]);
  for k=1:numel(dd)
   [~,~,ext]=fileparts(dd(k).name);ext=lower(string(ext)); if ~ismember(ext,[".csv",".pcap",".pcapng",".log",".db",".sqlite",".gz",".zip"]),continue;end
   f=string(fullfile(dd(k).folder,dd(k).name)); fields="";if ext==".csv",try,o=detectImportOptions(f,'VariableNamingRule','preserve');names0=string(o.VariableNames); fields=strjoin(names0(contains(lower(names0),["timestamp","epoch","starttime","lasttime","window_start","ts_"])),"; ");catch,fields="HEADER_READ_FAILED";end,end
   H=[H;table(erase(f,string(root)+filesep),ext,double(dd(k).bytes),fields,'VariableNames',{'RelativeFile','Extension','Bytes','CandidateTimeFields'})]; %#ok<AGROW>
  end
 end
 writetable(H,fullfile(report,'temporal_source_inventory.csv'));
 f=onefile(fullfile(root,'Datasets','RRC-Signalling-Storm'),'Network Data (Packet-Based).csv'); T=readSelected(f,"ts_epoch","label");
 t=T.ts_epoch; lab=lower(strip(T.label));assert(all(isfinite(t)&t>=946684800&t<4102444800)&&all(ismember(lab,["benign","handover","reboot"])));assert(height(T)==891890);
 K=table(); for w=[1 10 60]
  [e,~,ix]=unique(floor(t/w)); b=accumarray(ix,double(lab=="benign")); z=accumarray(ix,double(lab~="benign")); mixed=b>0&z>0;
  K=[K;table(w,numel(e),nnz(mixed),sum(b(mixed)),sum(z(mixed)),sum(b),sum(z),nnz(diff(e)~=1)+1,'VariableNames',{'WindowSec','OccupiedBins','MixedScenarioBins','BenignLabelPacketsInMixedBins','OtherLabelPacketsInMixedBins','BenignLabelPackets','OtherLabelPackets','ContiguousRuns'})]; %#ok<AGROW>
 end
 writetable(K,fullfile(report,'rrc_scenario_overlap.csv'));
 writelines(["Static common-feature ablation only; not frozen Phase34 ContextHybrid, not an end-to-end CMQ-RA evaluation.";"Source training/calibration per station; no held-family exclusion in this external diagnostic; all target rows retained, bad numeric values imputed from source medians.";"NetsLab candidate units as Phase7; NSD duration scaled by 1e-6 as Phase19B. Exporter equivalence not established.";"NSD primary all non-normal including unknown; sensitivity excludes unknown.";"External datasets were previously inspected; no claim of untouched confirmatory test.";"RRC overlap uses scenario labels, not verified per-packet malicious ground truth or verified capture/session identity. No queue replay.";"No target training, tuning, synthetic arrivals, raw addresses or prediction arrays exported."],fullfile(report,'notes.txt'));
 writelines("EXTERNAL_STATIC_TRANSFER_AND_TEMPORAL_AUDIT_COMPLETE",fullfile(report,'status.txt'));
catch ME
 writelines(string(getReport(ME,'extended','hyperlinks','off')),fullfile(report,'error.txt'));writelines("ERROR",fullfile(report,'status.txt'));fprintf(2,'%s\n',ME.message);
end
diary off; d=dir(fullfile(report,'*'));d=d(~[d.isdir]);zip([out '_Report.zip'],{d.name},report);fprintf('Upload %s_Report.zip\n',out);
end
function T=readSelected(f,num,txt)
o=detectImportOptions(f,'VariableNamingRule','preserve'); req=[num,txt];assert(all(ismember(req,string(o.VariableNames))),'Missing required fields: %s',f);o.SelectedVariableNames=cellstr(req);o=setvartype(o,cellstr(num),'double');o=setvartype(o,cellstr(txt),'string');T=readtable(f,o);
end
function f=onefile(base,name)
d=dir(fullfile(base,'**',name));assert(numel(d)==1,'Expected one %s under %s, got %d',name,base,numel(d));f=fullfile(d.folder,d.name);
end
function [x,p,y]=combine(D,ix)
x=[];p=strings(0,1);y=false(0,1);for k=ix(:)',x=[x;D{k}.x];p=[p;D{k}.p];y=[y;D{k}.y];end
end
function p=proto(p)
p=lower(strip(string(p)));p(ismissing(p)|strlength(p)==0)="<missing>";p(p=="6")="tcp";p(p=="17")="udp";p(p=="1")="icmp";p(p=="58")="icmpv6";
end
function V=encode(x,p,M)
V=(x-M.mu)./M.sig;[ok,i]=ismember(p,M.dict);i(~ok)=numel(M.dict)+1;B=false(size(x,1),numel(M.dict)+1);B(sub2ind(size(B),(1:size(B,1))',i))=true;V=[V double(B)];assert(all(isfinite(V),'all'));
end
function s=score(model,X)
[~,q]=predict(model,X);s=q(:,model.ClassNames==1);assert(all(isfinite(s)));
end
function r=rankref(x,ref)
[u,~,ix]=unique(ref(:));n=accumarray(ix,1);v=(cumsum(n)-.5*n)/sum(n);x=x(:);if numel(u)==1,r=.5*ones(size(x));r(x<u)=0;r(x>u)=1;else,r=interp1(u,v,x,'linear');r(x<u(1))=0;r(x>u(end))=1;end;assert(all(isfinite(r)));r=min(1,max(0,r));
end
function h=sha(f)
assert(isfile(f),'Missing %s',f);assert(ispc,'Windows certutil required');[status,msg]=system(['certutil -hashfile "' char(f) '" SHA256']);assert(status==0,'Hash failed');lines=strip(splitlines(string(msg)));cand=lines(~cellfun(@isempty,regexp(cellstr(lines),'^[0-9A-Fa-f]{64}$','once')));assert(numel(cand)==1,'Cannot parse SHA256');h=lower(cand);
end
