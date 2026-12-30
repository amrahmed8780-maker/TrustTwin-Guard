function TrustTwin_Phase36D_ContextTransfer(root)
% Exploratory transfer to strict candidate matches, not verified flow identity.
% Source-only model fitting. All attack captures held out from target calibration.
% Full context uses cached Zeek records with known completion time (unlabeled).
% Candidate-only context is a sensitivity test; no synthetic mixed-queue replay.
if nargin<1,root=pwd;end;root=char(root);
prep=fullfile(root,'Results','TrustTwin_Phase36D_ExternalContext');
out=fullfile(root,['TrustTwin_Phase36D_ContextTransfer_' char(datetime('now','Format','yyyyMMdd_HHmmss_SSS'))]);mkdir(out);report=fullfile(out,'report');mkdir(report);diary(fullfile(report,'run_log.txt'));
try
 Rdir=fullfile(root,'TrustTwin_Fresh_Raw_Rebuild');mp=fullfile(Rdir,'report','recovery_manifest.csv');
 assert(sha(mp)=="d3f7ef8b6ad27b38800ee561a8d4544c5c270d90728568ca630812f137a20574");
 R=readtable(mp,'TextType','string');assert(height(R)==20&&sum(R.Rows)==1215890&&all(R.Status=="VERIFIED_RESTRICTED"));cal=logical(R.CalibrationRecording);D=cell(height(R),1);
 for k=1:height(R)
  f=fullfile(Rdir,'local_recovered',R.Recording(k)+".csv");assert(sha(f)==R.RecoveredSHA256(k));
  T=readSelected(f,["Dur","SrcPkts","DstPkts","LastTimeUnix"],["Proto","Label"]);x=T{:,{'Dur','SrcPkts','DstPkts'}};p=proto(T.Proto);y=T.Label=="malicious";
  assert(height(T)==R.Rows(k)&&sum(y)==R.Malicious(k)&&all(ismember(T.Label,["benign","malicious"]))&&all(isfinite(x)&x>=0,'all')&&all(isfinite(T.LastTimeUnix)&T.LastTimeUnix>0));
  D{k}=struct('x',log1p(x),'p',p,'y',y,'z',contextFeatures(T.LastTimeUnix,p));
 end
 names=["Logistic","BaggedTrees","StaticIForest","StaticHybrid","ContextTreesFull","ContextIForestFull","ContextHybridFull","ContextTreesCandidate","ContextIForestCandidate","ContextHybridCandidate"];
 models=cell(2,1);C=table();
 for s=1:2
  [x,p,y,z]=combine(D,find(R.Station==s&~cal));[xc,pc,yc,zc]=combine(D,find(R.Station==s&cal));assert(any(y)&&any(~y)&&any(yc)&&any(~yc));
  M=struct();M.mu=mean(x,1);M.sig=std(x,0,1);M.sig(M.sig<1e-8)=1;M.dict=unique(p);M.mz=mean(z,1);M.sz=std(z,0,1);M.sz(M.sz<1e-8)=1;
  X=encode(x,p,M);V=encode(xc,pc,M);XZ=[X,(z-M.mz)./M.sz];VZ=[V,(zc-M.mz)./M.sz];
  rng(20261129,'twister');M.lr=fitclinear(X,double(y),'Learner','logistic','Regularization','ridge','Lambda',1e-4,'ClassNames',[0;1],'Solver','lbfgs');
  rng(20261129,'twister');M.bag=fitcensemble(X,double(y),'Method','Bag','NumLearningCycles',50,'Learners',templateTree('MaxNumSplits',127,'MinLeafSize',20),'ClassNames',[0;1]);
  rng(20261129,'twister');M.forest=iforest(X(~y,:),'NumLearners',100,'NumObservationsPerLearner',min(256,nnz(~y)),'ContaminationFraction',0);
  rng(20261129,'twister');M.ctx=fitcensemble(XZ,double(y),'Method','Bag','NumLearningCycles',50,'Learners',templateTree('MaxNumSplits',127,'MinLeafSize',20),'ClassNames',[0;1]);
  rng(20261129,'twister');M.ctxIF=iforest(XZ(~y,:),'NumLearners',100,'NumObservationsPerLearner',min(256,nnz(~y)),'ContaminationFraction',0);
  b=score(M.bag,V);[~,a]=isanomaly(M.forest,V);a=a(:);bt=score(M.ctx,VZ);[~,at]=isanomaly(M.ctxIF,VZ);at=at(:);
  M.refTree=b(~yc);M.refIF=a(~yc);M.refCtx=bt(~yc);M.refCtxIF=at(~yc);
  H=max(rankref(bt,M.refCtx),rankref(at,M.refCtxIF));Q=[score(M.lr,V),b,a,max(rankref(b,M.refTree),rankref(a,M.refIF)),bt,at,H,bt,at,H];M.threshold=zeros(1,numel(names));
  for j=1:numel(names)
   M.threshold(j)=cutoff(Q(~yc,j),.05);q=Q(:,j)>M.threshold(j);C=[C;table(s,names(j),numel(y),nnz(y),numel(yc),M.threshold(j),mean(q(yc)),mean(q(~yc)),'VariableNames',{'SourceStation','Model','TrainRows','TrainAttack','CalRows','Threshold','CalTPR','CalFPR'})]; %#ok<AGROW>
  end
  models{s}=M;
 end
 writetable(C,fullfile(report,'source_calibration.csv'));clear D X XZ V VZ Q x xc z zc
 S=jsondecode(fileread(fullfile(prep,'summary.json')));assert(string(S.status)=="CONTEXT_PREPARATION_COMPLETE"&&S.rows==1297529&&S.benign==44184&&S.attack==1253345&&S.mixed_candidate_captures==0);
 f=fullfile(prep,'target_features.csv');assert(sha(f)==string(S.target_sha256));copyfile(fullfile(prep,'summary.json'),report);copyfile(fullfile(prep,'context_coverage.csv'),report);
 fullNames="FullZ"+string(1:6);candNames="CandidateZ"+string(1:6);
 T=readSelected(f,["PublisherRow","Label","Completion","Duration","SrcPkts","DstPkts",fullNames,candNames],["Capture","Category","AttackType","Proto"]);
 assert(height(T)==S.rows&&numel(unique(T.PublisherRow))==S.rows&&all(ismember(T.Label,[0 1]))&&nnz(T.Label==0)==S.benign&&nnz(T.Label==1)==S.attack);
 x=log1p(T{:,{'Duration','SrcPkts','DstPkts'}});zf=T{:,cellstr(fullNames)};zc=T{:,cellstr(candNames)};p=proto(T.Proto);y=T.Label==1;cap=T.Capture;category=lower(strip(T.Category));atype=lower(strip(T.AttackType));
 assert(all(isfinite(x),'all')&&all(isfinite(zf),'all')&&all(isfinite(zc),'all')&&all(isfinite(T.Completion))&&all(y==(category~="benign"))&&all(y==(atype~="benign")));
 [gc,cn]=findgroups(cap);assert(all(isfinite(gc)));bc=accumarray(gc,double(~y));ac=accumarray(gc,double(y));assert(all(bc==0|ac==0));
 ben=sort(cn(bc>0));assert(numel(ben)==8);calCaps=ben(1:2:end);calT=ismember(cap,calCaps);test=~calT;assert(all(~y(calT))&&any(~y(test))&&any(y(test)));
 role=repmat("Test",numel(cn),1);role(ismember(cn,calCaps))="BenignCalibration";writetable(table(cn,bc,ac,role,'VariableNames',{'Capture','Benign','Attack','Role'}),fullfile(report,'target_capture_split.csv'));
 [ag,ak,aa]=findgroups(category,atype);assert(all(isfinite(ag)));E=table();A=table();P=table();
 for s=1:2
  M=models{s};Q=zeros(numel(y),numel(names));
  for first=1:100000:numel(y)
   ix=first:min(first+99999,numel(y));V=encode(x(ix,:),p(ix),M);vf=[V,(zf(ix,:)-M.mz)./M.sz];vc=[V,(zc(ix,:)-M.mz)./M.sz];
   b=score(M.bag,V);[~,a]=isanomaly(M.forest,V);a=a(:);bf=score(M.ctx,vf);[~,af]=isanomaly(M.ctxIF,vf);af=af(:);bc0=score(M.ctx,vc);[~,ac0]=isanomaly(M.ctxIF,vc);ac0=ac0(:);
   Q(ix,:)=[score(M.lr,V),b,a,max(rankref(b,M.refTree),rankref(a,M.refIF)),bf,af,max(rankref(bf,M.refCtx),rankref(af,M.refCtxIF)),bc0,ac0,max(rankref(bc0,M.refCtx),rankref(ac0,M.refCtxIF))];
  end
  for j=1:numel(names)
   v=Q(:,j);[~,~,~,auc]=perfcurve(y(test),v(test),true);
   for setting=[0 1 5]
    if setting==0,th=M.threshold(j);scheme="SourceThreshold";else,th=cutoff(v(calT),setting/100);scheme="TargetBenign"+string(setting)+"pct";end
    q=v>th;tp=nnz(test&y&q);tn=nnz(test&~y&~q);fp=nnz(test&~y&q);fn=nnz(test&y&~q);
    E=[E;table(s,names(j),scheme,th,mean(q(calT)),nnz(test),tp,tn,fp,fn,tp/(tp+fn),fp/(fp+tn),tp/max(1,tp+fp),2*tp/max(1,2*tp+fp+fn),auc,'VariableNames',{'SourceStation','Model','Calibration','Threshold','TargetCalFPR','TestRows','TP','TN','FP','FN','Recall','FPR','Precision','F1','ROCAUC'})]; %#ok<AGROW>
    n=accumarray(gc,double(test),[numel(cn),1]);hit=accumarray(gc,double(test&q),[numel(cn),1]);keep=n>0;
    P=[P;table(repmat(s,nnz(keep),1),repmat(names(j),nnz(keep),1),repmat(scheme,nnz(keep),1),cn(keep),bc(keep),ac(keep),n(keep),hit(keep),hit(keep)./n(keep),'VariableNames',{'SourceStation','Model','Calibration','Capture','Benign','Attack','TestRows','PredictedAttack','PositiveRate'})]; %#ok<AGROW>
    n=accumarray(ag,double(test),[numel(ak),1]);hit=accumarray(ag,double(test&q),[numel(ak),1]);keep=n>0;
    A=[A;table(repmat(s,nnz(keep),1),repmat(names(j),nnz(keep),1),repmat(scheme,nnz(keep),1),ak(keep),aa(keep),n(keep),hit(keep),hit(keep)./n(keep),'VariableNames',{'SourceStation','Model','Calibration','Category','AttackType','TestRows','PredictedAttack','PositiveRate'})]; %#ok<AGROW>
   end
  end
 end
 assert(height(E)==60&&all(E.TP+E.TN+E.FP+E.FN==E.TestRows));writetable(E,fullfile(report,'external_context_metrics.csv'));writetable(P,fullfile(report,'per_capture_metrics.csv'));writetable(A,fullfile(report,'per_class_metrics.csv'));
 writelines(["Exploratory candidate-label transfer, not independently confirmed identities or packet-level defense.";"Source models fitted separately per station using the original source calibration recordings; not the exact held-family models of Phase34.";"Full context contains all reconstructed timed connections in each capture, including unlabeled rows; missing duration excluded. Candidate context is sensitivity only.";"Four sorted alternating benign captures reserved for optional target threshold calibration. No target attack labels used in fitting or thresholds. Remaining four benign captures and all nonempty attack captures form test.";"FPR targets apply to calibration, not guaranteed on held captures. No adjustment after test results. All target captures previously inspected.";"Pure candidate-label capture composition and unequal match coverage confound classification; not a real mixed-traffic queue replay."],fullfile(report,'notes.txt'));
 writelines("EXTERNAL_CONTEXT_TRANSFER_COMPLETE",fullfile(report,'status.txt'));
catch ME
 writelines(string(getReport(ME,'extended','hyperlinks','off')),fullfile(report,'error.txt'));writelines("ERROR",fullfile(report,'status.txt'));fprintf(2,'%s\n',ME.message);
end
diary off;d=dir(fullfile(report,'*'));d=d(~[d.isdir]);zip([out '_Report.zip'],{d.name},report);fprintf('Upload %s_Report.zip\n',out);
end
function [x,p,y,z]=combine(D,ix)
x=[];p=strings(0,1);y=false(0,1);z=[];for k=ix(:)',x=[x;D{k}.x];p=[p;D{k}.p];y=[y;D{k}.y];z=[z;D{k}.z];end
end
function t=cutoff(v,f)
v=sort(v(:),'descend');assert(~isempty(v)&&all(isfinite(v)));t=v(floor(f*numel(v))+1);
end
function T=readSelected(f,num,txt)
o=detectImportOptions(f,'VariableNamingRule','preserve'); req=[num,txt];assert(all(ismember(req,string(o.VariableNames))),'Missing required fields: %s',f);o.SelectedVariableNames=cellstr(req);o=setvartype(o,cellstr(num),'double');o=setvartype(o,cellstr(txt),'string');T=readtable(f,o);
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
function Z=contextFeatures(t,p)
% All flows of a completed one-second slot are observed before service.
[e,~,ix]=unique(floor(t));n=numel(e);cnt=accumarray(ix,1,[n 1]);[~,~,pr]=unique(p);pc=accumarray([ix,pr],1,[n,max(pr)]);prev=[0;cnt(1:end-1)];gap=[true;diff(e)~=1];prev(gap)=0;prevPC=[zeros(1,size(pc,2));pc(1:end-1,:)];prevPC(gap,:)=0;
curP=pc(sub2ind(size(pc),ix,pr));oldP=prevPC(sub2ind(size(pc),ix,pr));
Z=[log1p(cnt(ix)),log1p(prev(ix)),log1p(curP),log1p(oldP),log1p(cnt(ix))-log1p(prev(ix)),log1p(curP)-log1p(oldP)];assert(all(isfinite(Z),'all'));
end
