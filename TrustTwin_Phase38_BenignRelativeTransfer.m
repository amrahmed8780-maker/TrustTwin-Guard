function TrustTwin_Phase38_BenignRelativeTransfer(root)
% Exploratory benign-assisted domain adaptation. Same test captures as Phase36D.
% Two benign development captures fit target reference, two disjoint captures set thresholds.
% No target attack labels in feature fitting or thresholds. Full context only.
if nargin<1,root=pwd;end;root=char(root);
prep=fullfile(root,'Results','TrustTwin_Phase36D_ExternalContext');
out=fullfile(root,['TrustTwin_Phase38_BenignRelativeTransfer_' char(datetime('now','Format','yyyyMMdd_HHmmss_SSS'))]);mkdir(out);report=fullfile(out,'report');mkdir(report);diary(fullfile(report,'run_log.txt'));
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
 S=jsondecode(fileread(fullfile(prep,'summary.json')));assert(string(S.status)=="CONTEXT_PREPARATION_COMPLETE"&&S.rows==1297529&&S.benign==44184&&S.attack==1253345&&S.mixed_candidate_captures==0);
 f=fullfile(prep,'target_features.csv');assert(sha(f)==string(S.target_sha256)&&sha(f)=="429d4fa90a56d02c049a75852cbf29179bb9255d518e00ed33a4588fd682ca0d");
 copyfile(fullfile(prep,'summary.json'),report);
 fullNames="FullZ"+string(1:6);
 T=readSelected(f,["PublisherRow","Label","Completion","Duration","SrcPkts","DstPkts",fullNames],["Capture","Category","AttackType","Proto"]);
 assert(height(T)==S.rows&&numel(unique(T.PublisherRow))==S.rows&&all(ismember(T.Label,[0 1]))&&nnz(T.Label==0)==S.benign&&nnz(T.Label==1)==S.attack);
 xt=log1p(T{:,{'Duration','SrcPkts','DstPkts'}});zt=T{:,cellstr(fullNames)};pt=proto(T.Proto);yt=T.Label==1;cap=T.Capture;category=lower(strip(T.Category));atype=lower(strip(T.AttackType));
 assert(all(isfinite(xt),'all')&&all(isfinite(zt),'all')&&all(yt==(category~="benign"))&&all(yt==(atype~="benign")));
 [gc,cn]=findgroups(cap);bc=accumarray(gc,double(~yt));ac=accumarray(gc,double(yt));assert(all(bc==0|ac==0));
 ben=sort(cn(bc>0));assert(numel(ben)==8);dev=ben(1:2:end);refCaps=dev(1:2:end);thCaps=dev(2:2:end);
 refT=ismember(cap,refCaps);thT=ismember(cap,thCaps);test=~(refT|thT);
 assert(~any(refT&thT)&&all(~yt(refT|thT))&&nnz(test)==1272869&&nnz(test&~yt)==19524);
 role=repmat("Test",numel(cn),1);role(ismember(cn,refCaps))="BenignReference";role(ismember(cn,thCaps))="BenignThreshold";
 writetable(table(cn,bc,ac,role,'VariableNames',{'Capture','Benign','Attack','Role'}),fullfile(report,'target_capture_split.csv'));
 [ag,ak,aa]=findgroups(category,atype);A=table();P=table();E=table();C=table();F=table();
 names=["AbsoluteTrees","AbsoluteContextTrees","RelativeTreesSource","RelativeTreesTarget","RelativeIForestSource","RelativeIForestTarget","RelativeHybridSource","RelativeHybridTarget"];
 U=[xt,zt];clear T xt zt
 for s=1:2
  [x,p,y,z]=combine(D,find(R.Station==s&~cal));[xc,pc,yc,zc]=combine(D,find(R.Station==s&cal));
  assert(any(y)&&any(~y)&&any(yc)&&any(~yc));
  M=struct();M.mu=mean(x,1);M.sig=std(x,0,1);M.sig(M.sig<1e-8)=1;M.dict=unique(p);M.mz=mean(z,1);M.sz=std(z,0,1);M.sz(M.sz<1e-8)=1;
  X=encode(x,p,M);V=encode(xc,pc,M);XZ=[X,(z-M.mz)./M.sz];VZ=[V,(zc-M.mz)./M.sz];
  rng(20261129,'twister');bag=fitcensemble(X,double(y),'Method','Bag','NumLearningCycles',50,'Learners',templateTree('MaxNumSplits',127,'MinLeafSize',20),'ClassNames',[0;1]);
  rng(20261129,'twister');ctx=fitcensemble(XZ,double(y),'Method','Bag','NumLearningCycles',50,'Learners',templateTree('MaxNumSplits',127,'MinLeafSize',20),'ClassNames',[0;1]);
  Z=[x,z];Zc=[xc,zc];Rs=fitRef(Z(~y,:),p(~y),M.dict);Rt=fitRef(U(refT,:),pt(refT),M.dict);
  for j=1:numel(Rs.groups)
   F=[F;table(s,Rs.groups(j),Rs.count(j),Rt.count(j),Rs.fallback(j),Rt.fallback(j),'VariableNames',{'SourceStation','Protocol','SourceBenignRows','TargetReferenceRows','SourcePooledFallback','TargetPooledFallback'})]; %#ok<AGROW>
  end
  XR=relative(Z,p,Rs,M.dict);VR=relative(Zc,pc,Rs,M.dict);
  rng(20261129,'twister');rbag=fitcensemble(XR,double(y),'Method','Bag','NumLearningCycles',50,'Learners',templateTree('MaxNumSplits',127,'MinLeafSize',20),'ClassNames',[0;1]);
  rng(20261129,'twister');rif=iforest(XR(~y,:),'NumLearners',100,'NumObservationsPerLearner',min(256,nnz(~y)),'ContaminationFraction',0);
  b=score(rbag,VR);[~,a]=isanomaly(rif,VR);a=a(:);rB=b(~yc);rA=a(~yc);H=max(rankref(b,rB),rankref(a,rA));
  Vcal=[score(bag,V),score(ctx,VZ),b,b,a,a,H,H];threshold=zeros(1,numel(names));
  for j=1:numel(names)
   threshold(j)=cutoff(Vcal(~yc,j),.05);q=Vcal(:,j)>threshold(j);
   C=[C;table(s,names(j),threshold(j),mean(q(yc)),mean(q(~yc)),'VariableNames',{'SourceStation','Model','Threshold','CalTPR','CalFPR'})]; %#ok<AGROW>
  end
  Q=zeros(numel(yt),numel(names));
  for first=1:100000:numel(yt)
   ix=first:min(first+99999,numel(yt));v=encode(U(ix,1:3),pt(ix),M);vz=[v,(U(ix,4:9)-M.mz)./M.sz];
   vs=relative(U(ix,:),pt(ix),Rs,M.dict);vt=relative(U(ix,:),pt(ix),Rt,M.dict);
   bs=score(rbag,vs);bt=score(rbag,vt);[~,as]=isanomaly(rif,vs);[~,at]=isanomaly(rif,vt);as=as(:);at=at(:);
   Q(ix,:)=[score(bag,v),score(ctx,vz),bs,bt,as,at,max(rankref(bs,rB),rankref(as,rA)),max(rankref(bt,rB),rankref(at,rA))];
  end
  assert(all(isfinite(Q),'all'));
  for j=1:numel(names)
   v=Q(:,j);[~,~,~,auc]=perfcurve(yt(test),v(test),true);
   for setting=[0 1 5]
    if setting==0,th=threshold(j);scheme="SourceThreshold";else,th=cutoff(v(thT),setting/100);scheme="TargetBenign"+string(setting)+"pct";end
    q=v>th;tp=nnz(test&yt&q);tn=nnz(test&~yt&~q);fp=nnz(test&~yt&q);fn=nnz(test&yt&~q);
    E=[E;table(s,names(j),scheme,th,mean(q(thT)),nnz(test),tp,tn,fp,fn,tp/(tp+fn),fp/(fp+tn),tp/max(1,tp+fp),2*tp/max(1,2*tp+fp+fn),auc,'VariableNames',{'SourceStation','Model','Calibration','Threshold','TargetCalFPR','TestRows','TP','TN','FP','FN','Recall','FPR','Precision','F1','ROCAUC'})]; %#ok<AGROW>
    n=accumarray(gc,double(test),[numel(cn),1]);hit=accumarray(gc,double(test&q),[numel(cn),1]);keep=n>0;
    P=[P;table(repmat(s,nnz(keep),1),repmat(names(j),nnz(keep),1),repmat(scheme,nnz(keep),1),cn(keep),bc(keep),ac(keep),n(keep),hit(keep),hit(keep)./n(keep),'VariableNames',{'SourceStation','Model','Calibration','Capture','Benign','Attack','TestRows','PredictedAttack','PositiveRate'})]; %#ok<AGROW>
    n=accumarray(ag,double(test),[numel(ak),1]);hit=accumarray(ag,double(test&q),[numel(ak),1]);keep=n>0;
    A=[A;table(repmat(s,nnz(keep),1),repmat(names(j),nnz(keep),1),repmat(scheme,nnz(keep),1),ak(keep),aa(keep),n(keep),hit(keep),hit(keep)./n(keep),'VariableNames',{'SourceStation','Model','Calibration','Category','AttackType','TestRows','PredictedAttack','PositiveRate'})]; %#ok<AGROW>
   end
  end
 end
 assert(height(E)==48&&all(E.TP+E.TN+E.FP+E.FN==E.TestRows));
 writetable(E,fullfile(report,'external_adaptation_metrics.csv'));writetable(P,fullfile(report,'per_capture_metrics.csv'));writetable(A,fullfile(report,'per_class_metrics.csv'));writetable(C,fullfile(report,'source_calibration.csv'));writetable(F,fullfile(report,'reference_support.csv'));
 writelines(["Exploratory benign-assisted domain adaptation on previously inspected candidate-label data.";"Same test captures as Phase36D. Two of the four development benign captures fit the target reference; the other two calibrate thresholds. No target attack labels used for model fitting or thresholds.";"Robust relative features: per-protocol median and 10/90 percentile range, pooled fallback below 100 samples, fixed minimum scale 0.1 in log-feature units; clipped to [-20,20]." ;"Source-reference and target-reference variants share identical trained models. SourceThreshold for a target-reference variant is still benign-assisted adaptation, not zero shot.";"Full context only. Test FPR not guaranteed by calibration; no real mixed-traffic replay."],fullfile(report,'notes.txt'));
 writelines("BENIGN_RELATIVE_TRANSFER_COMPLETE",fullfile(report,'status.txt'));
catch ME
 writelines(string(getReport(ME,'extended','hyperlinks','off')),fullfile(report,'error.txt'));writelines("ERROR",fullfile(report,'status.txt'));fprintf(2,'%s\n',ME.message);
end
diary off;d=dir(fullfile(report,'*'));d=d(~[d.isdir]);zip([out '_Report.zip'],{d.name},report);fprintf('Upload %s_Report.zip\n',out);
end
function R=fitRef(U,p,dict)
assert(size(U,1)==numel(p)&&size(U,1)>0&&all(isfinite(U),'all'));
R.groups=[dict(:);"<unseen_protocol>"];n=numel(R.groups);R.count=zeros(n,1);R.fallback=false(n,1);R.center=zeros(n,size(U,2));R.scale=R.center;
q=prctile(U,[10 50 90],1);g0=q(2,:);s0=max(q(3,:)-q(1,:),0.1);
[ok,i]=ismember(p,dict);i(~ok)=n;
for j=1:n
 k=i==j;R.count(j)=nnz(k);
 if nnz(k)<100,R.center(j,:)=g0;R.scale(j,:)=s0;R.fallback(j)=true;
 else,q=prctile(U(k,:),[10 50 90],1);R.center(j,:)=q(2,:);R.scale(j,:)=max(q(3,:)-q(1,:),0.1);end
end
end
function X=relative(U,p,R,dict)
[ok,i]=ismember(p,dict);i(~ok)=numel(dict)+1;B=false(size(U,1),numel(dict)+1);B(sub2ind(size(B),(1:size(B,1))',i))=true;
Z=(U-R.center(i,:))./R.scale(i,:);X=[min(20,max(-20,Z)),double(B)];assert(all(isfinite(X),'all'));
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
