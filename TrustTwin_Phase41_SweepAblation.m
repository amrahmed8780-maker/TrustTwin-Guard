function TrustTwin_Phase41_SweepAblation(recoveryDir,originalMapFile,dropFeatures,tag,epsList)
% Phase 41: Phase 40 R2 with (i) optional removal of rich fields, (ii) CMQ-RA epsilon sweep,
% (iii) per-flow score export. Generated from Phase 40 R2 by make_phase41.py; not run before release.
% Phase 40 R2: direct in-memory mapping, or explicit CSV parsing, with R1 provenance checks. Not run in MATLAB.
% Identical to Phase 39 except that each recovered flow is joined, by RowIndex, to the
% original 5G-NIDD per-recording CSV and RICH flow features are appended to Dur/SrcPkts/DstPkts.
% originalMapFile is optional: table or CSV with Recording,OriginalFile.
% If omitted, the map is built from the verified manifest and Datasets/5G-NIDD under pwd.
% The join is verified: Dur, SrcPkts and DstPkts must agree row by row, and labels must agree.
% Held attack LABEL family, opposite station, complete recordings excluded.
% Exploratory BRDA integration on previously inspected dataset. Same Phase34 held-family folds and 18 policies.
% Target benign reference from reserved Goldeneye, target threshold from reserved UDPScan; no held test data.
% Fixed nominal 5% benign calibration cutoff, strict >; actual held-test FPR is not guaranteed.
if nargin<1
 recoveryDir=uigetdir(pwd,'Select original Phase30A R4 R1 run folder');if isequal(recoveryDir,0),return;end
end
if nargin<2,originalMapFile=[];end
if nargin<3||isempty(dropFeatures),dropFeatures=strings(1,0);end;dropFeatures=string(dropFeatures(:))';
if nargin<4||isempty(tag),tag="full";end;tag=string(tag);
if nargin<5||isempty(epsList),epsList=[.001 .0025 .005 .01 .02 .05];end
EPSW=epsList(:)';assert(all(EPSW>0&EPSW<1));
RICH=["TotPkts","SrcBytes","DstBytes","TotBytes","sMeanPktSz","dMeanPktSz","Load","SrcLoad","DstLoad","Rate","SrcRate","DstRate","Loss","SrcLoss","DstLoss","pLoss","SrcGap","DstGap","SrcWin","DstWin","TcpRtt","SynAck","AckDat","sTtl","dTtl"];
out=fullfile(pwd,"TrustTwin_Phase41_"+tag+"_"+string(datetime('now','Format','yyyyMMdd_HHmmss_SSS')));mkdir(out);mkdir(fullfile(out,'scores'));
assert(all(ismember(dropFeatures,RICH)),'Unknown feature in dropFeatures');
diary(fullfile(out,'run_log.txt'));guard=onCleanup(@()diary('off')); %#ok<NASGU>
try
 selftest();multiSelftest();
 mp=fullfile(recoveryDir,'report','recovery_manifest.csv');
 assert(fileHash(mp)=="d3f7ef8b6ad27b38800ee561a8d4544c5c270d90728568ca630812f137a20574");
 assert(strip(string(fileread(fullfile(recoveryDir,'report','status.txt'))))=="RECOVERY_AND_BIN_AUDIT_COMPLETE");
 R=readtable(mp,'TextType','string','Delimiter',',','ReadVariableNames',true,'VariableNamingRule','preserve');assert(height(R)==20&&sum(R.Rows)==1215890&&all(R.Status=="VERIFIED_RESTRICTED"));
 % Build the mapping in memory; no reliance on MATLAB's delimiter inference.
 if isempty(originalMapFile)
  root=fullfile(pwd,'Datasets','5G-NIDD');assert(isfolder(root),'Dataset folder missing: %s',root);
  OriginalFile=strings(height(R),1);
  for k=1:height(R)
   folder="BS"+string(R.Station(k))+"_each_attack_csv";
   filename=R.Recording(k)+".csv";
   f=fullfile(root,folder,filename);
   if ~isfile(f)
    d=dir(fullfile(root,'**',folder,filename));
    assert(numel(d)==1,'Cannot uniquely locate %s under %s',filename,root);
    f=fullfile(d(1).folder,d(1).name);
   end
   OriginalFile(k)=string(f);
  end
  OM=table(R.Recording,OriginalFile,'VariableNames',{'Recording','OriginalFile'});
 elseif istable(originalMapFile)
  OM=originalMapFile;
 else
  assert(isfile(originalMapFile),'Mapping CSV not found: %s',string(originalMapFile));
  OM=readtable(originalMapFile,'FileType','text','Delimiter',',','ReadVariableNames',true,'VariableNamingRule','preserve','TextType','string');
 end
 assert(all(ismember(["Recording","OriginalFile"],string(OM.Properties.VariableNames))), ...
  'Mapping must contain Recording and OriginalFile. Found: %s',strjoin(string(OM.Properties.VariableNames),', '));
 OM=OM(:,{'Recording','OriginalFile'});OM.Recording=strip(string(OM.Recording));OM.OriginalFile=strip(string(OM.OriginalFile));
 assert(height(OM)==height(R)&&~any(ismissing(OM.Recording))&&~any(ismissing(OM.OriginalFile))&&numel(unique(OM.Recording))==height(R)&&all(ismember(R.Recording,OM.Recording)), ...
  'Mapping must contain exactly one row for each of the 20 manifest recordings');
 assert(all(isfile(OM.OriginalFile)),'One or more original CSV paths do not exist');
 fprintf('Validated in-memory mapping for %d original CSV files.\n',height(OM));
 cal=logical(R.CalibrationRecording);stem=regexprep(R.Recording,'[12]$','');D=cell(height(R),1);families=strings(0,1);calFamilies=families;
 req=["RowIndex","LastTimeUnix","Dur","SrcPkts","DstPkts","Proto","Label","Attack Type"];
 for k=1:height(R)
  f=fullfile(recoveryDir,'local_recovered',R.Recording(k)+".csv");assert(fileHash(f)==R.RecoveredSHA256(k));
  o=detectImportOptions(f,'VariableNamingRule','preserve');assert(all(ismember(req,string(o.VariableNames))));o.SelectedVariableNames=cellstr(req);o=setvartype(o,cellstr(req(1:5)),'double');o=setvartype(o,cellstr(req(6:8)),'string');T=readtable(f,o);
  y=T.Label=="malicious";at=lower(strip(T.('Attack Type')));x=T{:,{'Dur','SrcPkts','DstPkts'}};
  of=OM.OriginalFile(OM.Recording==R.Recording(k));assert(isscalar(of)&&isfile(of),'Missing original CSV for %s',R.Recording(k));
  assert(fileHash(of)==R.CSVSHA256(k),'Original CSV SHA256 mismatch for %s',R.Recording(k));
  oo=detectImportOptions(of,'VariableNamingRule','preserve');vars=string(oo.VariableNames);have=setdiff(intersect(RICH,vars,'stable'),dropFeatures,'stable');
  normalized=lower(strip(regexprep(vars,'\s+',' ')));labname=vars(normalized=="label");atname=vars(normalized=="attack type");
  assert(isscalar(labname)&&isscalar(atname),'Missing or ambiguous label headers for %s',R.Recording(k));
  if k==1,RICHUSED=have;assert(~isempty(RICHUSED),'No rich features available');writelines(RICHUSED,fullfile(out,'rich_features_used.txt'));writelines(["dropped:",dropFeatures,"epsilon:",string(EPSW)],fullfile(out,'phase41_config.txt'));else,assert(isequal(have,RICHUSED),'Rich feature set differs across files');end
  numericNames=["Dur","SrcPkts","DstPkts",RICHUSED];
  oo.SelectedVariableNames=cellstr([numericNames,labname,atname]);oo=setvartype(oo,cellstr(numericNames),'double');oo=setvartype(oo,cellstr([labname,atname]),'string');O=readtable(of,oo);
  assert(height(O)==height(T)&&isequal(T.RowIndex,(1:height(T))'),'Original row count or RowIndex mismatch for %s',R.Recording(k));
  O=O(T.RowIndex,:);
  assert(max(abs(O.Dur-T.Dur))<=1e-6*max(1,max(T.Dur))&&isequal(O.SrcPkts,T.SrcPkts)&&isequal(O.DstPkts,T.DstPkts),'RowIndex join failed for %s',R.Recording(k));
  originalLabel=lower(strip(O.(labname)));originalAttack=lower(strip(O.(atname)));fixRows=originalLabel=="udpflood";
  assert(nnz(fixRows)==R.LabelCorrections(k),'Unexpected correction count for %s',R.Recording(k));
  if any(fixRows),assert(R.Recording(k)=="UDPFlood2"&&all(originalAttack(fixRows)=="udpflood"),'Undocumented label correction');originalLabel(fixRows)="malicious";end
  assert(all(originalLabel==lower(strip(T.Label)))&&all(originalAttack==at),'Label or attack type mismatch after join for %s',R.Recording(k));
  fprintf('Verified original CSV: %s (%d documented label corrections)\n',R.Recording(k),nnz(fixRows));
  xr=O{:,cellstr(RICHUSED)};xr(~isfinite(xr))=0;assert(height(T)==R.Rows(k)&&isequal(T.RowIndex,(1:height(T))')&&all(ismember(T.Label,["benign","malicious"]))&&all(y==(at~="benign"))&&sum(y)==R.Malicious(k)&&all(isfinite(x)&x>=0,'all')&&all(isfinite(T.LastTimeUnix)&T.LastTimeUnix>0));
  p=lower(strip(T.Proto));p(ismissing(p)|strlength(p)==0)="<missing>";p(p=="6")="tcp";p(p=="17")="udp";p(p=="1")="icmp";p(p=="58")="icmpv6";
  D{k}=struct('X',[log1p(x),sign(xr).*log1p(abs(xr))],'Z',contextFeatures(T.LastTimeUnix,p),'P',p,'Y',y,'A',at,'T',T.LastTimeUnix);families=union(families,unique(at(y)));if cal(k),calFamilies=union(calFamilies,unique(at(y)));end
 end
 eligible=setdiff(families,calFamilies);assert(~isempty(eligible));writetable(table(families,ismember(families,eligible),'VariableNames',{'AttackLabelFamily','EligibleOutsideCalibration'}),fullfile(out,'family_inventory.csv'));
 F=table();M=table();E=table();U=table();GC=table();BR=table();rows=cell(0,1);seed=20261129;profiles=[32 1 0;32 1 .05;32 1 .15;32 10 0;32 10 .05;32 10 .15];fracs=[.5 .8];names=["Fair","AlwaysPriority","HistoricalGate","AuditRolling64","AQRGRolling64","AQRGEWMA","BudgetedAQRGEWMA","AuditTagShareRolling64","TagScorePriority","TagScoreBinaryBudget","AdaptiveBudgetAQRG","ScoreProportionalAdapter","NonReleasingBudgetAdapter","BinaryBidirectionalBudget","MultiGreedyUnconstrained","MultiBinaryBudget","MultiNonReleasingBudget","ContextMultiQueueBudget"];
 % Derive folds from LABEL families rather than recording filename aliases.
 for family=eligible'
  hit=false(height(R),1);for k=1:height(R),hit(k)=any(D{k}.A==family);end
  held=ismember(stem,unique(stem(hit)));assert(~any(held&cal));
  for src=1:2
   tr=find(R.Station==src&~cal&~held);ca=find(R.Station==src&cal);te=find(R.Station==3-src&held);
   assert(~isempty(tr)&&~isempty(ca)&&~isempty(te));[x,p,y,a,zz]=combine(D,tr);[xc,pc,yc,ac,zc]=combine(D,ca);assert(~any(a==family)&&~any(ac==family)&&any(y)&&any(~y)&&any(yc)&&any(~yc));
   tarRef=find(R.Station==3-src&cal&stem=="Goldeneye");
   tarCal=find(R.Station==3-src&cal&stem=="UDPScan");
   assert(isscalar(tarRef)&&isscalar(tarCal)&&~any(ismember([tarRef;tarCal],te))&&~any(held([tarRef;tarCal])));
   [xr,pr,yr,ar,zr]=combine(D,tarRef);[xt,pt,yt,at,zt]=combine(D,tarCal);
   assert(any(~yr)&&any(~yt)&&~any(ar==family)&&~any(at==family));
   for k=1:height(R)
    role="Unused";if ismember(k,tr),role="Train";elseif ismember(k,ca),role="Calibration";elseif ismember(k,te),role="Test";elseif k==tarRef,role="TargetBenignReference";elseif k==tarCal,role="TargetBenignThreshold";end
    F=[F;table(family,src,R.Recording(k),R.Station(k),role,R.Rows(k),sum(D{k}.A==family),'VariableNames',{'HeldFamily','SourceStation','Recording','Station','Role','Rows','HeldFamilyRows'})]; %#ok<AGROW>
   end
   mu=mean(x,1);sig=std(x,0,1);sig(sig<1e-8)=1;dict=unique(p);X=encode(x,p,mu,sig,dict);C=encode(xc,pc,mu,sig,dict);
   mz=mean(zz,1);sz=std(zz,0,1);sz(sz<1e-8)=1;XZ=[X (zz-mz)./sz];CZ=[C (zc-mz)./sz];
   rng(seed,'twister');tic;ctx=fitcensemble(XZ,double(y),'Method','Bag','NumLearningCycles',50,'Learners',templateTree('MaxNumSplits',127,'MinLeafSize',20),'ClassNames',[0;1]);timeCtx=toc;
   rng(seed,'twister');tic;benign=XZ(~y,:);forest=iforest(benign,'NumLearners',100,'NumObservationsPerLearner',min(256,size(benign,1)),'ContaminationFraction',0);timeIF=toc;
   cTree=score(ctx,CZ);[~,cIF]=isanomaly(forest,CZ);cIF=cIF(:);refTree=cTree(~yc);refIF=cIF(~yc);
   % Reference is fitted on known benign rows only. Whole-record context includes other completed flows.
   Rs=fitRef([x(~y,:),zz(~y,:)],p(~y),dict);
   Rt=fitRef([xr(~yr,:),zr(~yr,:)],pr(~yr),dict);
   for jj=1:numel(Rs.groups)
    BR=[BR;table(family,src,Rs.groups(jj),Rs.count(jj),Rt.count(jj),Rs.fallback(jj),Rt.fallback(jj),'VariableNames',{'HeldFamily','SourceStation','Protocol','SourceBenignRows','TargetReferenceRows','SourcePooledFallback','TargetPooledFallback'})]; %#ok<AGROW>
   end
   XR=relative([x,zz],p,Rs,dict);CR=relative([xc,zc],pc,Rs,dict);
   rng(seed,'twister');tic;rbag=fitcensemble(XR,double(y),'Method','Bag','NumLearningCycles',50,'Learners',templateTree('MaxNumSplits',127,'MinLeafSize',20),'ClassNames',[0;1]);timeRB=toc;
   rng(seed,'twister');tic;rif=iforest(XR(~y,:),'NumLearners',100,'NumObservationsPerLearner',min(256,nnz(~y)),'ContaminationFraction',0);timeRI=toc;
   cb=score(rbag,CR);[~,ci]=isanomaly(rif,CR);ci=ci(:);rB=cb(~yc);rI=ci(~yc);
   Ucal=[xt(~yt,:),zt(~yt,:)];pcal=pt(~yt);
   nf=size(x,2);Vabs=[encode(Ucal(:,1:nf),pcal,mu,sig,dict),(Ucal(:,nf+1:nf+6)-mz)./sz];
   vs=relative(Ucal,pcal,Rs,dict);vt=relative(Ucal,pcal,Rt,dict);
   tAbs=score(ctx,Vabs);[~,iAbs]=isanomaly(forest,Vabs);
   tSrc=score(rbag,vs);[~,iSrc]=isanomaly(rif,vs);
   tTar=score(rbag,vt);[~,iTar]=isanomaly(rif,vt);
   SC=struct();SC.family=family;SC.source=src;SC.recordings=R.Recording(te);SC.y=cell(numel(te),1);SC.attack=SC.y;SC.score=struct();SC.theta=struct();SC.edges=struct();SC.calBenign=struct();
   for ii=1:numel(te),SC.y{ii}=D{te(ii)}.Y;SC.attack{ii}=D{te(ii)}.A;end
   for method=["ContextTrees","ContextHybrid","ContextTreesTargetCal","ContextHybridTargetCal","RelativeTreesSourceTargetCal","RelativeTreesTargetCal","RelativeHybridSourceTargetCal","RelativeHybridTargetCal"]
    switch method
     case {"ContextTrees","ContextTreesTargetCal"},sc=cTree;tc=tAbs;seconds=timeCtx;
     case {"ContextHybrid","ContextHybridTargetCal"},sc=max(rankref(cTree,refTree),rankref(cIF,refIF));tc=max(rankref(tAbs,refTree),rankref(iAbs(:),refIF));seconds=timeCtx+timeIF;
     case "RelativeTreesSourceTargetCal",sc=cb;tc=tSrc;seconds=timeRB;
     case "RelativeTreesTargetCal",sc=cb;tc=tTar;seconds=timeRB;
     case "RelativeHybridSourceTargetCal",sc=max(rankref(cb,rB),rankref(ci,rI));tc=max(rankref(tSrc,rB),rankref(iSrc(:),rI));seconds=timeRB+timeRI;
     otherwise,sc=max(rankref(cb,rB),rankref(ci,rI));tc=max(rankref(tTar,rB),rankref(iTar(:),rI));seconds=timeRB+timeRI;
    end
    sourceOnly=ismember(method,["ContextTrees","ContextHybrid"]);
    edgeRef=tc(:);if sourceOnly,edgeRef=sc(~yc);end
    neg=sort(edgeRef,'descend');theta=neg(floor(.05*numel(neg))+1);cp=sc>theta;hr=mean(cp(yc));hf=mean(cp(~yc));
    % Quantile edges use the same benign calibration partition as the threshold.
    edges=unique([reshape(quantile(edgeRef,[.25 .50 .75 .90 .99]),1,[]) theta]);edges=edges(:)';G=numel(edges)+1;split=find(edges==theta,1);calGroup=1+sum(sc(:)>edges,2);
    nc=accumarray(calGroup,1,[G 1]);bc=accumarray(calGroup,double(~yc),[G 1]);prior=((bc+1)./(nc+2))';
    for g=1:G
     lo=-inf;hi=inf;if g>1,lo=edges(g-1);end;if g<=numel(edges),hi=edges(g);end
     GC=[GC;table(family,src,method,g,g>split,lo,hi,nc(g),bc(g),prior(g),'VariableNames',{'HeldFamily','SourceStation','Model','Group','PredictedMalicious','LowerExclusive','UpperInclusive','CalRows','CalBenign','PriorBenignShare'})]; %#ok<AGROW>
    end
    mf=char(method);SC.theta.(mf)=theta;SC.edges.(mf)=edges;SC.calBenign.(mf)=single(edgeRef);SC.score.(mf)=cell(numel(te),1);
    targetCalFPR=mean(tc>theta);M=[M;table(family,src,method,numel(y),sum(y),numel(yc),theta,hr,hf,seconds,targetCalFPR,'VariableNames',{'HeldFamily','SourceStation','Model','TrainRows','TrainAttack','CalRows','Threshold','CalTPR','CalFPR','TrainSeconds','TargetCalFPR'})]; %#ok<AGROW>
    for k=te'
     d=D{k};Xd=encode(d.X,d.P,mu,sig,dict);Xdz=[Xd (d.Z-mz)./sz];
     switch method
      case {"ContextTrees","ContextTreesTargetCal"},ss=score(ctx,Xdz);
      case {"ContextHybrid","ContextHybridTargetCal"},[~,si]=isanomaly(forest,Xdz);ss=max(rankref(score(ctx,Xdz),refTree),rankref(si(:),refIF));
      otherwise
       RR=Rs;if ismember(method,["RelativeTreesTargetCal","RelativeHybridTargetCal"]),RR=Rt;end
       rv=relative([d.X,d.Z],d.P,RR,dict);ss=score(rbag,rv);
       if startsWith(method,"RelativeHybrid"),[~,si]=isanomaly(rif,rv);ss=max(rankref(ss,rB),rankref(si(:),rI));end
     end
     ss=ss(:);assert(all(isfinite(ss)));SC.score.(mf){find(te==k,1)}=single(ss);q=ss>theta;z=d.A==family;group=1+sum(ss>edges,2);assert(isequal(q,group>split));
     E=[E;table(family,src,method,R.Recording(k),numel(q),sum(d.Y&q),sum(~d.Y&~q),sum(~d.Y&q),sum(d.Y&~q),sum(z),sum(z&q),'VariableNames',{'HeldFamily','SourceStation','Model','Recording','Rows','TP','TN','FP','FN','HeldAttackRows','HeldAttackTP'})]; %#ok<AGROW>
     [epoch,~,ix]=unique(floor(d.T));A=accumarray([ix,1+double(d.Y)+2*double(q)],1,[numel(epoch),4]);reset=[true;diff(epoch)~=1];assert(sum(A,'all')==numel(q));
     AG=accumarray([ix,2*group-1+double(d.Y)],1,[numel(epoch),2*G]);assert(isequal(A,[sum(AG(:,1:2:2*split),2),sum(AG(:,2:2:2*split),2),sum(AG(:,2*split+1:2:end),2),sum(AG(:,2*split+2:2:end),2)]));
     [keep,Rst,~,B,pred,~]=causalInputs(sum(A,2),reset);
     U=[U;table(family,src,method,R.Recording(k),height(A),nnz(keep),sum(A,'all'),sum(A(keep,:),'all'),'VariableNames',{'HeldFamily','SourceStation','Model','Recording','AllSlots','EvaluatedSlots','AllFlows','EvaluatedFlows'})]; %#ok<AGROW>
     if ~any(keep),continue;end
     A=A(keep,:);AG=AG(keep,:);B=B(keep);pred=pred(keep);b=sum(A(:,[1 3]),2);a=sum(A(:,[2 4]),2);present=[a>0 b>0];r=zeros(size(a));f=zeros(size(b));r(a>0)=A(a>0,4)./a(a>0);f(b>0)=A(b>0,3)./b(b>0);
     for fraction=fracs
      c=fraction*pred;v0=replay(A,Rst,c,B,[],[],0,r,f,present);v1=replay(A,Rst,c,B,[],[],3,r,f,present);vh=v0;if hr>hf,vh=v1;end
      for policy=1:3
       vv=v0;if policy==2,vv=v1;elseif policy==3,vv=vh;end
       rows{end+1}=result(family,src,method,R.Recording(k),fraction,names(policy),0,[0 0 0],vv,v0); %#ok<AGROW>
      end
      for j=1:size(profiles,1)
       prof=profiles(j,:);
       for sd=33101:33103
        rng(sd+1000*j+100000*k,'twister');[K,N,cost,KG,NG]=sampleMultiAudits(AG,split,prof(1),prof(3));I=delayedBounds(K,N,Rst,prof(2),1,.05);J=delayedBounds(K,N,Rst,prof(2),2,.05);
        % Direct tag enrichment comparator, not a reproduced published defense.
        Ktag=[N(:,2)-K(:,2),K(:,2)];Ntag=[sum(N,2)-sum(K,2),sum(K,2)];assert(all(Ktag>=0&Ktag<=Ntag,'all'));
        L=delayedBounds(Ktag,Ntag,Rst,prof(2),1,.05);
        scoreTag=delayedTagScore(Ktag,Ntag,Rst,prof(2));
        vv={replay(A,Rst,c,B,I,cost,1,r,f,present),replay(A,Rst,c,B,I,cost,2,r,f,present),replay(A,Rst,c,B,J,cost,2,r,f,present),replay(A,Rst,c,B,J,cost,4,r,f,present),replay(A,Rst,c,B,L,cost,5,r,f,present),replay(A,Rst,c,B,scoreTag,cost,6,r,f,present),replay(A,Rst,c,B,scoreTag,cost,7,r,f,present),replay(A,Rst,c,B,scoreTag,cost,8,r,f,present),replay(A,Rst,c,B,scoreTag,cost,9,r,f,present),replay(A,Rst,c,B,scoreTag,cost,10,r,f,present)};
        P=groupEstimates(KG,NG,Rst,prof(2),prior);
        % Same noisy audit draws, aggregated to binary tags for all comparators.
        KB=[sum(KG(:,1:split),2),sum(KG(:,split+1:end),2)];NB=[sum(NG(:,1:split),2),sum(NG(:,split+1:end),2)];
        priorB=[(sum(bc(1:split))+1)/(sum(nc(1:split))+2),(sum(bc(split+1:end))+1)/(sum(nc(split+1:end))+2)];PB=groupEstimates(KB,NB,Rst,prof(2),priorB);
        vv=[vv,{replayMulti(A,Rst,c,B,PB,cost,1),replayMulti(AG,Rst,c,B,P,cost,0),replayMulti(AG,Rst,c,B,P,cost,2),replayMulti(AG,Rst,c,B,P,cost,3),replayMulti(AG,Rst,c,B,P,cost,1)}];
        for m=1:15,rows{end+1}=result(family,src,method,R.Recording(k),fraction,names(m+3),sd,prof,vv{m},v0);end %#ok<AGROW>
        for ee=EPSW,ve=replayMulti(AG,Rst,c,B,P,cost,1,ee);rows{end+1}=result(family,src,method,R.Recording(k),fraction,"CMQ_eps"+sprintf('%.4f',ee),sd,prof,ve,v0);end %#ok<AGROW>
       end
      end
     end
    end
    save(fullfile(out,'scores',sprintf('%s_BS%d.mat',family,src)),'SC','-v7');
    fprintf('Completed family %s source BS%d %s\n',family,src,method);
    writetable(F,fullfile(out,'fold_manifest.csv'));writetable(M,fullfile(out,'models.csv'));writetable(E,fullfile(out,'detector_metrics.csv'));writetable(U,fullfile(out,'evaluation_support.csv'));writetable(GC,fullfile(out,'group_calibration.csv'));writetable(BR,fullfile(out,'reference_support.csv'));
   end
  end
 end
 T=vertcat(rows{:});assert(height(T)==61152+4032*numel(EPSW),'Unexpected replay record count');assert(height(M)==96&&height(E)==112,'Unexpected fold/model count');assert(height(unique(T(:,{'HeldFamily','SourceStation','Model','Recording','CapacityFraction','Policy','Seed','AuditBudget','DelaySlots','FlipProbability'})))==height(T));
 assert(all(abs(T.BenignOffered-T.BenignServed-T.BenignDropped-T.BenignTerminal)<=1e-8*max(1,T.BenignOffered)));assert(all(abs(T.AttackOffered-T.AttackServed-T.AttackDropped-T.AttackTerminal)<=1e-8*max(1,T.AttackOffered)));isBudget=ismember(T.Policy,["BudgetedAQRGEWMA","TagScoreBinaryBudget","AdaptiveBudgetAQRG","NonReleasingBudgetAdapter","BinaryBidirectionalBudget","MultiBinaryBudget","MultiNonReleasingBudget","ContextMultiQueueBudget"]);assert(all(T.PeakWorstCaseBoundPPAll(isBudget)<=.5+1e-8));
 writetable(T,fullfile(out,'replay_per_recording.csv'));
 keys={'HeldFamily','Model','CapacityFraction','Policy','AuditBudget','DelaySlots','FlipProbability'};[g,G]=findgroups(T(:,keys));G.N=splitapply(@numel,T.DeltaPP,g);G.MeanImprovementPP=splitapply(@(v)-mean(v,'omitnan'),T.DeltaPP,g);G.ValidBenign=splitapply(@(v)sum(isfinite(v)),T.DeltaPP,g);G.HarmCount=splitapply(@sum,double(T.Harm),g);G.MeanMaliciousServicePct=splitapply(@(v)mean(v,'omitnan'),T.MaliciousServicePct,g);G.PartialSlots=splitapply(@sum,T.PartialSlots,g);G.MaxPrefixBoundPPAll=splitapply(@max,T.PeakWorstCaseBoundPPAll,g);G.WorstHarmPP=splitapply(@(v)max(v,[],'omitnan'),T.DeltaPP,g);G.MeanAuditSamples=splitapply(@mean,T.AuditSamples,g);G.SumAlpha=splitapply(@sum,T.SumAlpha,g);G.PrioritySlots=splitapply(@sum,T.PrioritySlots,g);G.BudgetRejectedSlots=splitapply(@sum,T.BudgetRejectedSlots,g);writetable(G,fullfile(out,'summary.csv'));
 writelines(["Phase 41 ("+tag+"): Phase 40 R2 design with dropped fields ["+strjoin(dropFeatures,",")+"], CMQ-RA epsilon sweep ["+strjoin(string(EPSW),",")+"] (policies CMQ_eps*) and per-flow score export (scores/*.mat). Phase 40: Phase 39 design rerun with rich original 5G-NIDD flow features joined by RowIndex (see rich_features_used.txt). Exploratory BRDA integration on previously inspected 5G-NIDD; not independent confirmation or external defensive validation.";"Same held-label-family opposite-station folds, 18 policies, seeds and capacity model as Phase34. ContextTrees and ContextHybrid are source-only regression controls. Other six variants use target benign threshold at nominal 5% FPR. Two relative pairs isolate source vs target reference with the identical trained models.";"Reserved opposite-station Goldeneye benign rows fit target reference; reserved UDPScan benign rows fit threshold and score-bin edges. Test recordings disjoint from both; held family absent from all training/calibration/reference recordings. These are labelled benign subsets of mixed recordings, not clean benign captures. Context includes other flows in the completed slot.";"Group benign priors are from labelled source calibration only, evaluated in source reference representation even for target adaptation; target threshold and quantile edges may change those priors. HistoricalGate uses source calibration TPR/FPR at the chosen cutoff. Neither target attack labels nor test labels enter the model or decisions except the explicitly simulated audit and offline metrics.";"Relative features: protocol-specific median and 10/90 percentile range, pooled fallback below 100 rows, fixed 0.1 scale floor and clip [-20,20]. Same rank fusion and seed as Phase38. Target threshold FPR is nominal only, not a guaranteed held-test FPR.";"Same audit profiles and shared draws within detector and configuration as Phase34. Across models shared seeds but draw compositions differ. Risk bound conditional on matched work-conserving proportional-drop queue model; no live or early-flow claim. Pure-class recordings retained; undefined percentages NaN.";"MATLAB "+string(version)],fullfile(out,'notes.txt'));
 writelines("PHASE41_SWEEP_ABLATION_COMPLETE",fullfile(out,'status.txt'));

catch ME
 writelines(string(getReport(ME,'extended','hyperlinks','off')),fullfile(out,'error.txt'));writelines("ERROR",fullfile(out,'status.txt'));fprintf(2,'%s\n',ME.message);
end
diary off;dd=dir(fullfile(out,'*'));dd=dd(~[dd.isdir]);archive=out+"_Report.zip";names={dd.name};if isfolder(fullfile(out,'scores')),names=[names,{'scores'}];end;zip(archive,names,out);fprintf('Upload report: %s\n',archive);
end
function [x,p,y,a,z]=combine(D,ix)
x=[];p=strings(0,1);y=false(0,1);a=strings(0,1);z=[];for k=ix(:)',v=D{k};x=[x;v.X];p=[p;v.P];y=[y;v.Y];a=[a;v.A];z=[z;v.Z];end
end
function X=encode(x,p,mu,sig,dict)
X=(x-mu)./sig;Z=false(size(X,1),numel(dict)+1);[tf,i]=ismember(p,dict);i(~tf)=numel(dict)+1;Z(sub2ind(size(Z),(1:size(Z,1))',i))=true;X=[X double(Z)];assert(all(isfinite(X),'all'));
end
function s=score(model,x)
[~,S]=predict(model,x);s=S(:,model.ClassNames==1);assert(all(isfinite(s))&&numel(s)==size(x,1));
end
function T=result(fam,src,model,rec,frac,policy,sd,prof,v,v0)
T=table(fam,src,model,rec,frac,policy,sd,prof(1),prof(2),prof(3),'VariableNames',{'HeldFamily','SourceStation','Model','Recording','CapacityFraction','Policy','Seed','AuditBudget','DelaySlots','FlipProbability'});
T=[T array2table(v,'VariableNames',{'Slots','BenignOffered','AttackOffered','ReservationSum','BenignServed','AttackServed','BenignDropped','AttackDropped','BenignTerminal','AttackTerminal','PrioritySlots','LocalHarmSlots','AuditSamples','CoveredSlots','CoveredPrioritySlots','ContentionSlots','CertifiedLocalHarm','Runs','NegativeLocalGain','FinalObservedLossBound','FinalWorstCaseLossBound','FinalConditionalLossBound','PeakPrefixHarmMass','BudgetRejectedSlots','ShadowFairBenignServed','MaxBoundResidual','FinalServiceGain','PartialSlots','SumAlpha','PeakWorstCaseBoundPPAll','BudgetLimitedSlots'})];
assert(abs(v(4)-v0(4))<=1e-10*max(1,v0(4))&&abs(v(25)-v0(5))<=1e-8*max(1,v(2)));
T.DeltaPP=NaN;T.BenignServicePct=NaN;T.MaliciousServicePct=NaN;
if v(2)>0,T.DeltaPP=100*(v(7)+v(9)-v0(7)-v0(9))/v(2);T.BenignServicePct=100*v(5)/v(2);end
if v(3)>0,T.MaliciousServicePct=100*v(6)/v(3);end
T.Harm=T.DeltaPP>1e-4;T.WorstCaseBoundPPAll=100*v(21)/(v(2)+v(3));T.UtilizationPct=100*(v(5)+v(6))/max(v(4),realmin);
end

function [keep,R,base,B,pred,upper]=causalInputs(total,reset)
n=numel(total);keep=false(n,1);base=zeros(n,1);B=base;pred=base;upper=base;newReset=false(n,1);
starts=find(reset);ends=[starts(2:end)-1;n];
for j=1:numel(starts)
 s=starts(j);e=ends(j);if e==s,continue;end
 keep(s+1:e)=true;newReset(s+1)=true;base(s+1:e)=total(s);B(s+1:e)=2*total(s);
 ew=total(s);err=zeros(0,1);
 for t=s+1:e
  pred(t)=total(t-1);q=0;if ~isempty(err),q=quantile(err(max(1,end-63):end),.95);end
  upper(t)=ew+q; % computed BEFORE reading current total
  err(end+1,1)=max(0,total(t)-ew);ew=.7*ew+.3*total(t); %#ok<AGROW>
 end
end
R=newReset(keep);
end

function [K,N,cost]=sampleAudits(A,budget,noise)
n=size(A,1);K=zeros(n,2);N=K;cost=zeros(n,1);
for t=1:n
 pop=A(t,:);left=min(budget,sum(pop));cost(t)=left;draw=zeros(1,4);remaining=sum(pop);
 for j=1:3
  if left>0&&pop(j)>0,draw(j)=hygernd(remaining,pop(j),left);end
  remaining=remaining-pop(j);left=left-draw(j);
 end
 draw(4)=left;assert(all(draw>=0&draw<=pop)&&sum(draw)==cost(t));
 flip=binornd(draw,noise); y=[draw(1)-flip(1)+flip(2),draw(2)-flip(2)+flip(1),draw(3)-flip(3)+flip(4),draw(4)-flip(4)+flip(3)];
 K(t,:)=[y(4),y(3)];N(t,:)=[y(2)+y(4),y(1)+y(3)];
end
end

function I=delayedBounds(K,N,reset,delay,mode,alpha)
n=size(K,1);I=repmat([0 1 0 1],n,1);starts=find(reset);ends=[starts(2:end)-1;n];
for s=1:numel(starts)
 first=starts(s);last=ends(s);kk=zeros(1,2);nn=kk;
 for t=first:last
  u=t-delay;if u<first,continue;end
  if mode==1
   ix=max(first,u-63):u;kk=sum(K(ix,:),1);nn=sum(N(ix,:),1);
  else
   kk=.95*kk+K(u,:);nn=.95*nn+N(u,:);
  end
  for j=1:2
   if nn(j)>0,p=kk(j)/nn(j);rad=sqrt(log(4*n/alpha)/(2*nn(j)));I(t,2*j-1)=max(0,p-rad);I(t,2*j)=min(1,p+rad);end
  end
 end
end
end

function d=delayedTagScore(K,N,reset,delay)
% Score for noisy audited label benign share: protected minus low tag.
% Laplace smoothing, causal, no truth or noise-rate parameter.
n=size(K,1);d=zeros(n,1);first=1;
for t=1:n
 if reset(t),first=t;end
 u=t-delay;if u<first,continue;end
 ix=max(first,u-63):u;nn=sum(N(ix,:),1);kk=sum(K(ix,:),1);
 if all(nn>0),p=(kk+1)./(nn+2);d(t)=p(1)-p(2);end
end
end

function selftest()
 a=[10;20;30;100;200];reset=[true;false;false;true;false];[k,r,b,B,p,u]=causalInputs(a,reset);assert(isequal(k,[false;true;true;false;true])&&isequal(r,[true;false;true])&&isequal(p(k),[10;20;100])&&isequal(b(k),[10;10;100]));a(3)=300;[~,~,~,~,~,v]=causalInputs(a,reset);assert(isequal(u(1:3),v(1:3)));
 rng(1);[K,N,c]=sampleAudits([1 2 3 4],99,0);assert(isequal(K,[4 3])&&isequal(N,[6 4])&&c==10);
 I=delayedBounds(ones(3,2),ones(3,2),[true;false;true],1,2,.05);assert(isequal(I(1,:),[0 1 0 1])&&isequal(I(3,:),[0 1 0 1]));
 d=delayedTagScore([9 1;1 9;9 1],[10 10;10 10;10 10],[true;false;true],1);assert(d(1)==0&&d(2)>0&&d(3)==0);
 A=repmat([80 20 20 80],5,1);r=.8*ones(5,1);f=.2*ones(5,1);R=[true;false(4,1)];c=100*ones(5,1);B=200*ones(5,1);D=ones(5,1);cost=zeros(5,1);
 v=replay(A,R,c,B,D,cost,8,r,f,true(5,2));assert(v(28)>0&&v(29)>0&&v(30)<=.5+1e-8&&v(27)>0);
 w=replay(A,R,c,B,D,cost,7,r,f,true(5,2));assert(w(29)==0&&abs(w(27))<1e-10);
 w9=replay(A,R,c,B,.25*D,cost,9,r,f,true(5,2));assert(abs(w9(29)-1.25)<1e-10);
 w10=replay(A,R,c,B,D,cost,10,r,f,true(5,2));assert(w10(30)<=.5+1e-8&&w10(29)>0);
end

function v=replay(A,reset,c,buffer,I,cost,kind,r,f,present)
% Output 18 original additive metrics + 9 cumulative-bound diagnostics.
% Evaluator shadow and true local gains are never used by the budgeted gate.
q=zeros(2);v=zeros(1,31);n=size(A,1);partial=0;sumAlpha=0;peakBoundPP=0;limited=0;spentNR=0;
qfB=0;gain=0;offeredAll=0;negSum=0;fairServed=0;peakHarm=0;maxResidual=0;reject=0;
% Each envelope: cumulative worst-case harm E and remaining displaced backlog P.
% Index 1 actual negative local gain (evaluation); 2 observable transfer mass;
% 3 coverage-informed conditional bound (evaluation, not a decision input).
E=zeros(1,3);P=E;
for t=1:n
 if reset(t)
  v(9:10)=v(9:10)+sum(q,2)';q=zeros(2);v(18)=v(18)+1;qfB=0;P(:)=0;
 end
 incoming=reshape(A(t,:),2,2);M=q+incoming;arr=sum(incoming,1);queued=sum(q,1);totals=arr+queued;tot=sum(totals);ct=c(t);
 cont=ct>0&&ct<tot&&all(totals>0);covered=false;aud=0;
 if kind==0,on=false;elseif kind==3,on=true;elseif kind>=6,on=I(t)>0;aud=cost(t);else
  gateKind=kind;if kind==4,gateKind=2;end
  on=chooseGate(arr,queued,ct,I(t,:),gateKind);aud=cost(t);
  covered=kind~=5&&(~present(t,1)||(r(t)>=I(t,1)-1e-12&&r(t)<=I(t,2)+1e-12))&&(~present(t,2)||(f(t)>=I(t,3)-1e-12&&f(t)<=I(t,4)+1e-12));
 end
 on=on&&cont;
 fairShare=0;if tot>0,fairShare=min(ct,tot)/tot;end
 offeredAll=offeredAll+sum(incoming,'all');transfer=max(0,min(ct,totals(1))-fairShare*totals(1));
 alpha=double(on);isBudget=ismember(kind,[4 7 8 10]);
 % New comparators: score-proportional service adapter (no budget), and
 % non-releasing cumulative transfer budget with the same positive score.
 % Neither is a full published-system reproduction.
 if kind==9,alpha=alpha*max(0,min(1,I(t)));end
 if kind==10&&on&&transfer>0
  availableNR=max(0,.005*offeredAll-spentNR);
  if transfer>availableNR,alpha=min(1,availableNR/transfer);limited=limited+1;if alpha==0,reject=reject+1;end;end
 end
 if isBudget&&kind~=10&&on&&transfer>0
  available=max(0,.005*offeredAll-(E(2)-fairShare*P(2)));
  if transfer>available
   limited=limited+1;
   if kind==8,alpha=min(1,available/transfer);else,alpha=0;end
   if alpha==0,reject=reject+1;end
  end
 end
 on=alpha>0;partial=partial+double(alpha>0&&alpha<1);sumAlpha=sumAlpha+alpha;
 % Convex combination of feasible local allocations, not a random mixture.
 transfer=alpha*transfer;
 if kind==10,spentNR=spentNR+transfer;assert(spentNR<=.005*offeredAll+1e-10*max(1,offeredAll),'Non-releasing budget violation');end
 if on
  takeH=fairShare*totals(1)+transfer;takeL=fairShare*totals(2)-transfer;
  served=M.*[takeH/max(totals(1),realmin),takeL/max(totals(2),realmin)];
 else,served=M*fairShare;end
 assert(all(served>=-1e-9*max(1,tot)&served<=M+1e-9*max(1,tot),'all'));
 assert(abs(sum(served,'all')-min(ct,tot))<=1e-9*max(1,tot),'Work conservation failed');
 localHarm=on&&sum(served(1,:))<sum(M(1,:))*fairShare-1e-9*max(1,tot);
 if (kind==2||kind==4)&&covered,assert(~localHarm,'Conditional AQRG violation');end
 left=max(0,M-served);l=sum(left,'all');drop=zeros(2);if l>buffer(t),drop=left*((l-buffer(t))/l);end
 q=max(0,left-drop);off=sum(incoming,2);sv=sum(served,2);dr=sum(drop,2);
 % Independent scalar fair trajectory, same aggregate total and proportional retention.
 beta=0;if l>0,beta=min(1,buffer(t)/l);end
 localGain=sv(1)-fairShare*sum(M(1,:));negative=max(0,-localGain);negSum=negSum+negative;
 fairNow=fairShare*(qfB+off(1));fairServed=fairServed+fairNow;
 qfB=beta*((1-fairShare)*(qfB+off(1)));gain=gain+sv(1)-fairNow;
 conditional=transfer;if (kind==2||kind==4)&&covered,conditional=negative;end
 % The exact theorem uses zero for a covered gate; use measured residual negative
 % as a numerical allowance so rounding does not produce a false certificate failure.
 z=[negative transfer conditional];E=max(0,E-fairShare*P+z);P=beta*((1-fairShare)*P+z);
 residual=max([0 -gain-E E(1)-negSum]);maxResidual=max(maxResidual,residual);
 assert(residual<=1e-8*max(1,offeredAll),'Cumulative theorem violation');
 peakBoundPP=max(peakBoundPP,100*E(2)/max(offeredAll,realmin));
 if isBudget,assert(E(2)<=.005*offeredAll+1e-10*max(1,offeredAll),'Risk budget violation');end
 peakHarm=max(peakHarm,max(0,-gain));
 v(1:8)=v(1:8)+[1 off(1) off(2) ct sv(1) sv(2) dr(1) dr(2)];
 v(11:17)=v(11:17)+[double(on) double(localHarm) aud double(covered) double(covered&&on) double(cont) double((kind==2||kind==4)&&covered&&localHarm)];
end
v(9:10)=v(9:10)+sum(q,2)';
v(19:31)=[negSum E peakHarm reject fairServed maxResidual gain partial sumAlpha peakBoundPP limited];
end
function on=chooseGate(arr,queued,c,I,kind)
on=false;totals=arr+queued;A=sum(arr);total=sum(totals);rL=I(1);rU=I(2);fL=I(3);fU=I(4);
if c<=0||c>=total-1e-12||min(totals)<=1e-12||rL<=fU,return;end
if kind==1||kind==5,on=true;return;end
if A<=1e-12,return;end
p=arr(2)/A;if p<fL-1e-10||p>rU+1e-10,return;end
lo=max(0,(rL-p)/(rL-fL));hi=min(1,(rU-p)/(rU-fU));if lo>hi+1e-10,return;end
lo=max(0,min(1,lo));hi=max(0,min(1,hi));
protectedLower=max(0,min(arr(1),(1-fU)*A*lo))/totals(1);
lowUpper=(min(arr(2),fU*A*hi)+queued(2))/totals(2);
on=protectedLower>lowUpper+1e-12;
end

function h=fileHash(file)
assert(isfile(file),'Missing: %s',file);assert(ispc,'Windows certutil required.');[status,msg]=system(['certutil -hashfile "' char(file) '" SHA256']);assert(status==0,'SHA256 failed: %s',file);lines=strip(splitlines(string(msg)));cand=lines(~cellfun(@isempty,regexp(cellstr(lines),'^[0-9A-Fa-f]{64}$','once')));assert(numel(cand)==1,'Cannot parse SHA256: %s',file);h=lower(cand);
end


function Z=contextFeatures(t,p)
% All flows of a completed one-second slot are observed before service.
[e,~,ix]=unique(floor(t));n=numel(e);cnt=accumarray(ix,1,[n 1]);[~,~,pr]=unique(p);pc=accumarray([ix,pr],1,[n,max(pr)]);prev=[0;cnt(1:end-1)];gap=[true;diff(e)~=1];prev(gap)=0;prevPC=[zeros(1,size(pc,2));pc(1:end-1,:)];prevPC(gap,:)=0;
curP=pc(sub2ind(size(pc),ix,pr));oldP=prevPC(sub2ind(size(pc),ix,pr));
Z=[log1p(cnt(ix)),log1p(prev(ix)),log1p(curP),log1p(oldP),log1p(cnt(ix))-log1p(prev(ix)),log1p(curP)-log1p(oldP)];assert(all(isfinite(Z),'all'));
end
function r=rankref(x,ref)
% Source empirical midrank, linearly interpolated between distinct scores.
[u,~,ix]=unique(ref(:));n=accumarray(ix,1);v=(cumsum(n)-.5*n)/sum(n);x=x(:);
if numel(u)==1,r=.5*ones(size(x));r(x<u)=0;r(x>u)=1;else,r=interp1(u,v,x,'linear');r(x<u(1))=0;r(x>u(end))=1;end
assert(all(isfinite(r)));r=min(1,max(0,r));
end
function [K,N,cost,KG,NG]=sampleMultiAudits(A,split,budget,noise)
n=size(A,1);G=size(A,2)/2;KG=zeros(n,G);NG=KG;cost=zeros(n,1);
for t=1:n
 pop=A(t,:);left=min(budget,sum(pop));cost(t)=left;draw=zeros(1,2*G);remaining=sum(pop);
 for j=1:2*G-1
  if left>0&&pop(j)>0,draw(j)=hygernd(remaining,pop(j),left);end
  remaining=remaining-pop(j);left=left-draw(j);
 end
 draw(end)=left;assert(all(draw>=0&draw<=pop)&&sum(draw)==cost(t));flip=binornd(draw,noise);
 KG(t,:)=draw(1:2:end)-flip(1:2:end)+flip(2:2:end);NG(t,:)=draw(1:2:end)+draw(2:2:end);
end
mal=NG-KG;K=[sum(mal(:,split+1:end),2),sum(KG(:,split+1:end),2)];N=[sum(mal,2),sum(KG,2)];assert(all(K<=N,'all')&&all(sum(N,2)==cost));
end
function P=groupEstimates(K,N,reset,delay,prior)
n=size(K,1);P=repmat(prior,n,1);first=1;for t=1:n
 if reset(t),first=t;end;u=t-delay;if u<first,continue;end
 ix=max(first,u-63):u;P(t,:)=(sum(K(ix,:),1)+4*prior)./(sum(N(ix,:),1)+4);
end
end
function [take,mass]=greedyTransfer(base,totals,p,limit)
% Linear objective with box constraints and L1/2 transfer budget.
% Highest-valued recipients receive service from lowest-valued donors.
[~,hi]=sort(p,'descend');[~,lo]=sort(p,'ascend');take=base;room=max(0,totals-base);donor=base;mass=0;i=1;j=1;G=numel(p);
while i<=G&&j<=G&&mass<limit
 a=hi(i);b=lo(j);if p(a)<=p(b)+1e-12,break;end
 if room(a)<=1e-12,i=i+1;continue;end
 if donor(b)<=1e-12,j=j+1;continue;end
 d=min([room(a),donor(b),limit-mass]);if d<=0,break;end
 take(a)=take(a)+d;take(b)=take(b)-d;room(a)=room(a)-d;donor(b)=donor(b)-d;mass=mass+d;
end
assert(abs(sum(take)-sum(base))<=1e-8*max(1,sum(base)));assert(all(take>=-1e-8&take<=totals+1e-8));assert(abs(mass-.5*sum(abs(take-base)))<=1e-8*max(1,mass));
end
function v=replayMulti(A,reset,c,buffer,estimate,cost,kind,epsv)
if nargin<8,epsv=.005;end
% kind: 0 unconstrained, 1 fractional releasing, 2 binary releasing, 3 non-releasing.
G=size(A,2)/2;q=zeros(2,G);v=zeros(1,31);E=zeros(1,3);P=E;qfB=0;gain=0;offered=0;negSum=0;fairServed=0;peakHarm=0;resMax=0;peakBound=0;reject=0;limited=0;partial=0;sumAlpha=0;spent=0;
for t=1:size(A,1)
 if reset(t),v(9:10)=v(9:10)+sum(q,2)';q(:)=0;qfB=0;P(:)=0;v(18)=v(18)+1;end
 incoming=reshape(A(t,:),2,G);M=q+incoming;totals=sum(M,1);tot=sum(totals);ct=c(t);f=0;if tot>0,f=min(ct,tot)/tot;end
 off=sum(incoming,2);offered=offered+sum(off);base=f*totals;
 [full,fullMass]=greedyTransfer(base,totals,estimate(t,:),inf);avail=inf;
 if kind==1||kind==2,avail=max(0,epsv*offered-E(2)+f*P(2));elseif kind==3,avail=max(0,epsv*offered-spent);end
 take=full;mass=fullMass;
 if fullMass>avail
  limited=limited+1;
  if kind==2,take=base;mass=0;else,[take,mass]=greedyTransfer(base,totals,estimate(t,:),avail);end
  if mass<=0,reject=reject+1;end
 end
 spent=spent+mass;on=mass>0;alpha=0;if fullMass>0,alpha=mass/fullMass;end;partial=partial+double(alpha>0&&alpha<1-1e-12);sumAlpha=sumAlpha+alpha;
 served=M.*(take./max(totals,realmin));assert(all(served>=-1e-9*max(1,tot)&served<=M+1e-9*max(1,tot),'all'));assert(abs(sum(served,'all')-min(ct,tot))<=1e-9*max(1,tot));
 left=max(0,M-served);l=sum(left,'all');beta=0;if l>0,beta=min(1,buffer(t)/l);end;q=beta*left;drop=left-q;sv=sum(served,2);dr=sum(drop,2);
 localGain=sv(1)-f*sum(M(1,:));negative=max(0,-localGain);negSum=negSum+negative;fairNow=f*(qfB+off(1));fairServed=fairServed+fairNow;qfB=beta*(1-f)*(qfB+off(1));gain=gain+sv(1)-fairNow;
 z=[negative mass mass];E=max(0,E-f*P+z);P=beta*((1-f)*P+z);res=max([0,-gain-E,E(1)-negSum,negative-mass]);resMax=max(resMax,res);assert(res<=1e-8*max(1,offered),'Multi-group cumulative envelope violation');
 peakBound=max(peakBound,100*E(2)/max(offered,realmin));if kind~=0,assert(E(2)<=epsv*offered+1e-10*max(1,offered),'Multi-group risk budget violation');end
 peakHarm=max(peakHarm,max(0,-gain));v(1:8)=v(1:8)+[1 off(1) off(2) ct sv(1) sv(2) dr(1) dr(2)];v(11:17)=v(11:17)+[double(on) double(negative>1e-9*max(1,tot)) cost(t) 0 0 double(ct>0&&ct<tot&&nnz(totals)>1) 0];
end
v(9:10)=v(9:10)+sum(q,2)';v(19:31)=[negSum E peakHarm reject fairServed resMax gain partial sumAlpha peakBound limited];
end
function multiSelftest()
[t,m]=greedyTransfer([2 2 2],[4 4 4],[.1 .9 .5],1);assert(max(abs(t-[1 3 2]))<1e-10&&m==1);
[t,m]=greedyTransfer([2 2 2],[4 4 4],[.1 .9 .5],inf);assert(max(abs(t-[0 4 2]))<1e-10&&m==2);
A=repmat([0 100 100 0 50 50],5,1);R=[true;false(4,1)];c=150*ones(5,1);B=300*ones(5,1);p=repmat([.1 .9 .5],5,1);v=replayMulti(A,R,c,B,p,zeros(5,1),1);assert(v(27)>0&&v(30)<=.5+1e-8&&v(28)>0);
[K,N,cost,KG,NG]=sampleMultiAudits([1 2 3 4 5 6],1,99,0);assert(isequal(K,[10 8])&&isequal(N,[12 9])&&cost==21&&isequal(KG,[1 3 5])&&isequal(NG,[3 7 11]));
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
