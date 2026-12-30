function TrustTwin_Phase41_RunAll(recoveryDir,originalMapFile,runFamilyAblations)
% Runs the Phase 41 configurations in priority order. Each call writes its own report zip.
%   A  full      : all 25 rich fields, CMQ-RA epsilon sweep, per-flow scores   (needed: budget sweep, matched FPR)
%   B  noTTLWin  : drops sTtl, dTtl, SrcWin, DstWin (suspected capture shortcuts)
%   C1-C5        : drops one feature family each (optional, set runFamilyAblations=true)
% Same recoveryDir and originalMapFile as Phase 40 R2 (originalMapFile may be [] to build the map
% from Datasets/5G-NIDD under pwd).
if nargin<2,originalMapFile=[];end
if nargin<3,runFamilyAblations=false;end
cfg={ "full",     strings(1,0)
      "noTTLWin", ["sTtl","dTtl","SrcWin","DstWin"] };
if runFamilyAblations
 cfg=[cfg; {"noVolume",  ["TotPkts","SrcBytes","DstBytes","TotBytes","sMeanPktSz","dMeanPktSz"]
            "noRate",    ["Load","SrcLoad","DstLoad","Rate","SrcRate","DstRate"]
            "noLossGap", ["Loss","SrcLoss","DstLoss","pLoss","SrcGap","DstGap"]
            "noTransport",["SrcWin","DstWin","TcpRtt","SynAck","AckDat"]
            "noTTL",     ["sTtl","dTtl"]}];
end
for i=1:size(cfg,1)
 fprintf('=== Phase 41 configuration %s ===\n',cfg{i,1});
 TrustTwin_Phase41_SweepAblation(recoveryDir,originalMapFile,cfg{i,2},cfg{i,1});
end
end
