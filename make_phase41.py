"""Generate TrustTwin_Phase41_SweepAblation.m from TrustTwin_Phase40_R2_RichFeatures.m.

Every edit is a literal substitution that must match exactly the stated number of times, so the
result differs from the verified Phase 40 R2 code only where listed:
  1. extra arguments: dropFeatures (fields removed from the 25 rich fields), tag, epsList;
  2. the dropped fields are removed after the header check, and recorded in rich_features_used.txt;
  3. CMQ-RA is replayed again at every epsilon in epsList (policy names CMQ_eps<value>);
     replayMulti takes epsilon as an argument (default 0.005, so all 18 original policies are unchanged);
  4. per-flow test scores, labels, attack types, thresholds, bin edges and the benign calibration
     scores of every detector are saved per fold in scores/<family>_BS<src>.mat;
  5. row-count assertion, output folder name, notes and status updated.
Usage: python make_phase41.py <TrustTwin_Phase40_R2_RichFeatures.m> <output .m>
"""
import sys

src = open(sys.argv[1], encoding='utf-8').read()


def sub(old, new, count=1):
    global src
    n = src.count(old)
    assert n == count, f'expected {count} match(es), found {n}: {old[:80]!r}'
    src = src.replace(old, new)


sub('function TrustTwin_Phase40_R2_RichFeatures(recoveryDir,originalMapFile)',
    'function TrustTwin_Phase41_SweepAblation(recoveryDir,originalMapFile,dropFeatures,tag,epsList)\n'
    '% Phase 41: Phase 40 R2 with (i) optional removal of rich fields, (ii) CMQ-RA epsilon sweep,\n'
    '% (iii) per-flow score export. Generated from Phase 40 R2 by make_phase41.py; not run before release.')
sub("if nargin<2,originalMapFile=[];end",
    "if nargin<2,originalMapFile=[];end\n"
    "if nargin<3||isempty(dropFeatures),dropFeatures=strings(1,0);end;dropFeatures=string(dropFeatures(:))';\n"
    "if nargin<4||isempty(tag),tag=\"full\";end;tag=string(tag);\n"
    "if nargin<5||isempty(epsList),epsList=[.001 .0025 .005 .01 .02 .05];end\n"
    "EPSW=epsList(:)';assert(all(EPSW>0&EPSW<1));")
sub('out=fullfile(pwd,"TrustTwin_Phase40_R2_RichFeatures_"+string(datetime(\'now\',\'Format\',\'yyyyMMdd_HHmmss_SSS\')));mkdir(out);',
    'out=fullfile(pwd,"TrustTwin_Phase41_"+tag+"_"+string(datetime(\'now\',\'Format\',\'yyyyMMdd_HHmmss_SSS\')));mkdir(out);mkdir(fullfile(out,\'scores\'));\n'
    'assert(all(ismember(dropFeatures,RICH)),\'Unknown feature in dropFeatures\');')
sub("have=intersect(RICH,vars,'stable');",
    "have=setdiff(intersect(RICH,vars,'stable'),dropFeatures,'stable');")
sub("writelines(RICHUSED,fullfile(out,'rich_features_used.txt'));",
    "writelines(RICHUSED,fullfile(out,'rich_features_used.txt'));writelines([\"dropped:\",dropFeatures,\"epsilon:\",string(EPSW)],fullfile(out,'phase41_config.txt'));")
# score container per fold
sub('   for method=["ContextTrees","ContextHybrid","ContextTreesTargetCal","ContextHybridTargetCal","RelativeTreesSourceTargetCal","RelativeTreesTargetCal","RelativeHybridSourceTargetCal","RelativeHybridTargetCal"]',
    '   SC=struct();SC.family=family;SC.source=src;SC.recordings=R.Recording(te);SC.y=cell(numel(te),1);SC.attack=SC.y;SC.score=struct();SC.theta=struct();SC.edges=struct();SC.calBenign=struct();\n'
    '   for ii=1:numel(te),SC.y{ii}=D{te(ii)}.Y;SC.attack{ii}=D{te(ii)}.A;end\n'
    '   for method=["ContextTrees","ContextHybrid","ContextTreesTargetCal","ContextHybridTargetCal","RelativeTreesSourceTargetCal","RelativeTreesTargetCal","RelativeHybridSourceTargetCal","RelativeHybridTargetCal"]')
sub("    targetCalFPR=mean(tc>theta);",
    "    mf=char(method);SC.theta.(mf)=theta;SC.edges.(mf)=edges;SC.calBenign.(mf)=single(edgeRef);SC.score.(mf)=cell(numel(te),1);\n"
    "    targetCalFPR=mean(tc>theta);")
sub("     ss=ss(:);assert(all(isfinite(ss)));",
    "     ss=ss(:);assert(all(isfinite(ss)));SC.score.(mf){find(te==k,1)}=single(ss);")
# epsilon sweep rows, after the 15 standard policies
sub("        for m=1:15,rows{end+1}=result(family,src,method,R.Recording(k),fraction,names(m+3),sd,prof,vv{m},v0);end %#ok<AGROW>",
    "        for m=1:15,rows{end+1}=result(family,src,method,R.Recording(k),fraction,names(m+3),sd,prof,vv{m},v0);end %#ok<AGROW>\n"
    "        for ee=EPSW,ve=replayMulti(AG,Rst,c,B,P,cost,1,ee);rows{end+1}=result(family,src,method,R.Recording(k),fraction,\"CMQ_eps\"+sprintf('%.4f',ee),sd,prof,ve,v0);end %#ok<AGROW>")
sub("    fprintf('Completed family %s source BS%d %s\\n',family,src,method);",
    "    save(fullfile(out,'scores',sprintf('%s_BS%d.mat',family,src)),'SC','-v7');\n"
    "    fprintf('Completed family %s source BS%d %s\\n',family,src,method);")
sub("assert(height(T)==61152,'Unexpected replay record count');",
    "assert(height(T)==61152+4032*numel(EPSW),'Unexpected replay record count');")
# epsilon as an argument of replayMulti (default keeps the original 0.005)
sub("function v=replayMulti(A,reset,c,buffer,estimate,cost,kind)",
    "function v=replayMulti(A,reset,c,buffer,estimate,cost,kind,epsv)\nif nargin<8,epsv=.005;end")
sub("if kind==1||kind==2,avail=max(0,.005*offered-E(2)+f*P(2));elseif kind==3,avail=max(0,.005*offered-spent);end",
    "if kind==1||kind==2,avail=max(0,epsv*offered-E(2)+f*P(2));elseif kind==3,avail=max(0,epsv*offered-spent);end")
sub("if kind~=0,assert(E(2)<=.005*offered+1e-10*max(1,offered),'Multi-group risk budget violation');end",
    "if kind~=0,assert(E(2)<=epsv*offered+1e-10*max(1,offered),'Multi-group risk budget violation');end")
sub('writelines("PHASE40_R2_RICH_FEATURES_REPLAY_COMPLETE",fullfile(out,\'status.txt\'));',
    'writelines("PHASE41_SWEEP_ABLATION_COMPLETE",fullfile(out,\'status.txt\'));')
sub('"Phase 40: Phase 39 design rerun with rich original 5G-NIDD flow features joined by RowIndex (see rich_features_used.txt).',
    '"Phase 41 ("+tag+"): Phase 40 R2 design with dropped fields ["+strjoin(dropFeatures,",")+"], CMQ-RA epsilon sweep ["+strjoin(string(EPSW),",")+"] (policies CMQ_eps*) and per-flow score export (scores/*.mat). Phase 40: Phase 39 design rerun with rich original 5G-NIDD flow features joined by RowIndex (see rich_features_used.txt).')
sub("zip(archive,{dd.name},out);",
    "names={dd.name};if isfolder(fullfile(out,'scores')),names=[names,{'scores'}];end;zip(archive,names,out);")
open(sys.argv[2], 'w', encoding='utf-8').write(src)
print('ok', len(src))
