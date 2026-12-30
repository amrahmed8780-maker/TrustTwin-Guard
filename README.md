# TrustTwin-Guard

Code, protocols and analysis scripts for the paper

> A. Hammad and A. A. Hassanain, "TrustTwin-Guard: Label-Independent Cumulative Risk Bounds for Multi-Queue Resource Allocation in 5G Intrusion Response," submitted to *IEEE Access*.

TrustTwin-Guard is an offline, trace-driven evaluation and allocation framework. Despite its name, it is not a network digital twin. Detectors are trained on one 5G-NIDD base station and tested on the other with one attack family held out. CMQ-RA (contextual multi-queue risk allocation) then reallocates queue service between score groups. A risk ledger keeps the cumulative benign-service deficit below a budget of ε times the offered workload, whatever the hidden class mix.

## Contents

| Folder | What it holds | Paper |
|---|---|---|
| `recovery/` | Rebuilds the 5G-NIDD flow tables and recovers flow completion times from the original Argus files (Phase 30A R2 alignment audit, R4-R1 resume audit). Produces `local_recovered/*.csv` and `recovery_manifest.csv`, the input of every MATLAB study. | Sec. VI-A |
| `matlab/study_I_phase34/` | Study I: context multi-queue replay, 5 detectors, 38,220 rows. | Sec. VII-A |
| `matlab/study_II_external/` | Study II: external transfer and benign-relative domain adaptation (BRDA) on NetsLab-5GORAN-IDD (Phases 35, 36D, 38). | Sec. VII-H |
| `external_reconstruction/` | Zeek reconstruction of the NetsLab PCAPs, provenance and packet-alignment audits, context preparation (Phases 36A-D). Needs Zeek 8.0.12. | Sec. VI-E |
| `matlab/study_III_phase39/` | Study III: prespecified integrated held-family replay, 8 detectors x 18 policies, 61,152 rows. | Sec. VII-A to VII-C, VII-I |
| `matlab/study_IV_phase40/` | Study IV: Study III with 25 added 5G-NIDD Argus flow fields (Phase 40 R2). | Sec. VII-J |
| `matlab/study_V_phase41/` | Study V: budget sweep (0.1-5%), six feature-group ablations, per-flow score export. `make_phase41.py` generates the script from the Phase 40 R2 code by asserted literal edits. | Sec. VII-F |
| `theory_checks/` | Numerical checks of the ledger recursion and of the greedy transfer against an LP. | Sec. VII-K |
| `analysis/` | Python scripts that recompute every table, figure and inline number from the saved reports; `outputs/` holds their CSV results. | all |
| `analysis/phase41_verification/` | Audit script that reads the full Phase 41 results and score files (ranking metrics, recalibrated thresholds). | Sec. VII-F |
| `protocols/` | Locked protocols written before the Phase 34, 39, 40 and 41 runs. | Sec. VI |
| `reports/` | Checksums of the saved experiment reports. | - |

## Requirements

- MATLAB R2026b with the Statistics and Machine Learning Toolbox (Studies III-V used Update 3).
- Python 3.9 or later: `pip install -r requirements.txt`.
- Argus client 3.0.8.2 (`ra`) for `recovery/`, and Zeek 8.0.12 for `external_reconstruction/`.

## Data

No dataset is redistributed here. Obtain them from their providers under their terms:

- 5G-NIDD: IEEE DataPort, https://doi.org/10.21227/xtep-hv36
- NetsLab-5GORAN-IDD: https://netslab.ucd-cs.ie/netslab-datasets/netslab-5goran-idd/ and https://doi.org/10.34740/kaggle/ds/7416931
- RRC Signalling Storm: https://netslab.ucd-cs.ie/rrc-signalling-storm-dataset/
- 5G-NSD: https://huggingface.co/datasets/CSRL-NITK/5G-NSD (CC BY 4.0)

## Reproducing the results

1. **Recover the 5G-NIDD flows** (Argus `ra` on the PATH):

   ```
   python recovery/rebuild_raw_5gnidd.py <5G-NIDD folder> --out <work>
   python recovery/TrustTwin_Phase30A_R2_ArgusAlignmentAudit.py <5G-NIDD folder>
   python recovery/TrustTwin_Phase30A_R4_R1_ResumeAudit.py <5G-NIDD folder> --alignment-summary <R2 summary>
   ```

   The output folder (`TrustTwin_Phase30A_R4_R1_<timestamp>`) holds `local_recovered/` and `recovery_manifest.csv`. It is the `recoveryDir` argument below.

2. **Run the MATLAB studies.** Each writes a `*_Report.zip`:

   ```matlab
   TrustTwin_Phase34_ContextMultiQueue(recoveryDir)            % Study I
   TrustTwin_Phase39_BRDAIntegrated(recoveryDir)               % Study III
   TrustTwin_Phase40_R2_RichFeatures(recoveryDir, [])          % Study IV
   TrustTwin_Phase41_RunAll(recoveryDir, [], true)             % Study V (7 configurations)
   ```

   Study II: run `external_reconstruction/` (Phases 36A-D) on the NetsLab PCAPs, then `TrustTwin_Phase35_ExternalTransfer`, `TrustTwin_Phase36D_ContextTransfer` and `TrustTwin_Phase38_BenignRelativeTransfer` with the reconstruction folder as `root`. Studies IV and V find the original 5G-NIDD CSVs under `Datasets/5G-NIDD` in the working folder, or through an `original_map.csv` (see `protocols/TrustTwin_Phase40_R2_Protocol.md`).

3. **Recompute the paper's numbers** from the reports (no model training):

   ```
   python analysis/verify_phase39.py <Phase39 report zip> <Phase34 report zip>
   python analysis/generate_results.py <folder with the V9 reports>
   python analysis/extended_analysis.py <folder with the V9 reports>
   python analysis/fix_analyses.py <folder with the Phase39 report> <local_recovered> [out]
   python analysis/extra_experiments.py <local_recovered> [out]
   python analysis/phase40_checks.py <Phase39 report zip> <Phase40 R2 report> [out]
   python analysis/phase41_checks.py <folder with the six Phase41 ablation reports> <Phase40 R2 report> <Phase41 verification folder> [out]
   python analysis/phase41_verification/analyze.py <TrustTwin_Phase41_Complete_Results.zip>
   ```

   `fix_analyses.py` gives the certified worst case, loss avoided and the 648-run stress test. `extra_experiments.py` gives the conformal gate, adaptive attacker and allocator timing. All of these use fixed seeds, and rerunning them reproduces `analysis/outputs/`.

## Notes

- The Phase 41 MATLAB script as run packed only top-level files into its report zip, so the `scores/` folder was archived separately. The copy here adds the folder to the zip and changes no result.
- Studies I, III, IV and V are exploratory redesigns developed on data inspected during development. The family-level bootstrap intervals are exploratory and not adjusted for multiplicity.
- Audit labels in all replays are simulated from ground truth.

## Citation

See `CITATION.cff`. Please cite the paper, and this archive by its DOI.

## Licence

Code: MIT (see `LICENSE`). The datasets keep their providers' licences.
