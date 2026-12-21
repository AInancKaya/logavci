# Design

**Goal:** a small detection engine that runs Sigma rules over Windows event logs, joins the alerts
into incidents and explains them, with its accuracy measured on recordings of real attacks.

## Parts

| Part | Job |
|---|---|
| `events.py` | Reads `.evtx` and JSON event logs (plain, `.zip`, `.tar.gz`, folder) as a stream |
| `sigma.py` | Parses Sigma rules: field modifiers, `and/or/not`, `1 of x*`, `all of them` |
| `correlate.py` | Sigma correlation rules: `event_count`, `value_count`, `temporal`, `temporal_ordered` |
| `incidents.py` | Groups alerts by host and time, orders them by ATT&CK tactic |
| `report.py` | Terminal and HTML reports |
| `evaluate.py` | Coverage and noise on labelled recordings |

## Evaluation

- **Data:** OTRF Security-Datasets (MIT), single-technique attack recordings with ATT&CK labels.
  Downloaded by script, never stored in this repository.
- **Split by recording:** rules may be written while looking at `dev` recordings only. The split is
  decided by a hash of the file name before any rule is written.
- **Numbers:** labels and rule tags are both translated to ATT&CK v20.1 with MITRE's "revoked by"
  records; the recordings use 2020 numbers and current rules do not.
- **Detected** means an alert whose ATT&CK technique matches the label of the recording. An alert for
  another technique is counted separately, not as a hit.
- **Noise:** alerts per 10,000 events, by rule. The recordings have no purely normal day, so this says
  nothing about real-world precision; the report says so.

## Safety

Log files are untrusted input: archives are read in memory with a size limit, nothing is extracted to
disk or executed, and text is escaped in HTML.

## Out of scope for the first version

Live collection, blocking, other log sources than Windows.

## Second evaluation: logs from somewhere else (written before it was run)

- **Data:** the 278 `.evtx` files of [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES),
  commit `4ceed2f`. No rule of this project was written with them. Not stored here (GPL-3.0).
- **Label:** the folder, which names an ATT&CK tactic. There is no technique label, so this is an easier
  question than the first evaluation, and the two numbers must not be compared. Files in
  `AutomatedTestingTools`, `Other` and the top folder name no tactic and are left out.
- **Detected** means an alert from a rule tagged with the tactic of the folder. `defense-evasion` also accepts
  its two successors in ATT&CK v19+, `stealth` and `defense-impairment`.
- **Chance:** the same question asked with every other folder's tactic, as in the first evaluation.
- **Known bias:** many public Sigma rules cite these very samples. The public number is therefore flattering;
  the number for my own rules is not.
- Run once for three rule sets: mine, public, both. Rules are not changed afterwards.
- The plan and the results were committed together, so the git history does not prove the order.

## Third evaluation: false alarms on normal computers (written before it was run)

- **Data:** six archives of [evtx-baseline](https://github.com/NextronSystems/evtx-baseline) v0.8.5 (Apache-2.0): Windows machines
  with software installation and ordinary use, no attack. **Every alert there is counted as false.** Not stored here.
- **Split by machine, fixed now:** tuning uses `win10-client`, `win2022-evtx`, `win11-client`. The other three,
  `win11-client-2023`, `win2022-ad`, `win7-x86`, are only used to measure. The Azure archive is left out for its size.
- **Ways to tune, all automatic, all learned from the three tuning machines only:**
  1. *none*
  2. *high only*: drop alerts below level high
  3. *switch off*: remove every rule that fired on a tuning machine
  4. *exceptions*: keep the rules, drop an alert if the same rule fired on a tuning machine for the same program and
     parent program (user names, numbers and identifiers in paths replaced)
- **Result 1, noise:** alerts, rules that fire, and incidents per machine, on the three measuring machines.
- **Result 2, price:** recordings of the first evaluation still detected (exact technique), of 108 and of the 46 in `test`.
  The rules do not change, and the tuning never sees these recordings.
- **Expected:** switching off is the quietest and loses the most detections; exceptions keep nearly all detections but carry
  over badly to other machines.
- **Known bias:** SigmaHQ tests its rules against these same archives and adds filters for what fires. Its noise is
  therefore flattered. My own rules were never run on them.
- Run once for: mine, public, both. No rule is changed after the numbers are seen.

### What happened (added after the run)

- The first run stopped: one log of 2.4 GB exceeds the safety limit of the reader. The limit was raised for this measurement
  only. No result had been printed before that change.
- The expectation was half wrong. Exceptions carried over badly, as expected. Switching off lost one detection, not the most.
- Incidents per machine turned out to be useless as a measure: normal alerts are never 30 minutes apart, so each machine
  gives only 1 to 5 incidents whatever the tuning.
- Without tuning, the detections (23, 60, 81) equal those of the first evaluation, which uses separate code.
