# Design

**Goal:** a small detection engine that runs Sigma rules over Windows event logs, joins the alerts
into incidents and explains them, with its accuracy measured on recordings of real attacks.

## Parts

| Part | Job |
|---|---|
| `events.py` | Reads JSON event logs (plain, `.zip`, `.tar.gz`) as a stream |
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

Live collection, blocking, EVTX binary parsing, other log sources than Windows.
