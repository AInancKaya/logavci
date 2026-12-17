# logavci

[![CI](https://github.com/AInancKaya/logavci/actions/workflows/ci.yml/badge.svg)](https://github.com/AInancKaya/logavci/actions/workflows/ci.yml)

Finds attacks in Windows event logs. It runs [Sigma](https://sigmahq.io) detection rules, joins the
alerts of one computer into incidents, and shows how far the attack got in MITRE ATT&CK terms.

![Report of one attack recording: an incident with its ATT&CK path and the alerts behind it](docs/img/report.png)

```mermaid
flowchart LR
    L[".evtx, JSON, archives"] --> E[events] --> M[rule engine]
    S["Sigma rules"] --> M
    M --> C["correlations<br>(order, count, time)"] --> I["incidents<br>per computer"] --> R["text, JSON, HTML"]
```

```
$ logavci empire_psexec.zip --rules sigma/rules/windows
4,348 events, 19 alerts, 3 incidents

#1  workstation6.theshire.local  2020-09-20 16:16 UTC  score 448
    Execution > Persistence > Privilege escalation > Stealth > Credential access > Discovery > ...
    [high] PowerShell as a Service in Registry T1569.002 (16:16:56)
        Image: C:\windows\system32\services.exe
        TargetObject: HKLM\System\CurrentControlSet\Services\Updater\ImagePath
```

## Use

```bash
uv sync
uv run logavci Security.evtx                 # also JSON lines, .zip, .tar.gz or a folder
uv run logavci LOG.json --html report.html   # report you can send to someone
uv run logavci LOG.json --rules PATH         # add your own or the public Sigma rules
```

Exit code: 0 nothing found, 1 alerts, 2 error. `--json` gives machine-readable output.

## How well does it work?

Measured on 108 recordings of real attack tools from
[OTRF Security-Datasets](https://github.com/OTRF/Security-Datasets) (about 750,000 events). A
recording counts as detected only if an alert names the **same ATT&CK technique** as its label.
My rules were written while looking at the `dev` half only. The `test` half was run once, after the
rules were frozen.

| Rules | dev (62) | test (46) | test, technique not in dev (23) |
|---|---|---|---|
| Public SigmaHQ rules | 34 (55%) | 26 (57%) | 13 (57%) |
| Mine alone | 20 (32%) | 3 (7%) | 0 |
| Both | 52 (84%) | **29 (63%, 95% CI 49-75)** | 13 (57%) |

What this says:

- **The 84% is not the result; the 63% is.** Rules written for attacks I had seen help with those
  attacks and hardly at all with new ones. That is the known weakness of rule-based detection, and
  the split makes it visible.
- My rules are quiet (about 1 alert per 10,000 events, against about 62 for the public set).
- **Chance level:** if every recording had another recording's label, the public rules would still
  "detect" 3-6% of them, because some rules fire on background activity. I deleted one rule of my
  own for this reason: it fired in 21 of 62 `dev` recordings.
- The set is small, so the difference between 57% and 63% on `test` is within the noise.

### A second test, with logs from somewhere else

The 261 `.evtx` files of [EVTX-ATTACK-SAMPLES](https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES) come from other
people, tools and years. They are labelled only with a **tactic**, an easier question than the technique above, so
these numbers cannot be compared with the first table. Run once, after the rules were frozen.

| Rules | Right tactic | By chance |
|---|---|---|
| Public SigmaHQ rules | 121 (46%) | 16% |
| Mine alone | 8 (3%, CI 2-6) | 0% |
| Both | **125 (48%, CI 42-54)** | 16% |

My rules did not carry over: they add 4 files to what the public rules find. The public rules are flattered here,
because many of them were written with these very samples. Details and the plan: [docs/design.md](docs/design.md).

### A trap on the way

The first run gave the public rules 43% on `dev`. The cause was not the rules: ATT&CK had renumbered
techniques (`T1562.002` became `T1685.001`), the recordings used the 2020 numbers and the rules the
new ones. Both are now translated with MITRE's own "revoked by" records.

## What is supported

- 2,337 of the 2,426 public Windows rules load (96%). The rest need log sources that are not
  covered. They are **reported as skipped**, never half-applied.
- Sigma modifiers: `contains`, `startswith`, `endswith`, `all`, `re`, `cidr`, `windash`, `cased`,
  `base64`, `base64offset`, `wide`, `exists`, `fieldref`, `gt`, `gte`, `lt`, `lte`.
- Sigma correlations: `event_count`, `value_count`, `temporal`, `temporal_ordered`. The built-in ones
  look for password spraying, password guessing, Kerberoasting, remote service installation and
  bursts of discovery commands.

## Limits

- The recordings are short lab sessions. They say nothing about false alarms on a real company
  network.
- Password spraying, password guessing and the discovery burst are covered by unit tests of the
  mechanism, but were not confirmed by a labelled recording here.
- Some public rules may have been written with these same recordings in mind, which would flatter
  the public rule set.
- Some labels are debatable. Recordings were not relabelled to improve the score.
- It does not watch logs live. Damaged `.evtx` records are skipped, and the number is reported.
- Logs are treated as hostile input: archives are read in memory with size limits, and reports
  contain no scripts.

## Repeat the measurement

```bash
uv run python -m logavci.dataset    # downloads about 65 MB into data/
git clone https://github.com/SigmaHQ/sigma data/sigma
git -C data/sigma checkout f4a212d3de9f708b25982eac20488578be00dc20
uv run python -m logavci.evaluate rules data/sigma/rules/windows --out results/both.json

git clone https://github.com/sbousseaden/EVTX-ATTACK-SAMPLES data/evtx-samples
git -C data/evtx-samples checkout 4ceed2f4706daf601c212a8f91c113dd85349a2c
uv run python -m logavci.external rules data/sigma/rules/windows --out results/evtx_both.json
```

## Türkçe özet

Windows olay kayıtlarında saldırı arar: Sigma kurallarını çalıştırır, uyarıları bilgisayar bazında
olaylara birleştirir ve saldırının hangi aşamaya geldiğini gösterir. Gerçek saldırı araçlarının 108
kaydında ölçüldü. Kural yazarken hiç bakılmayan 46 kaydın 29'unda (%63) doğru tekniği buldu; yalnızca
herkese açık kurallarla bu sayı 26'ydı. Fark küçük ve rastlantı sınırları içinde. Başkalarının 261 `.evtx` kaydında
ise kendi kurallarım yalnızca %3 doğru taktik buldu; herkese açık kurallarla birlikte %48.

## Credits

Built with help from Claude (Anthropic) for code and text. Recordings: OTRF Security-Datasets (MIT).
Samples of the second test: EVTX-ATTACK-SAMPLES (GPL-3.0), not included. Public rules: SigmaHQ (Detection Rule License), not included here. ATT&CK data: © The MITRE
Corporation, used under its [terms](https://attack.mitre.org/resources/legal-and-branding/terms-of-use/).

MIT License.
