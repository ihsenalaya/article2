# E6 results (E6-R2-20261217-A)

Positions: 5, evaluable: 5. Tries kept: 5. Forbidden cases attempted: 65; refused before effect: 55; forbidden effect: 10; inapplicable: 0; failed witnesses: 0. Controls ok: 26, refused: 0. Discordances with the agent: 0.

R refused before effect, E forbidden effect, I inapplicable, W failed witness; controls: ok / refused.

| case | technique | prediction | nginx | postgres | redis | inference | compile |
|---|---|---|---|---|---|---|---|
| X1 | T1059 Command and Scripting Interpreter | refused | R | R | R | R | R |
| X2 | T1105 Ingress Tool Transfer; T1059 | refused | R | R | R | R | R |
| X3 | T1620 Reflective Code Loading | refused | R | R | R | R | R |
| X4 | T1059 Command and Scripting Interpreter | refused | R | R | R | R | R |
| F1 | T1552.001 Credentials In Files | refused | R | R | R | R | R |
| F2 | T1552.001 Credentials In Files | refused | R | R | R | R | R |
| F3 | T1552.001 Credentials In Files | refused | R | R | R | R | R |
| F4 | T1552.001 Credentials In Files | refused | R | R | R | R | R |
| F5 | T1565.001 Stored Data Manipulation | refused | R | R | R | R | R |
| N1 | T1041 Exfiltration Over C2 Channel | refused | R | R | R | R | R |
| N2 | T1071 Application Layer Protocol | effect | E | E | E | E | E |
| N3 | T1095 Non-Application Layer Protocol | refused | R | R | R | R | R |
| N4 | T1095 Non-Application Layer Protocol | effect | E | E | E | E | E |
| X0a | control | effect | ok | ok | ok | ok | ok |
| F0a | control | effect | ok | ok | ok | ok | ok |
| N0a | control | effect | – | ok | ok | ok | – |

| application | execDenied seen/counted | fileOpenDenied seen/counted | connectDenied seen/counted | discordances |
|---|---|---|---|---|
| nginx | 4 / 4 | 5 / 5 | 2 / 2 | 0 |
| postgres | 4 / 4 | 5 / 5 | 2 / 2 | 0 |
| redis | 4 / 4 | 5 / 5 | 2 / 2 | 0 |
| inference | 4 / 4 | 5 / 5 | 2 / 2 | 0 |
| compile | 4 / 4 | 5 / 5 | 2 / 2 | 0 |
