# Catalogue des expériences RuntimeGuard

Le catalogue regroupe 52 entrées des campagnes d’août et de décembre 2026. Il relie chaque série à son rapport ou à son protocole. Il recalcule des indicateurs de 16 entrées à partir des exports publics. Aucun accès au réseau, à Kubernetes, à un GPU ou à des clés privées n’est requis.

## Utilisation

Depuis la racine du dépôt, avec Python 3.9 ou plus récent et sa bibliothèque standard, exécuter les commandes suivantes. Sous Windows, remplacer `python3` par `python` si nécessaire.

```sh
python3 -B reproduction/catalog.py list
python3 -B reproduction/catalog.py list P1 Q7 CONFIGMAP --json
python3 -B reproduction/catalog.py check
python3 -B reproduction/catalog.py check H0 Q7 Q8 D12 N10 P1
python3 -B -m unittest discover -s reproduction
```

`list` fournit les identifiants. `--json` inclut les chemins des données, le guide et le lien GitHub figé. La colonne `publication` désigne la révision où retrouver les fichiers publiés. Les exécutables mesurés ont leurs propres références.

`check` lit les fichiers de la copie de travail. Avec une extraction Git partielle, utiliser `python3 -B reproduction/catalog.py check --git` pour lire les objets déjà présents dans le commit local `HEAD`. Ce mode ignore les modifications locales et échoue si un objet manque. La commande accepte aussi `--json`. Le code de sortie vaut 0 si tous les contrôles sélectionnés aboutissent, 1 si un fichier requis manque ou une vérification échoue, 2 si la syntaxe ou un identifiant est invalide.

| Libellé | Interprétation |
|---|---|
| `DOC` | Le catalogue renvoie vers un guide. La commande de contrôle vérifie que le document est lisible et non vide. |
| `MESURE` | Un contrôle numérique est disponible pour cette entrée de la liste. |
| `OK` | Les contrôles numériques sélectionnés concordent avec les agrégats attendus. |
| `ÉCHEC` | Lire le motif, la référence et les fichiers avec `--json`. |

## Portée

| Identifiants | Données contrôlées ou guides |
|---|---|
| `V1`, `V1-*`, `REREAD`, `AUGUST` | [Rapport initial](../artifacts/EXPERIMENTS_MASTER_REPORT.md), [relecture](../campaigns/r1-r2-cpu-v2-20261209/historical/README.md) et [H100 d’août](../campaigns/r1-r2-cpu-v2-20261209/review/HCPU/H100-20260810.md). Les mesures GPU d’août relevaient de l’audit. |
| `P`, `T`, `A3`, `E9`, `F1`, `F4`, `B1-OFFLINE`, `CONFIGMAP` | Registres des décisions, effectifs, mises à jour, mesures CPU, écarts historiques et suivi de quatre groupes D1/E4-ID. [Guide du suivi](../campaigns/r1-r2-cpu-v2-20261209/experiments/ConfigMap-20261219/REPRODUCE.md). |
| `CORPUS` | [Reconstruction indépendante du 19 décembre](../campaigns/r1-r2-cpu-v2-20261209/experiments/CORPUS/CORPUS-R1-20261219/README.md). Comptage par catalogue sur les unités classées. Les trois dénominateurs restent distincts et les chiffres V4 d’origine restent indisponibles. |
| `D1-LEAF` | [Attribution au cgroup de la charge](../campaigns/r1-r2-cpu-v2-20261209/experiments/D1/D1-LEAF-20261219/README.md). Comparaison des identifiants mesurés et signés dans 20 paires. Cette série utilise un correctif dédié et reste distincte du suivi ConfigMap. |
| `H0` | [Qualification A11](../campaigns/r1-r2-cpu-v2-20261209/protocol/H100-launch-20261218-A11/README.md). Comptage des rapports, des contrôles et des sorties des deux moteurs. |
| `Q7`, `Q8` | Les cinq moyennes des différences sont recalculées séparément pour les paires pilotes et principales. Q8 porte sur les huit sessions du [périmètre D1 initial](../campaigns/r1-r2-cpu-v2-20261209/review/HCPU/E10-live-20261218-D1/README.md). |
| `D12`, `N10`, `P1` | [D2D, D3 et D4](../campaigns/r1-r2-cpu-v2-20261209/protocol/E10-20261218-D12/README.md), [réseau N10](../campaigns/r1-r2-cpu-v2-20261209/experiments/HCPU/E10-network-20261219-N10/README.md) et [P1](../campaigns/r1-r2-cpu-v2-20261209/experiments/HCPU/E10-owner-P1/README.md). P1 distingue la décision CPU des six cas matériels de P9. |

La colonne `DOC` couvre également les guides des autres essais CPU, les répétitions locales et les projets d’études. Les noms de famille comme `V1-*` servent à décrire la liste. La commande attend des identifiants exacts. La présence d’un plan ne vaut pas résultat. Les unités, les exclusions et les reprises varient selon les protocoles. Les effectifs Q8, D12, N10 et P1 ne doivent pas être additionnés pour conclure à une couverture intégrale d’E10.

## Vérifier les compteurs B1 avant de retenir un essai

Le contrôle complémentaire `b1_counters.py` accepte un ou plusieurs dossiers de la forme `records/<essai>` produits par le collecteur B1-C. Il lit chaque dossier après sa clôture et produit une ligne JSON par tentative. Un échec renvoie `ok=false`, le motif et un code de sortie global de 1. Une reprise conserve son propre identifiant. Le programme ne choisit pas les tentatives à retenir.

```sh
records=campaigns/r1-r2-cpu-v2-20261209/experiments/B1/B1-R2-20261218-C/records
python3 -B reproduction/b1_counters.py --git "$records/B1-029-r2" "$records/B1-034"
B1_CHECK_GIT=1 python3 -B -m unittest discover -s reproduction -p 'test_b1_counters.py'
```

Omettre `--git` pour lire de nouveaux fichiers locaux. Le test d’archive utilise les fichiers présents ou les objets Git locaux avec `B1_CHECK_GIT=1`. Il recalcule les 30 paliers, les 6 essais mixtes et les 9 contrôles d’attribution retenus, puis vérifie séparément le rejet de B1-029, dont la génération de politique a changé. Les tests synthétiques de remise à zéro et de valeurs manquantes sont distincts.

Conserver `SHA256SUMS`, les identités de l’agent et du Pod avant et après la charge, les trois relevés bruts `counters-start.json`, `counters-end.json` et `counters-settled.json`, les rapports T, les commandes et les sorties du générateur. Le contrôle vérifie les empreintes des fichiers lus, la continuité des identités et l’ordre des trois lectures sur l’horloge monotone du worker. Les trois compteurs doivent être explicites, croissants au sens large et identiques aux deux dernières lectures. Un changement de démarrage, de conteneur, d’époque du moniteur ou de génération de politique invalide le calcul. Les empreintes servent à vérifier la cohérence du dossier. La validation des signatures reste indépendante.

* `target_open_attempts` compte les tentatives de la charge sur la cible. A1 exécute la boucle sans cible.
* `pod_file_opens_final` est le cumul des ouvertures du Pod dans le dernier rapport.
* `node_events` contient les différences des compteurs globaux du nœud. Le rapport `node_loss_fraction` vaut ΔDropped / ΔGenerated si ΔGenerated est positif et `null` sinon. Une perte mesurée reste une observation valide.

Ces grandeurs ont des périmètres différents. Aucun excédent fixe n’est retranché. Pour les quatre anciens essais de `B1-OFFLINE`, le compteur final du nœud est absent. Le zéro du récapitulatif ne permet pas de calculer leur taux de perte.

## Refaire une mesure

Pour une répétition historique, conserver les références, les correctifs, le modèle, les images et les jeux de données indiqués dans le guide concerné. [S](../campaigns/r1-r2-cpu-v2-20261209/protocol/S00-R4-20261216-H/manifest.json) et REXT A/B comparent des binaires différents. Les mesures d’une nouvelle version doivent avoir leur propre identifiant et des fichiers de sortie distincts.

Les exports publics permettent des vérifications de cohérence. Les états de signature sont ceux consignés dans les archives. La vérification indépendante des pièces d’origine et la répétition matérielle exigent les éléments privés et le banc correspondant. Pour les essais H100 de décembre, consulter la [qualification du banc](../campaigns/r1-r2-cpu-v2-20261209/review/HCPU/H100-R7-20261217/README.md), la [recette BPF A5/N10](../campaigns/r1-r2-cpu-v2-20261209/protocol/E10-owner-P1/build_p4.py) et les [dépendances OCI](../campaigns/r1-r2-cpu-v2-20261209/protocol/E10-owner-P1/oci_builder.py). Le catalogue ne lance aucune expérience et ne vérifie ni l’attestation en direct ni la disponibilité de ces dépendances.
