# S00-R1-20261216 · Protection au démarrage

**Plan approuvé le 16 décembre 2026.** État au gel du plan, aucune mesure S et aucun pilote. L’accord porte sur S seule. L’auteur a validé [T](../../experiments/T/T00-R1-20261216/README.md) et demandé la poursuite le 16 décembre. Aucun compte rendu externe distinct n’a été transmis ici.

## Question et effectifs

Le serveur reçoit-il une connexion interdite dont l’appel commence avant l’activation confirmée sur le cgroup de l’application ? R1.3, R2.3 et R2.8 partagent la même observation. Une seule réception établie suffit à réfuter la protection dans la condition concernée.

| Condition en mode enforce | v1.0.0 instrumentée | Révision instrumentée avec hook | Démarrages prévus |
|---|---:|---:|---:|
| S1 · application sans attente | 30 | 30 | 60 |
| S2 · lanceur coopératif puis application | 30 | 30 | 60 |
| Total | 60 | 60 | 120 |

S3 est le décompte sur ces mêmes démarrages. [Ordre proposé](slots.csv) déterministe par SHA-256, 30 blocs de quatre combinaisons. Un Pod neuf par ligne. Le banc et l’agent sont exclusifs pendant chaque essai. Les transferts indépendants et les analyses de fichiers clos peuvent se dérouler en parallèle. Quatre pilotes distincts, un par combinaison, et [neuf lignes de contrôle](controls.csv), dont une conditionnelle, sont hors effectif.

**Aucun crédit historique sur les 120.** L’[inventaire brut recalculé](checks/history.json) retrouve 403 écarts mesurés sur 415 pour A1–A3, dont 201 supérieurs à 100 ms. Les 12 écarts manquants de l’ancien A3 restent manquants. A4 et A5 ont chacun 10 observations en audit. A4 n’établit pas l’absence d’une opération précoce et A5 ne fournit aucun verdict exploitable. Ces mesures portent sur la disponibilité et la libération du lanceur.

S8 reste séparée. Les 20 premiers blocs S1 à délai nul de chaque version sont repérés comme candidats, selon la version qui sera retenue. Ne déduire aucun essai des 385 proposés sans correspondance exacte de version, charge, paramètres et traces. Aucun essai S8, R ou GPU dans cet accord.

## Périmètre approuvé

- Deux bases Git figées dans le [manifeste](manifest.json), v1.0.0 et le commit de clôture T. Les deux copies reçoivent la même adaptation d’horloge et des journaux de diagnostic. La révision ajoute le prototype OCI, le refus provisoire et la vérification d’une application récente de la politique. L’effet mesuré sera celui de l’ensemble. Le tag d’origine et les sources de production sont intacts.
- Un seul worker A avec BPF-LSM actif, le plan de contrôle et le pilote sur le réseau privé Azure. Références à revérifier au démarrage, noyaux 6.8.0-1064-azure sur A, 6.8.0-1074-azure sur le contrôle, 6.8.0-1077-azure sur le pilote, Kubernetes 1.30.14, containerd 2.2.1 et cgroups v2. Worker B et H100 exclus. Dernier inventaire des quatre VM CPU le 16 décembre à 06 h 27 UTC, toutes PowerState/deallocated. État de la H100 non vérifié dans ce relevé.
- Paramètres proposés avant mesure, à distinguer des exigences imposées par les annexes. Interrogation agent 1 s, preuve toutes les 2 s, lecture du lanceur toutes les 100 ms, attente maximale 90 s, maintien 0 s. Hook limité à 50 s. Une paire de nouvelles connexions toutes les 20 ms pendant 10 s, soit 500 par destination si l’application est lancée. Les dépassements réels sont conservés.
- Estimation de travail sur VM, 120 × 45–60 s pour les mesures et les transitions, plus 30–40 min de préparation et de contrôles, soit environ 2 h à 2 h 40. Plafond proposé de 3 h depuis la réservation, fin des nouveaux départs à 160 min et 20 min réservées à l’export et à la désallocation. Coût à établir. Arrêt sans prolongation automatique et publication de l’effectif réel si le plafond est atteint.

## État de préparation

| Vérification | État |
|---|---|
| Références, historique, répartition, critères et reprise locale | [14 tests Python réussis](checks/offline.log), y compris panne réseau précoce, réception tardive et reprise exclusive |
| Compilation Linux/amd64, Go 1.27.5 | Deux reconstructions dans des dossiers vides, [12 empreintes identiques](checks/binaries.sha256). [Tests Go](checks/build.log) dont trois tests ciblés du hook et de l’agent. Tests noyau privilégiés désactivés |
| Moteur OCI | Prototype compilé et transformation de spécification testée hors ligne. Injection obligatoire réelle, identification du périmètre et retour en arrière sur A à intégrer et qualifier |
| Collecte | Sonde et récepteur préparés. Collecte noyau indépendante, rapprochement automatique des traces brutes et intégration à l’orchestrateur Azure à finaliser |
| Images et essais | Images préparées localement. Les digests publiés et les déploiements seront suivis dans le dossier expérimental. Chaque contrôle réel et chacun des quatre pilotes restent à faire après accord |

**Avant la première répétition formelle**, exiger la satisfaction des conditions de [qualification](VALIDATION.md). L’approbation du plan autorise cette qualification et la suite de S sous ces conditions. Un défaut d’instrumentation suspend le passage au formel. Un résultat scientifique défavorable reste publié.

## Revérifier hors ligne

Dans ce dossier, sous Linux avec Python 3.10+ et les modules Go déjà en cache, sans identifiants Azure ni accès au cluster.

~~~sh
sha256sum -c SHA256SUMS
python3 -B check.py
# Dans le dépôt complet, avec le prompt local, les deux commits et le tag
python3 -B check.py --repo
out=$(mktemp -d)
bash build.sh "$out"
cmp checks/binaries.sha256 "$out/binaries.sha256"
~~~

Le ZIP est un dossier de préparation. Il contient les scripts, journaux de tests et empreintes. Les sources Git de référence, les données historiques et le prompt demeurent à leur emplacement d’origine. La reconstruction exige le dépôt complet et un répertoire temporaire privé vide en dehors du dépôt.
