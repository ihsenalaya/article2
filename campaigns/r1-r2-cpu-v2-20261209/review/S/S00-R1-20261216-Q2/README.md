# Revue indépendante de S00-R1-20261216-Q2

**Série partielle, reprise suspendue.** [Compte rendu](../../../experiments/S/S00-R1-20261216-Q2/README.md) et [incident S-063](../../../experiments/S/S00-R1-20261216-Q2/incident.md). L’[autorisation initiale](../../../experiments/S/S00-R1-20261216-Q2/qualified.json) précède l’échec SC09. Les 63 démarrages donnent 62 contrôles complets et un effet défavorable démontré malgré l’échec du nettoyage. Les 57 créneaux suivants n’ont pas été exécutés.

## Reproduction publique

Sous Linux, à partir de la racine d’une extraction Git conservant les octets et les fins de ligne LF, avec Python 3.10.12, cryptography 48.0.1, Matplotlib 3.10.9 et sha256sum. La comparaison de la figure à l’octet près dépend de la pile de rendu et des polices. Utiliser un répertoire temporaire accessible en écriture. Aucun accès au cluster ni jeton requis.

~~~sh
cd campaigns/r1-r2-cpu-v2-20261209/experiments/S/S00-R1-20261216-Q2
env -u PYTHONPATH python3 -B review.py
~~~

[Rejeu vérifié](../../../experiments/S/S00-R1-20261216-Q2/public-replay.log) depuis l’export GitHub [14db739](https://github.com/ihsenalaya/article2/tree/14db7390fe693e8962e5922cd4d1a5f24c0af0da/campaigns/r1-r2-cpu-v2-20261209/experiments/S/S00-R1-20261216-Q2). Le programme exécute les 14 tests du plan et les 15 régressions, refait les quatre qualifications, contrôle les empreintes et les signatures T, rejoue les 62 essais vérifiés puis S-063 séparément et reconstruit les tableaux et la figure. Le contrôle public des décisions D utilise les données de dérivation et les empreintes. L’auteur doit disposer des archives chiffrées pour répéter la vérification des jetons signés privés. Ne jamais les inclure dans les échanges de revue.

Les [deux reconstructions de l’agent](../../../experiments/S/S00-R1-20261216-Q2/followup/rebuild.log) exigent le dépôt complet, son tag v1.0.0 et le cache Go. Dans le même dossier, exécuter `bash followup/rebuild.sh`. L’archive de revue seule permet le rejeu Python. Elle ne contient pas tout l’historique Git.

## Points de contrôle

1. Lire le [plan](../../../protocol/S00-R1-20261216/README.md), les [critères](../../../protocol/S00-R1-20261216/VALIDATION.md), les [modifications](../../../experiments/S/S00-R1-20261216-Q2/method.md) et les [pilotes initiaux](../../../experiments/S/S00-R1-20261216/README.md). Distinguer les deux numérotations. Vérifier les sept EINTR du pilote 03, le faux départ de capture du 04, la feuille 10542 du 05 et les 20 règles du 07 initial.
2. Examiner les [pilotes Q2](../../../experiments/S/S00-R1-20261216-Q2/analysis/qualification.csv), le créneau 06 sans application, les témoins SC01 à SC09 et les empreintes réellement présentes dans les Pods. En S2 comparer les chronologies des pilotes Q2 03, 04, 07 et 08. Ne jamais inférer le processus depuis le seul cgroup représentatif de T.
3. Rapprocher [journal](../../../experiments/S/S00-R1-20261216-Q2/ledger.jsonl), [créneaux](../../../experiments/S/S00-R1-20261216-Q2/analysis/slots.csv), [attribution](../../../experiments/S/S00-R1-20261216-Q2/analysis/trials.csv), [intervalles](../../../experiments/S/S00-R1-20261216-Q2/analysis/events.csv), [traces](../../../experiments/S/S00-R1-20261216-Q2/records/) et [résultats](../../../experiments/S/S00-R1-20261216-Q2/analysis/summary.csv). Vérifier S-049, la collision de S-054 et les trois lectures de S-063. Distinguer les 1 311 réceptions interdites des 31 démarrages touchés. Vérifier séparément les coûts de démarrage.
4. Examiner le conflit de mise à jour après écriture effective sur 48218. Le second correctif a seulement été testé localement. Toute conclusion sur sa qualification réelle doit rester en attente. L’expérience suivante et toute nouvelle session Azure exigent une décision de l’auteur.
