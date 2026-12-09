# RuntimeGuard - Protocole de campagne CPU

**Révision de COSE-D-26-06001 | 6 décembre 2026 | Proposition v2 - programmes existants**

**Statut : protocole préparé, aucune nouvelle expérience exécutée.** Ce document couvre R1.4 et les demandes expérimentales liées de R2. Les nombres de répétitions, durées et tailles de VM sont des choix proposés pour cette campagne, pas des exigences chiffrées des reviewers. Une campagne contient plusieurs conditions et répétitions ; le pilote sert à corriger les problèmes avant le gel des mesures.

**Décision de cette version : réutiliser les programmes et scripts existants, avec les compléments nécessaires aux remarques.** Le nouveau service HTTP de la proposition v1 est retiré. Les adaptations ci-dessous restent à implémenter et à exécuter.

## 1. Matériel retenu pour la proposition

**Workers : Azure Standard_D8s_v7, 8 vCPU et 32 Gio chacun.** Microsoft décrit cette série avec le processeur Intel Xeon 6 6973PC (Granite Rapids), x86-64 [S1]. Le modèle effectivement exposé, la topologie CPU et la fréquence observée seront enregistrés sur les VM ; les fréquences turbo du catalogue ne sont pas une fréquence garantie pendant les essais.

| Rôle | Nb. | Taille | Ressources par VM | Utilisation |
|---|---|---|---|---|
| Control plane | 1 | D4s_v7 | 4 vCPU, 16 Gio | API Kubernetes, etcd et operator ; pas de workload testé |
| Workers identiques | 2 | D8s_v7 | 8 vCPU, 32 Gio | Programmes de test existants, agent, enforcement et collecte |
| Pilotage et vérification | 1 | D4s_v7 | 4 vCPU, 16 Gio | Orchestration, listeners TCP contrôlés, vérificateur et collecte externe |

**Total proposé : 4 VM, 24 vCPU et 96 Gio.** Région cible : eastus2, comme la campagne historique. Disponibilité du SKU, quota, coût et configuration réseau restent à vérifier avant toute création.

Le manuscrit et l'environnement F5 décrivent un control plane D2s_v7 et un worker D2s_v7 de 2 vCPU/8 Gio [M, A1]. Conserver la famille facilite la continuité du dispositif, sans rendre les nouveaux chiffres directement interchangeables avec les anciens. Les nouvelles mesures auront un identifiant et un environnement distincts.

Deux workers sont une recommandation pour vérifier le comportement sur deux nœuds et la recréation sur un autre nœud. Les reviewers ne les imposent pas. Les comparaisons principales sont appariées sur le même worker ; le worker est enregistré comme facteur de bloc. Le nombre de nœuds ne change pas au milieu d'une comparaison de population.

**Environnement à figer.** Kubernetes autogéré sur VM, containerd, cgroup v2, même OS, même noyau, même CNI, mêmes limites et mêmes disques sur les deux workers. Partir de la configuration archivée (Ubuntu 22.04.5, noyau 6.8.0-1064-azure, Kubernetes 1.30.14) si elle est reproductible et compatible avec le comparateur ; sinon figer et documenter le remplacement avant le pilote. Pas de changement de version entre conditions. BPF-LSM doit être actif et ses attachements vérifiés.

<!-- PAGEBREAK -->

## 2. Programmes existants et conditions communes

**Base conservée : les opérations exec, fichier et réseau du dépôt archivé.** Elles correspondent aux restrictions sur les programmes lancés, les fichiers accessibles et les destinations sortantes. Le protocole complète leurs scénarios et mesures, sans nouvelle application métier.

- **G2 / g1-runner :** conserver les probes ALLOW/DENY, compléter les contrôles d'effets ; ajouter profils distincts, concurrence, transitions et variantes R2.4 [A7].
- **F / perf-workload :** réutiliser les boucles de charge et les contrôles F5 ; ajouter un profil combinant les classes, les compteurs nécessaires et une destination réseau configurable avec listener actif [A3].
- **B, C, D et E :** réutiliser les scripts d'observation, révocation, recréation et population, avec les horodatages et contrôles manquants [A4-A6, A8].

Deux rôles utilisent les mêmes exécutables avec des décisions signées et permissions distinctes. Les tentatives interdites visent une seule ressource à la fois. Les mesures de coût utilisent des opérations autorisées ; les violations sont évaluées séparément. Les opérations s'exécutent dans les Pods mesurés pour utiliser leur cgroup. La VM auxiliaire pilote les essais et reçoit les connexions/preuves ; elle ne produit pas à distance les syscalls du Pod.

**Portée retenue pour R1.4.** Mesurer le système complet sur ces charges contrôlées, justifier les opérations et discuter explicitement leur représentativité limitée. Le reviewer admet cette discussion comme alternative à l'ajout d'un workload applicatif représentatif [M]. Les résultats ne seront pas présentés comme une mesure de performance d'une application de production. Les nouveaux tests de sécurité restent nécessaires.

| Condition | Configuration | Interprétation |
|---|---|---|
| Référence | Mêmes programmes, opérations et protections natives, sans RuntimeGuard ni Tetragon | Coût de référence de la charge contrôlée |
| Tetragon | Permissions communes vérifiées ; observation et refus configurés pour le périmètre comparé | Coût d'un outil existant sur les fonctions communes |
| RuntimeGuard complet | Décisions signées, vérification/activation, BPF-LSM, collecte, agrégation, signature, publication et vérification externe | Coût du déploiement évalué ; distinguer activation et régime établi |

**Comparateur proposé : Tetragon.** Figer version, images et politiques au pilote. Les anciens scripts d'observation ne suffisent pas. Vérifier les règles communes et le refus avant effet ; un signal de terminaison seul ne suffit pas toujours [S2-S4].

Exécuter les outils séparément ; vérifier l'absence de hooks, maps et processus résiduels. Conserver les protections natives identiques et documenter les événements collectés. Les preuves signées de RuntimeGuard n'ont pas d'équivalent présumé dans Tetragon. Une politique qui suit les labels d'un nouveau Pod applique sa propre sémantique ; cela n'est pas, à soi seul, un défaut.

Pour G2 et la recréation demandés par R2.7, appliquer les mêmes opérations aux deux outils. Le comparateur conserve ses mécanismes normaux de filtrage et d'identité, dont les hooks runtime nécessaires [S4]. Distinguer fonctions communes et continuité d'autorisation propre au protocole RuntimeGuard.

<!-- PAGEBREAK -->

## 3. Matrice de la campagne

| Bloc | Essais et mesures | Commentaires couverts |
|---|---|---|
| 1. Permissions et couverture | Probes G2 enrichies : permissions mixtes, rôles, concurrence et variantes syscall ; retour système et effet protégé | R1.4 ; R2.3-4 |
| 2. Transitions | Retrait/réattribution d'une permission, révocation, recréation à nom identique ; UID, cgroup, génération et délais | R1.4 ; R2.2, 7, 11 |
| 3. Coût complet et comparaison | Référence, Tetragon et RuntimeGuard complet ; débit, latences, erreurs, ressources et preuves | R1.4 ; R2.7 |
| 4. Facteurs de charge | Population, fréquence de mises à jour et débit d'événements variés séparément | R1.4 ; R2.12 |
| 5. Perte d'événements | Charge progressive, perte réelle, preuve de l'intervalle concerné et verdict INCOMPLETE ; contrôle du décalage 26 | R1.4 ; R2.10 |
| 6. Coût d'observation | Mesures exec et opérations induites, contrôles ciblés et profilage des composants | R2.13 ; interprétation de R1.4 |

### Bloc 1 - Contrôles fonctionnels

Pour les opérations permises, vérifier le résultat de la probe. Pour un refus, vérifier que l'opération ciblée a été tentée, que le retour correspond au refus attendu et que l'effet protégé est absent. Une dépendance manquante, un listener absent ou un refus d'un autre mécanisme ne prouvent pas l'enforcement RuntimeGuard. Les listeners des destinations autorisées et interdites sont actifs.

Une opération correctement refusée reste une tentative de violation. Vérifier séparément la validité de la preuve et l'état de conformité attendu ; ne pas exiger authorized_and_compliant=true dans un scénario contenant des violations.

| Surface | Variantes demandées par R2.4 |
|---|---|
| Fichiers | Chemin direct, lien symbolique, lien physique, bind mount préparé par le dispositif, openat relatif |
| Exécution | execve, execveat, memfd_create suivi de fexecve |
| Réseau | TCP/IPv4, UDP connecté, UDP sendto, IPv6 ; sockets raw si les capacités déclarées le permettent |

Prévoir un contrôle positif sans la restriction étudiée pour chaque variante. Préciser si l'identité protégée est un chemin ou un objet fichier. Les cas non couverts sont rapportés comme tels ; leur observation n'impose pas de développer de nouveaux mécanismes. Les probes résident dans le programme du Pod ou ses enfants, afin qu'un refus du chemin kubectl exec ne masque pas l'opération visée.

### Bloc 2 - Transitions et fenêtres

Conserver une charge pendant le retrait puis le rétablissement d'une permission, avec de nouvelles décisions valides et des générations suivies. Ce n'est pas le patch d'une politique P contraire à D du test historique de falsification. Consigner les accès traversant chaque transition sans supposer de bascule atomique.

Recréer le Pod avec le même nom et un nouveau UID, sur le même worker puis sur l'autre. Observer le rattachement et le comportement avant/après une nouvelle autorisation. L'absence de transfert de D ne signifie pas automatiquement un blocage du nouveau cgroup. Une courte condition sans launcher caractérise le démarrage sans coopération avec un oracle extérieur aux événements eBPF.

<!-- PAGEBREAK -->

## 4. Mesures, charge et répétitions

**Choix initiaux de protocole.** Les paramètres de charge sont fixés après un pilote distinct des résultats. Les valeurs proposées ci-dessous ne sont pas des minima prescrits par le journal. Prévoir dix répétitions indépendantes des scénarios fonctionnels, avec les cas directs et leurs variantes ; aucune affirmation de couverture universelle ne découle de ce nombre.

**Comparaison sur charge contrôlée.** Dix Pods exécutant les programmes existants adaptés (cinq par rôle), tous sur le worker mesuré. Trente blocs contenant les trois conditions, dans un ordre randomisé et équilibré ; quinze blocs par worker. Les conditions d'un même bloc utilisent le même worker. Pour chacune : 60 s de stabilisation, puis 180 s mesurées. Les changements de configuration et contrôles d'attachements sont hors chronométrage. Conserver toutes les preuves, y compris les publications manquantes ou tardives.

Utiliser le même profil d'opérations, les mêmes cibles et le même débit offert. Définir un lot mixte et ses proportions avant les mesures. Enregistrer tentatives, opérations réussies, refus attendus et erreurs inattendues par classe, débit achevé, temps muraux des lots, CPU par opération/lot, mémoire et throttling. Les percentiles éventuels portent sur des lots définis, pas sur des requêtes HTTP. Le pilote fixe une charge soutenue réalisable par les trois configurations.

Les boucles de génération tournent dans les Pods : leur CPU appartient au workload et reste comparable entre conditions. Suivre séparément la VM de pilotage, les listeners et le vérificateur. Leur capacité ne doit pas limiter les mesures. Une connexion refusée faute de listener ne constitue pas une opération réseau autorisée réussie.

Rapporter séparément worker actif, second worker et control plane. Inclure operator et publication API dans le coût du déploiement, avec le même périmètre entre conditions. Le coût inactif du second agent est identifié ; il n'est pas ajouté silencieusement au coût d'un seul workload.

**Population.** N = 1, 10, 50, 100 Pods actifs, cinq répétitions par niveau, chacune avec 60 s de stabilisation et 180 s mesurées ; placement fixé sur un worker pour la courbe de densité. Garder un débit agrégé constant, réparti entre les Pods, et vérifier leurs compteurs d'opérations. Compléter N = 100 par une répartition 50/50 sur deux workers, rapportée séparément. Ne pas confondre nombre de Pods, nombre de nœuds et débit total.

**Mises à jour.** Dix Pods, débit d'opérations constant ; trois niveaux initiaux proposés : 0, 1 et 5 mises à jour valides/s au total. Ajuster ces niveaux au pilote, puis les figer. Cinq répétitions de 180 s par niveau après stabilisation. Consigner débit soumis/appliqué, générations sautées ou en attente, délais, ressources et preuves. Un niveau qui sature ou échoue reste un résultat, sans être présenté comme débit soutenable.

**Débit d'événements et perte.** À population fixe, reprendre les débits B1 comme points de départ, puis augmenter le débit réellement atteint et ajouter des rafales jusqu'à perte observée ou limite matérielle identifiée. Confirmer les conditions retenues par cinq répétitions. Le buffer archivé vaut 1 Mio ; enregistrer la taille effective du nouveau déploiement [A4]. Si aucune perte normale n'est atteinte, une réduction du buffer ou un ralentissement contrôlé du consommateur est un test de défaillance séparé, clairement étiqueté.

**Coût exec.** Trente blocs ciblés réutilisant les contrôles utiles du chemin audit et de F5, sur ce même environnement. Compter les ouvertures de fichiers et autres opérations induites par un exec ; profiler hors mesures principales la collecte, l'agrégation, la signature et la publication. Distinguer CPU du processus, CPU système et latence murale. Les anciennes valeurs 75,69 et 11,31 microsecondes proviennent de chemins/configurations différents : ne pas les additionner, ni promettre leur reproduction numérique sur 8 vCPU.

Calculer les différences appariées et intervalles de confiance sur les blocs, avec stratification par worker. Les opérations d'un bloc ne sont pas autant de répétitions indépendantes ; deux VM ne représentent pas toute la population Azure. Les séries à cinq répétitions restent descriptives ; élargir uniquement si le pilote identifie une précision insuffisante.

<!-- PAGEBREAK -->

## 5. Vérifications avant le gel des mesures

**1. Remplacement de règles.** ApplyPlan écrit la configuration et les nouvelles règles mais ne purge pas, dans cette fonction, les anciennes clés absentes du nouveau plan [A2]. Vérifier le chemin complet, corriger ce qui est nécessaire au retrait effectif des permissions, puis tester le retrait avant les mesures de mises à jour. Ne pas annoncer une transition atomique si elle ne l'est pas.

**2. Conflits de règles.** Le code archivé ajoute les règles exec DENY puis ALLOW, alors que des commentaires décrivent une priorité inverse [A2]. Définir/rejeter les conflits ou corriger la sémantique si elle est revendiquée. Des permissions mixtes n'exigent pas des règles contradictoires ; ne pas élargir la campagne à une refonte du langage de politique.

**3. Mesure CPU concurrente.** perf-workload additionne des fenêtres getrusage globales superposées [A3]. Mesurer une fenêtre globale ou des processus indépendants, puis vérifier le compteur. Harmoniser aussi les débits : le champ individuel utilise les tentatives, l'agrégat concurrent les réussites. Déclarer le dénominateur de chaque coût CPU. Réexaminer les valeurs historiques concernées sans les remplacer silencieusement.

**4. Configuration effective.** Archiver uname, lscpu, noyau/configuration, cgroup v2, liste LSM avec bpf, programmes et liens attachés, modes, tailles des maps/buffers, règles et cgroups testés. Désactiver les ablations de benchmark pour mesurer le système complet. Figer commit propre, patch d'instrumentation éventuel, digests d'images, manifests, versions et graine de randomisation.

**5. Capacité et observabilité.** Vérifier les places kubelet et les ressources pour 100 Pods plus système et recréations transitoires ; contrôler le nombre réellement actif dans la fenêtre. Un échec de scheduling reste enregistré. Vérifier horloges, accès au registre, absence d'arrêt programmé et capacité du générateur. L'instrumentation légère est identique entre conditions ; les diagnostics lourds sont séparés.

**6. Résultats des probes.** side_effect_observed est actuellement déduit du succès local [A7]. Compléter les observations par les traces des listeners et les données attendues. Distinguer refus d'exécution et code de sortie : /bin/false peut s'exécuter puis sortir avec le code 1. Le succès d'une probe initiale ne remplace pas le contrôle des règles du cgroup.

**Révocation : horodatages à recueillir dans les mêmes cycles.** Demande et acquittement de suppression, réception par l'agent, début/fin des mises à jour, première tentative refusée si elle existe et dernière tentative réussie, IssuedAt, succès de publication API, réception et verdict du vérificateur. Sinon rapporter l'absence de refus dans la fenêtre. Faire dix cycles par configuration retenue de polling/watch. Les tentatives sont de nouvelles opérations ; cela ne prétend pas fermer des connexions ou des descripteurs déjà ouverts. Le délai jusqu'au premier refus dépend aussi de la cadence des probes.

Utiliser une horloge monotone pour les intervalles sur un même nœud ; mesurer l'incertitude d'horloge entre machines. Archiver LastAuthorizationSync et réappraiser l'objet ancien ainsi que la première preuve révoquée. Une fraîcheur de 15 s ne constitue pas une borne depuis la révocation.

**Perte : collecter toutes les preuves successives.** Le verdict INCOMPLETE dépend de l'intervalle concerné ; lire seulement la dernière preuve après la rafale peut manquer le verdict [A4]. Isoler les pertes des violations de politique. Instrumenter séparément le wrapper pour déterminer les opérations hors boucle et vérifier l'origine du décalage de 26 événements ; l'archive le décrit comme inexpliqué [A4].

Après le pilote, geler le protocole et les binaires. Une ambiguïté de configuration ou un changement de code impose de suspendre les mesures concernées. Un résultat négatif valide est conservé et discuté ; il ne devient pas un motif d'exclusion.

<!-- PAGEBREAK -->

## 6. Réutilisation, livrables et ordre d'exécution

### Réanalyses à effectuer avant de relancer

- **A3 / R2.9 :** récupérer les comptes et les exclusions existantes ; les séries donnent 5/5, 50/50 et 238/250 observations exploitables. Le motif des douze exclusions signale l'absence du résultat attendu du launcher, pas une preuve suffisante de son comportement réel. Expliquer les marges longues avec les traces disponibles ; capturer les étapes readiness/release dans la nouvelle instrumentation si nécessaire [A5].
- **E4 / R2.12 :** les trois fichiers contiennent chacun 100 enregistrements convergés et 100 objets de preuve. Cela doit être distingué de la preuve que 100 workloads ont exécuté toute une charge soutenue. Conserver les effectifs réels, la faible activité et la limite E1 à 85 lors d'une répétition [A6].
- **D1 et G2 :** conserver les résultats déjà obtenus et leurs modes. Le D1 historique est en audit ; le nouveau scénario comparatif sous activité sera un résultat distinct.
- **Watch :** documenter le type et les paramètres du code réellement exécuté dans C2. Ne pas attribuer automatiquement la configuration du dernier commit au binaire historique.

### Ordre proposé

1. Réanalyse des archives, corrections strictement nécessaires et instrumentation.
2. Vérification du matériel/configurations et pilote court commun à tous les blocs.
3. Gel du protocole, des binaires et des politiques après les contrôles fonctionnels.
4. Exécution du lot mesuré : sécurité/transitions, comparaison, facteurs de charge, diagnostic coût et perte. Vérifier après chaque bloc que les fichiers attendus sont présents.
5. Analyse, réponse point par point et modifications ciblées des sections 7, 8, 9 et 11 ; justifier les opérations et expliciter la limite des charges contrôlées. Vérifier résumé, introduction, conclusion, figures et tableaux.

Le bloc principal de comparaison représente 30 x 3 x 240 s = **6 h** de stabilisation et mesure, hors installations, changements de configuration, contrôles et autres blocs. Ce calcul ne constitue pas une promesse de durée totale. Prévoir les reprises par bloc identifiées dans le journal ; conserver tous les essais et erreurs.

### Données obligatoires à conserver

Par tentative : identifiant d'essai, worker, rôle, Pod UID, cgroup, décision, génération, opération/variante, cible, retour système, effet observé et horodatages. Par bloc : compteurs par classe, composition des lots, débit offert/achevé, temps, CPU/mémoire, pertes, workloads actifs, décisions et politiques, maps, toutes les preuves et verdicts. Fournir résultats bruts, scripts, statistiques et critères d'exclusion prédéfinis.

**H100 : clarification rédactionnelle uniquement dans ce plan.** R1.4/R2.14 n'imposent ni nouveau GPU, ni liaison cryptographique hardware/runtime à implémenter. Cette campagne CPU ne crée aucune garantie matérielle pour la clé de signature. Les autres remarques rédactionnelles de R2 restent à traiter séparément.

### Sources et éléments vérifiés

- **[M]** Manuscrit transmis : RuntimeGuard_R1_1_R1_2_R1_3_journal, sections 7-11 ; commentaires R1/R2 fournis dans la conversation.
- **Archive commune [A]** : Zenodo v1.0.0, DOI https://doi.org/10.5281/zenodo.22945789 ; arbre Git bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4. Les chemins suivants sont relatifs à la racine de cette archive.
- **[A1]** artifacts/bpf_lsm_enforcement_overhead/environment.txt et README.md.
- **[A2]** ebpf-agent/internal/loader/loader.go ; ebpf-agent/internal/policy/policy.go ; artifacts/experiments/bpf-lsm-20260815-phased/summary.md.
- **[A3]** operator/cmd/perf-workload/main.go ; artifacts/experiments/performance/environment.json et summary.md.
- **[A4]** ebpf-agent/bpf/agent.bpf.c ; artifacts/experiments/observation-completeness/summary.md ; chemin de publication de l'agent.
- **[A5]** artifacts/experiments/closure/ ; **[A6]** artifacts/experiments/scale/.
- **[A7]** operator/cmd/g1-runner/main.go ; **[A8]** artifacts/experiments/revocation/ et pod-recreation/.
- **[S1]** Microsoft Learn, Dsv7 sizes series, consulté le 6 décembre 2026 : https://learn.microsoft.com/en-us/azure/virtual-machines/sizes/general-purpose/dsv7-series
- **[S2]** Tetragon, Enforcement : https://tetragon.io/docs/concepts/enforcement/
- **[S3]** Tetragon, Hook points : https://tetragon.io/docs/concepts/tracing-policy/hooks/
- **[S4]** Tetragon, Kubernetes Identity Aware Policies : https://tetragon.io/docs/concepts/tracing-policy/k8s-filtering/
