# PROMPT CODEX — RuntimeGuard : campagne expérimentale R1/R2 de bout en bout

## 1. Mission et périmètre impératif

Tu es chargé de réaliser intégralement la campagne expérimentale CPU de révision de l'article **RuntimeGuard: Authorization Continuity and Runtime Evidence in Kubernetes**, manuscrit **COSE-D-26-06001** soumis à *Computers & Security*.

Tu dois prendre en charge le travail de bout en bout : réanalyse des archives, préparation et adaptation minimale du code, tests sur mon PC avec kind, infrastructure Azure, pilote, gel du protocole, exécution de la totalité des blocs, collecte des données, analyse statistique, figures et tableaux, dossier de reproductibilité, éléments pour le manuscrit et la réponse aux reviewers, publication des modifications dans le dépôt Git, puis arrêt des ressources Azure devenues inutiles.

**La roadmap V2 intégrale figure en annexe de ce fichier. Elle est la source de vérité pour le contenu scientifique de la campagne. Ne modifie pas cette roadmap : ne supprime, ne remplace et n'ajoute aucune expérience. Respecte ses six blocs, les conditions, les mesures, le matériel, les répétitions et les durées, ainsi que l'ordre prévu.** Les ajustements explicitement autorisés par la roadmap au stade du pilote doivent être justifiés, documentés et figés avant les mesures. Aucun autre écart ne peut être décidé de ta propre initiative. Les consignes d'exécution ci-dessus et ci-dessous complètent la roadmap pour la validation locale, l'usage des ressources, la gestion Git et la qualité des livrables ; elles ne constituent pas une extension des contributions scientifiques.

Le dépôt de travail est `https://github.com/ihsenalaya/article2`. L'archive scientifique historique est Zenodo v1.0.0, DOI `10.5281/zenodo.22945789`, commit de référence `bd26492b78b6b5d469f06a7aa07e2cf3152eeaa4`. Conserve cette archive et les résultats historiques intacts. Vérifie le dépôt local, ses instructions et son état réel avant de travailler ; ne suppose pas que HEAD est identique au commit archivé. Utilise les versions les plus récentes du manuscrit révisé et des notes R1/R2 lorsqu'elles sont disponibles ; distingue leurs informations du protocole de campagne. Ne traite pas les deux articles ou les projets voisins comme des sources de RuntimeGuard.

**Règle absolue : ne rien inventer, ne rien contourner, ne rien masquer.** Aucun résultat fictif, estimé, extrapolé, simulé ou généré pour remplir une case ne peut être présenté comme une mesure. Une fonctionnalité absente, un refus manquant, une erreur ou une saturation valide doit être documenté tel quel. Ne transforme pas une hypothèse en garantie démontrée. N'essaie pas d'obtenir artificiellement un résultat favorable en changeant les conditions, les exclusions, les métriques ou le code après avoir vu les résultats.

Tu es autorisé à réaliser les adaptations nécessaires prévues dans la roadmap, à créer et utiliser les ressources de campagne sur mon abonnement Azure avec les précautions ci-dessous et à pousser tes modifications vers le dépôt Git. Travaille de façon autonome sur ce périmètre. Si un prérequis indispensable manque, si un accès est absent, si un choix non prévu est nécessaire, si une dépense dépasse le périmètre autorisé ou si une incohérence scientifique est bloquante, documente précisément le problème et demande mon arbitrage sur ce point. Ne demande pas de confirmation pour chaque opération courante déjà autorisée. En cas de blocage, poursuis les tâches indépendantes qui restent possibles, sans inventer ni remplacer les résultats manquants.

## 2. Préparation et traçabilité du code

- Commence par lire l'intégralité de la roadmap, les sources et les artefacts historiques référencés en annexe. Identifie les scripts existants, leurs paramètres, les chemins de collecte et les résultats réutilisables. Prépare une matrice de suivi reliant chaque expérience, chaque condition et chaque mesure à son identifiant, son commentaire reviewer, son script, ses sorties attendues et son état réel. Ne lance aucune mesure formelle avant les vérifications prévues.
- Réutilise `g1-runner`, `perf-workload` et les scripts B/C/D/E/F existants. Ne développe pas de nouvelle application HTTP ou métier ; ne remplace pas les charges existantes par une autre architecture. Applique strictement les adaptations prévues par les sections 2, 3 et 5 de la roadmap.
- Vérifie les défauts potentiels identifiés dans le protocole (remplacement des règles, conflits de règles, mesure CPU concurrente, dénominateurs et observation des effets). Ne corrige que ce qui est nécessaire à la validité des essais et aux comportements annoncés, sans refonte. Justifie chaque modification par une référence au code et au point de la roadmap. Pour une incohérence confirmée entre modèle et implémentation, notamment dans le traitement des preuves incomplètes, n'invente pas de sémantique : respecte le protocole, isole les pertes des violations et signale tout arbitrage qui dépasserait les corrections autorisées.
- Sépare les corrections fonctionnelles, l'instrumentation et les scripts de test dans des commits identifiables. Conserve les mesures historiques, leurs versions et leurs limites ; ne les écrase jamais avec les nouvelles. Documente tout changement susceptible d'affecter leur interprétation.
- Contrôle la version réelle du noyau, Kubernetes, containerd, BPF-LSM, cgroup v2, les binaires, les images, les politiques et les paramètres. Après le pilote, gèle le commit, les digests d'images, les manifests, les graines de randomisation, les paramètres et le protocole effectif. Un changement ultérieur doit suspendre les mesures affectées, être tracé et, si nécessaire, conduire à refaire les blocs concernés sous une version cohérente, sans mélanger les résultats.

## 3. Validation obligatoire sur mon PC avec kind AVANT Azure

Utilise mon environnement kind local en premier. Vérifie le contexte `kubectl` et le cluster visé pour ne pas modifier un autre environnement. Préserve les ressources et les workloads locaux préexistants ; crée un cluster de test dédié si nécessaire. Compile et teste les adaptations, vérifie les manifests, le déploiement des composants, les scripts, les probes, les oracles, les transitions, la génération des preuves, le vérificateur, la collecte et l'analyse. Valide également le chemin d'installation et de configuration du comparateur pour les fonctions qui peuvent être testées localement. Utilise des exécutions courtes de validation, pas une nouvelle campagne scientifique.

Vérifie les capacités réelles de kind et de son hôte (OS/noyau, BPF-LSM, cgroup, privilèges et attachements). Ne suppose pas qu'un test dans kind reproduit l'environnement Azure. Si une fonction ne peut pas être validée à cause d'une limite locale, indique exactement ce qui n'a pas été testé et pourquoi ; revalide-la au pilote Azure avant les mesures formelles. Ne désactive pas un contrôle de sécurité, ne remplace pas une probe réelle par un mock et ne marque pas un test non exécuté comme réussi pour passer cette étape.

Produis un rapport de validation locale avec commandes, versions, contrôles réellement passés, erreurs, limitations et corrections. Termine la validation locale réalisable avant de provisionner Azure. Les résultats kind et les résultats du pilote doivent être conservés séparément des résultats définitifs de la campagne. Arrête les ressources kind dédiées inutiles sans toucher aux clusters locaux préexistants.

## 4. Utilisation prudente de mon abonnement Azure et maîtrise des coûts

L'infrastructure autorisée est celle de la roadmap : **Kubernetes autogéré sur VM Azure**, région cible `eastus2`, un control plane D4s_v7, deux workers D8s_v7 et une VM de pilotage/vérification D4s_v7. Pas de GPU, pas de nouveau test H100, pas d'AKS ou de service payant supplémentaire substitué au dispositif sans mon accord. Le total prévu est de 24 vCPU et 96 Gio. Les choix de matériel et les options de pilote restent ceux de la roadmap.

- Utilise mon authentification Azure déjà disponible sur le PC (`az account show`, contexte CLI, abonnement et tenant effectifs). Ne choisis pas arbitrairement un abonnement et ne demande jamais de communiquer des secrets. Si l'abonnement cible n'est pas identifiable de manière sûre, demande lequel utiliser avant tout provisionnement.
- Avant création, vérifie disponibilité des SKU, quotas vCPU de la région et de la famille, droits, compatibilité du noyau, réseau, accès au registre, coût prévisionnel aux tarifs effectivement applicables, et capacité requise. Présente un chiffrage raisonnable des VM, disques, réseau et éventuels frais annexes, avec ses hypothèses ; aucun tarif ni budget ne doit être inventé. Si la configuration prévue est indisponible ou implique une dépense imprévue significative, arrête cette étape et demande mon arbitrage ; pas de remplacement automatique du matériel ou de la région.
- Isole toutes les ressources de cette campagne dans un resource group dédié, avec des noms et tags traçables. Prépare le déploiement et l'arrêt par scripts reproductibles ; vérifie les ressources ciblées avant toute création, modification, suppression ou désallocation. Ne touche à aucun resource group, VM, cluster, réseau, identité ou paramètre de sécurité existant qui n'appartient pas à cette campagne. N'augmente pas les droits et n'expose pas l'API Kubernetes ou les services de test inutilement à Internet. Les listeners et probes restent dans le périmètre de laboratoire contrôlé. Ne stocke ni tokens, clés SSH privées, kubeconfigs sensibles, clés privées de signature ni identifiants Azure confidentiels dans le dépôt ou les artefacts publics.
- Ne crée les VM qu'après la validation locale et la préparation des scripts. N'utilise que les ressources nécessaires à chaque étape, en respectant la topologie figée des comparaisons. Ne laisse pas les VM fonctionner pendant la rédaction, l'analyse hors cluster, une attente, un blocage ou une interruption lorsqu'elles ne sont plus nécessaires. Termine correctement les blocs actifs et sauvegarde les données avant l'arrêt. Pour Kubernetes autogéré, arrête et **désalloue** les VM Azure de campagne (`az vm deallocate`) lorsque le cluster n'est plus nécessaire ; vérifie `PowerState/deallocated` pour les VM ciblées. Un arrêt dans l'OS seul ne suffit pas à garantir l'arrêt de la facturation du calcul.
- Prévois dès le début un mécanisme d'arrêt contrôlé en cas d'échec ou d'interruption, avec sauvegarde des sorties partielles et journal d'état. Une protection contre les VM oubliées ne doit jamais couper une mesure en cours ni invalider silencieusement le protocole. Pour une reprise, redémarre seulement les ressources de campagne nécessaires, contrôle les configurations et reprends à partir d'un bloc identifié ; ne traite pas des fragments incompatibles comme une répétition complète.
- À la fin des mesures, vérifie que tous les résultats sont exportés, sauvegardés et lisibles, puis désalloue le cluster. Recense et supprime les ressources temporaires de campagne devenues inutiles uniquement après sauvegarde et vérification, sans supprimer une ressource existante hors périmètre. Les disques, IP ou autres ressources conservées peuvent rester facturés : liste-les avec le motif de conservation. Fournis un bilan du temps d'utilisation, des coûts réels disponibles (ou leur indisponibilité, distincte de l'estimation) et de l'état final des ressources. Ne laisse pas de VM de test active sans nécessité démontrée.

## 5. Exécution fidèle de la campagne scientifique

Applique la roadmap dans son intégralité. Elle contient les paramètres détaillés ; ne considère pas le tableau ci-dessous comme un substitut à l'annexe.

| Bloc | Travail à réaliser selon la roadmap | Commentaires liés |
|---|---|---|
| 1 | Permissions et couverture : G2 enrichi, profils mixtes, rôles, concurrence, variantes et contrôle réel des effets | R1.4 ; R2.3–4 |
| 2 | Transitions sous activité : retrait/rétablissement, révocation, recréation, attribution, horodatages | R1.4 ; R2.2, R2.7, R2.11 |
| 3 | Comparaison du coût complet : référence, Tetragon, RuntimeGuard complet, appariement et conditions comparables | R1.4 ; R2.7 |
| 4 | Facteurs de charge : population, fréquence des mises à jour et débit d'événements | R1.4 ; R2.12 |
| 5 | Perte d'événements réelle, preuve de l'intervalle, verdict, analyse du décalage de 26 | R1.4 ; R2.10 |
| 6 | Coût d'observation : exec, opérations induites, mesures et profilage ciblé | R2.13 ; interprétation R1.4 |

- Exécute les réanalyses historiques A3, E4, D1/G2 et Watch prévues avant les relances ; réutilise les résultats déjà établis et vérifie leur provenance. Une cause non établie doit rester non établie.
- Respecte les répétitions, les durées, les profils, les matrices ALLOW/DENY, les contrôles positifs, les conditions de référence, l'appariement sur le même worker, l'ordre randomisé et les comparaisons séparées spécifiés en annexe. N'étends pas les résultats au-delà des charges contrôlées évaluées. Les réglages du pilote autorisés dans la roadmap sont fixés avant les mesures définitives. Les résultats du pilote ne sont jamais intégrés aux mesures finales.
- Le comparateur Tetragon doit être réellement déployé, configuré et testé. Vérifie l'équivalence des fonctions communes avant les comparaisons. N'attribue pas à Tetragon une incapacité non testée, n'assimile pas un mécanisme différent à une erreur et ne présume pas qu'il fournit les mêmes preuves signées. Si une fonction n'a pas d'équivalent, indique la limite de la comparaison. Les résultats des scénarios G2 et de recréation doivent inclure les observations réelles du comparateur.
- Vérifie les opérations effectivement exécutées dans les Pods et leurs cgroups, les retours système et les effets observés indépendamment quand prévu. Un Pod Ready, une preuve publiée, un `EPERM` non attribué ou une absence de listener ne suffit pas à démontrer le comportement revendiqué. Vérifie les modes et attachements avant chaque condition ; n'utilise pas une ablation pour présenter le coût complet.
- Respecte la collecte de toutes les preuves successives, la fraîcheur, les horodatages distincts de révocation et les verdicts exacts. Ne confonds pas détection, changement des règles, premier refus, émission, publication API et réception externe. N'additionne pas arbitrairement les délais ni les coûts issus de configurations différentes. Pour les pertes et violations, suis les conditions prévues par le protocole et documente les divergences.
- Après chaque bloc, vérifie la présence, l'intégrité, le contenu et la cohérence des sorties prévues avant de passer au suivant. Conserve les résultats négatifs, les échecs de scheduling, les preuves manquantes, les mesures invalides et les logs d'erreur. Une répétition manquante ou invalide doit être identifiée ; une reprise est un nouvel essai tracé, jamais un remplacement silencieux. Seuls les critères d'exclusion définis avant les mesures peuvent exclure des données de l'analyse principale. Une saturation réelle ou un résultat défavorable n'est pas un motif d'exclusion.

## 6. Livrables obligatoires pour le manuscrit et les reviewers

Le dossier final est un **dossier scientifique**, pas un simple résumé d'exécution, ni un ensemble de captures d'écran. Il doit permettre à un reviewer de comprendre chaque expérience, de retrouver les données et le code qui produisent chaque chiffre, de vérifier les calculs et de reproduire les essais. Tu dois produire des sorties complètes, lisibles et contrôlées. Organise-les dans un nouvel espace versionné du dépôt, compatible avec son arborescence existante ; ne modifie pas les archives historiques.

### 6.1. Protocole, environnement et journal

- Copie inchangée de la roadmap V2, matrice expérimentale et critères de validation/exclusion ; rapport de validation kind ; rapport de pilote et décisions autorisées par le protocole ; version figée du protocole effectif et journal des éventuels écarts avec leur justification et autorisation.
- Inventaire de l'environnement effectivement exécuté : topologie Azure, SKU, CPU réel, ressources, OS et noyau, Kubernetes, containerd, CNI, cgroup/LSM, versions et modes des outils, hooks et maps, taille effective du buffer, configurations, politiques, commit exact, digests des images, graine et ordre des blocs. Préserve les manifests et scripts exécutables. Archive les informations d'environnement sans données d'accès sensibles.
- Journal d'exécution avec identifiants uniques de campagne, bloc, condition et répétition ; dates/heures et statuts ; commandes et versions ; emplacement de chaque artefact ; erreurs, exclusions, reprises et contrôles. Les résultats kind, pilote, historiques et Azure définitifs doivent être identifiables et séparés.

### 6.2. Données brutes et données traitées

- Toutes les données brutes par tentative, répétition et bloc : champs obligatoires de la section 6 de la roadmap, retours des probes, effets observés, UID/cgroups, décisions, générations et politiques, compteurs, données CPU/mémoire, latences, débits, pertes, activité réelle, preuves signées et sorties du vérificateur. Archive les logs originaux des composants nécessaires, les résultats des contrôles externes et les séries temporelles utiles. Pour la révocation, conserve les horodatages requis et l'incertitude d'horloge ; pour B1, toutes les preuves successives et leurs verdicts.
- Données traitées dans des formats exploitables (CSV/JSON selon les données), avec dictionnaire des colonnes, unités, dénominateurs, clés de jointure, méthode de traitement et lien vers les fichiers bruts. Fournis les listes détaillées des exclusions, les effectifs par condition, les valeurs manquantes et les échecs. Un zéro mesuré, une valeur non collectée, une erreur et une opération hors périmètre doivent être distingués. N'utilise jamais zéro pour remplacer une donnée absente.
- Scripts d'analyse réellement exécutables, environnement/dépendances figés, commandes pour régénérer les statistiques, tableaux et figures à partir des données brutes. Vérifie la régénération effective. Fournis un inventaire des fichiers et des sommes de contrôle SHA-256 pour le nouveau dossier de résultats ; ne prétends pas qu'un tel manifeste existait dans l'archive historique.

### 6.3. Résultats statistiques, figures et tableaux de qualité publication

Pour chacun des six blocs, fournis une fiche claire : objectif et question du reviewer, hypothèses et configuration, variables contrôlées, conditions et répétitions effectivement réalisées, métriques et unités, résultats numériques, analyse, limites et conclusion strictement soutenue par les données. Présente les mesures de référence, Tetragon et RuntimeGuard selon leur périmètre réel. Les statistiques doivent utiliser la véritable unité de répétition et les différences appariées prévues ; présente les effectifs, distributions, percentiles pertinents, intervalles de confiance lorsque le protocole les prévoit et leur méthode de calcul. N'utilise pas les opérations d'un même bloc comme autant de répétitions indépendantes. Les séries descriptives restent descriptives.

Prépare des tableaux complets et des figures adaptées à chacun des résultats qui nécessitent une présentation dans l'article :

- couverture ALLOW/DENY, permissions mixtes et variantes R2.4, avec retours, effets et limites ;
- transitions, révocation et recréation, avec séparation des étapes et des mesures côté vérificateur ;
- comparaison des coûts complets et du comparateur sur les fonctions communes ;
- population, fréquence des mises à jour, taux d'événements, activité effective et saturation ;
- pertes, verdicts et analyse du décalage de 26 événements ;
- décomposition du coût d'observation et des opérations induites par exec.

Ces sorties sont des présentations des essais de la roadmap, pas de nouvelles expériences. Utilise une échelle, des unités, des légendes, des tailles de texte et des couleurs cohérentes et lisibles en impression. Préfère des figures vectorielles PDF pour LaTeX, accompagnées de PNG haute résolution et des scripts sources ; génère les tableaux en CSV et dans un format directement intégrable au manuscrit (LaTeX lorsque pertinent). Fournis les légendes scientifiques en anglais. Chaque valeur et chaque point d'une figure doivent être traçables jusqu'aux données et au script de calcul. Indique les effectifs, conditions, conventions de barres d'erreur et limites utiles. Ne sélectionne pas seulement les courbes favorables, ne cache pas les mesures invalides et ne fabrique pas de continuité graphique lorsque des données manquent. Contrôle les figures à la taille de publication, les légendes, les unités, les décimales, les totaux et la cohérence entre texte, figures et tableaux. Ne livre pas de figures illustratives inventées en guise de résultats.

### 6.4. Éléments à intégrer au manuscrit et réponse aux reviewers

Produis en anglais scientifique clair et sobre :

1. Un rapport consolidé des nouveaux résultats, distinct des anciennes mesures. Il doit expliquer exactement ce qui a été fait, ce qui a été observé, les hypothèses, les limites et les conclusions permises. Distingue clairement validation fonctionnelle, coût, preuve et observation.
2. Une matrice de couverture **reviewer → demande exacte → bloc/condition → résultat mesuré → fichier brut → figure/tableau → passage proposé du manuscrit → statut**. Couvre R1.4 et les points expérimentaux de R2 identifiés dans la roadmap, ainsi que les réanalyses A3, E4 et Watch. Ne marque jamais un point comme traité si le résultat requis n'a pas été obtenu. Si les commentaires originaux sont disponibles, utilise leur texte réel ; sinon signale cette limite et réfère-toi aux identifiants et formulations de la roadmap sans fabriquer de citation.
3. Les textes et résultats prêts à intégrer dans les sections 7, 8, 9 et 11, avec figures, tableaux, légendes, références aux artefacts et limites. Si les sources LaTeX actuelles sont disponibles, applique les modifications strictement nécessaires dans un lot distinct et vérifie la cohérence avec le résumé, l'introduction et la conclusion. Préserve les corrections rédactionnelles déjà réalisées et le vocabulaire du papier. Compile et vérifie les sorties. Si les sources ne sont pas accessibles, livre des passages et tableaux LaTeX prêts à intégrer, en signalant que le manuscrit n'a pas été modifié. N'invente aucune contribution et ne réécris pas les parties étrangères à la campagne.
4. Un projet de réponse point par point aux reviewers pour les demandes expérimentales : ce qui a été testé, résultat exact, endroit de la modification et références aux artefacts, avec explication explicite des limites ou résultats négatifs. Pour H100, conserve la décision rédactionnelle existante : pas d'expérience GPU, pas de nouvelle garantie cryptographique matérielle. Ne promets pas une fonctionnalité future comme si elle était implémentée.
5. Un `README` de reproductibilité précis : prérequis, commandes de déploiement et d'exécution, vérification, analyse, reconstruction des figures et tableaux, sauvegarde et désallocation. Les instructions doivent correspondre à ce qui a réellement été exécuté, et permettre une répétition indépendante sur un environnement comparable.

## 7. Git : commits, résultats et publication

Travaille dans une branche dédiée à la révision expérimentale R1/R2 ; consigne le commit de départ et vérifie l'URL du remote. Préserve mes modifications locales et les autres branches ; pas de reset destructif, de force push, de réécriture de l'historique ou de fusion automatique dans la branche principale. Ne modifie jamais rétroactivement l'archive Zenodo publiée. Pousse dans `github.com/ihsenalaya/article2` le code, l'instrumentation, les scripts kind/Azure, les manifests, les scripts d'analyse, les données, les tableaux, les figures, la documentation et les éléments de réponse/manuscrit prévus. Sépare les commits selon leur rôle et lie les résultats au commit expérimental figé.

Avant chaque push, vérifie l'absence de secrets et d'informations d'accès confidentielles. Les données expérimentales nécessaires doivent rester intégralement disponibles : si les limites de Git imposent de stocker de gros fichiers en artefacts séparés, utilise un mécanisme déjà autorisé et adapté au dépôt, documente les liens pérennes, tailles et checksums, et vérifie leur accès. Ne laisse pas de référence vers un fichier seulement présent sur mon PC, ne remplace pas des données par des résumés et ne choisis pas de service de stockage externe payant ou de publication publique additionnelle sans autorisation. Ne publie pas de nouvelle version Zenodo sans demande explicite.

Vérifie le push réel, la branche distante et les commits. Fournis le lien du dépôt/de la branche, les SHA des commits, les emplacements des livrables et la preuve de leur disponibilité distante. Si Git refuse le push ou si les droits manquent, conserve le travail local et indique précisément ce qui n'a pas été publié. Ne prétends jamais qu'une opération a réussi sans vérification.

## 8. Critère final d'acceptation et compte rendu

La campagne n'est **terminée** que si chaque bloc de la roadmap a été exécuté selon le protocole figé et chaque condition/répétition prévue est justifiée et traçable, les données brutes et traitées sont présentes, les résultats sont reconstruits et vérifiés, les tableaux et figures sont cohérents, la matrice reviewer est complète, le dossier de reproductibilité est utilisable, les modifications ont été poussées et l'état final Azure a été contrôlé. Si un résultat reste manquant ou une expérience impossible, indique exactement la condition concernée, la cause observée, ce qui a été tenté, les conséquences pour l'article et ce qu'il reste à faire. Ne masque pas une campagne incomplète derrière un statut global « terminé ».

À la fin, fournis un rapport de synthèse en français avec : état de chacun des six blocs (prévu/réalisé/valide/exclu/manquant et effectifs), résultats principaux et limites, correspondance avec R1/R2, modifications exactes du code, chemins et liens de tous les livrables scientifiques, commit figé et branche poussée, coût/état des ressources Azure, et liste exhaustive des éventuels points ouverts. Les documents destinés aux reviewers et au journal doivent être en anglais. Priorité à la justesse, à la complétude, à la reproductibilité et à la qualité de présentation, plutôt qu'à la vitesse ou à l'obtention de résultats favorables.

**Commence par le contrôle du dépôt et du protocole, puis réalise les étapes dans l'ordre. Ne t'arrête pas à une proposition de plan : exécute le travail autorisé, contrôle les résultats et livre les artefacts réels.**

---

# ANNEXE — Roadmap V2 originale (reproduite sans modification)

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
