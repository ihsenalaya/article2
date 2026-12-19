# E1 CORPUS · Contrôle des sources d’origine

**Statut au 19 décembre 2026 — Analyse du 14 décembre non reproduite.** Aucune statistique V4 n’est validée. Ce volet de R1.4 porte sur des corpus publics. La série LEGACY E1 sur les Pods relève d’un autre protocole.

## Pièces recherchées

L’inventaire du dépôt de campagne, des branches de résultats, des archives locales pertinentes, des pièces jointes de la session et des documents accessibles n’a pas permis de retrouver `RuntimeGuard_corpus_analysis.zip`, ses tables de classement, les trois identifiants Git utilisés ni les règles de déduplication d’origine. La branche de révision a été contrôlée jusqu’à `830ade49041c18f154d991bcf494af4540dc0da7`. Les fichiers de la campagne CPU qui identifient les versions exécutées des outils ne donnent pas les versions des corpus.

Si l’archive est retrouvée, conserver son empreinte et son inventaire. Vérifier les révisions, périmètres, dépendances, scripts et règles de déduplication. Rapprocher séparément les résultats et dénominateurs de chaque source avec les chiffres de V4. Conserver les différences.

## Autre étude possible

Ces trois instantanés officiels étaient disponibles le 14 décembre 2026. Leur identification ne confirme pas que V4 les utilisait.

| Source candidate | Unité proposée | SHA-256 du point d’entrée |
| --- | --- | --- |
| [KubeArmor](https://github.com/kubearmor/policy-templates/blob/38005efe72fc72a7bfbe806cedd18cd2b3d681d3/metadata.yaml) | Entrée nommée de `policyRules`, résoudre chaque renvoi YAML au même commit | `562301e14ddc63eee368edf4d17fa3fa84c8609cd3843931c5e9371352ab3d8a` |
| [Tetragon](https://github.com/cilium/tetragon/blob/33d1104e370d16ba00654ed3d09e98c0848907d3/docs/content/en/docs/policy-library/observability/_index.md) | Cas de la bibliothèque d’observation avec titre et ancre, y compris les fonctions intégrées | `29ff7f0ebe7bdd78ac2a854be2d4404d66854c2e1d24be4ae02ae3f7aa8eb594` |
| [Falco](https://github.com/falcosecurity/rules/blob/e7b066bfbc8d81226ca5fa3e95ffd4dee38a2428/rules/falco_rules.yaml) | Règle nommée du catalogue stable, avec état d’activation séparé | `30a1a60263ab97650c851011468da03b17fc0096a7cfa3b6686eba5de73b865b` |

Figer les critères avant tout comptage. Garder trois dénominateurs. Distinguer les cibles d’exécution, de fichiers et de réseau du simple contexte de processus. Une unité multiclasse apparaît une fois dans son dénominateur, dans chaque catégorie applicable et dans une table des combinaisons. Conserver les autres unités et les indéterminées. Distinguer les chemins exacts, préfixes, motifs glob, autres motifs et chemins non renseignés. Les résultats décrivent les catalogues choisis, sans inférence sur le taux de prise en charge par RuntimeGuard.

Aucune VM ni modification du cluster n’est nécessaire pour cette partie.
