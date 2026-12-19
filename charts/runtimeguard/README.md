# RuntimeGuard — chart de développement

Le chart 2.0.1-dev.1 ajoute quatre compteurs facultatifs aux preuves. Les
empreintes par défaut et le champ `appVersion` désignent encore les images
publiées v2.0.0. Avant toute installation candidate, fournir les empreintes des
images correspondantes et actualiser les CRD. [Helm](https://helm.sh/docs/chart_best_practices/custom_resource_definitions/)
ne met pas à jour les CRD déjà installées lors d’une mise à niveau classique.
Voir les [contrôles locaux](../../release/validation/README.md).

Le chart déploie un opérateur Kubernetes, un agent eBPF par nœud sélectionné et les CRD `RuntimeSecurityPolicy` et `RuntimePlacementEvidence`. Il embarque les références OCI des images Linux amd64 dans `values.yaml`. Le même opérateur gère les trois profils.

| Profil | Sélection des nœuds de l’agent | Signature des preuves |
|---|---|---|
| `cpu` par défaut | Label `aiops.imperium.io/runtimeguard=enabled` | Clé Ed25519 locale par nœud, ou Secret existant pour un essai dédié |
| `h100` | Label `kubernetes.io/hostname` égal à `gpu.nodeName` | TPM et affectation GPU vérifiée |
| `h100-owner` | Même sélection H100, déploiement dédié | TPM et exigences signées du propriétaire obligatoires |

## Avant l’installation

- Utiliser un cluster Linux amd64 avec cgroup v2 et BTF. L’agent lit le système hôte avec `hostPID`, s’exécute en mode privilégié et peut mettre à jour les Pods pour publier les annotations d’activation. Choisir un espace de noms compatible avec ces droits. Sélectionner uniquement les nœuds préparés. Le noyau doit disposer de BPF-LSM actif pour obtenir le mode `enforce`. En son absence, le profil CPU produit des observations d’audit simulées et l’agent H100 refuse de démarrer.
- Installer au préalable la CRD externe `aiplacementdecisions.aiops.imperium.io` servant `v1alpha1`. Elle appartient à l’ordonnanceur. Pour un laboratoire isolé, le [dépôt fournit une copie de la définition](https://github.com/ihsenalaya/article2/blob/v2.0.0/deploy/kind/upstream-aiplacementdecision-crd.yaml). L’ordonnanceur ou le banc d’essai reste responsable des décisions signées.
- Préparer `aiops-system` et le ConfigMap `attestation-scheduler-public-key`. Son champ `publicKeyHex` contient la clé publique Ed25519 de l’émetteur des décisions, soit 64 caractères hexadécimaux. Le gestionnaire conserve le registre des décisions dans ce même espace. Les paramètres `trustAnchor.namespace`, `trustAnchor.configMap` et `trustAnchor.key` sont communs aux deux conteneurs. Les preuves sont écrites dans `evidenceNamespace`, qui doit exister. Attribuer des noms de décisions uniques car les preuves reprennent ces noms.
- Installer une seule instance du gestionnaire dans le cluster. Il observe les décisions de tous les espaces de noms. Le profil `h100-owner` refuse toutes les décisions sans exigences signées du propriétaire.
- Pour des images à accès restreint, fournir les références des Secrets de téléchargement du namespace de la release via `global.imagePullSecrets`, par exemple `[{name: ghcr-pull}]`. Les permissions de lecture du chart sont celles du client Helm. Les tolérances des Pods se configurent séparément avec `operator.tolerations` et `agent.tolerations`.

## Accès aux paquets GHCR

Les paquets 2.0.0 sont privés lors de la publication. Authentifier Helm auprès de `ghcr.io` avec un compte autorisé en lecture. Dans `runtimeguard-system`, prévoir un Secret de type `kubernetes.io/dockerconfigjson` nommé `ghcr-pull` pour les deux images. Le client Helm et les nœuds du cluster utilisent des accès distincts. Adapter le nom dans les commandes si nécessaire.

## Installation CPU

Sur chaque worker choisi, préparer une fois le répertoire hôte `/var/lib/runtime-guard-agent/node-key` appartenant à root en mode `0700`. L’agent y crée sa clé locale et écrit la partie publique dans `public.hex`. Conserver tout le répertoire `/var/lib/runtime-guard-agent` entre les redémarrages pour préserver l’identité, l’ancre de confiance et le registre anti-rejeu.

Après préparation, définir `WORKER` avec le nom du nœud et lancer les commandes suivantes depuis le poste d’administration.

```sh
CHART=oci://ghcr.io/ihsenalaya/charts/runtimeguard
kubectl get crd aiplacementdecisions.aiops.imperium.io
kubectl -n aiops-system get configmap attestation-scheduler-public-key
kubectl label node "$WORKER" aiops.imperium.io/runtimeguard=enabled
helm upgrade --install runtimeguard "$CHART" --version 2.0.0 \
  --namespace runtimeguard-system --create-namespace --wait \
  --set-string 'global.imagePullSecrets[0].name=ghcr-pull'
```

Pour un essai CPU avec un Secret de signature existant, ajouter `--set agent.cpu.existingSigningSecret=lab-agent-key`. Le Secret doit se trouver dans le namespace de la release. Sa clé `privateKeyHex` contient une graine Ed25519 de 32 octets encodée en hexadécimal. Ce choix partage l’identité entre tous les nœuds sélectionnés et désactive la génération locale. Le chart ne prend aucune clé privée dans ses valeurs.

## Installation H100

Les profils matériels demandent un nœud H100 confidentiel qualifié, le runtime NVIDIA, le vérificateur indépendant et le service qui renouvelle les affectations. Le Pod mesuré utilise la RuntimeClass `nvidia`, un seul conteneur et une limite de un GPU. Les décisions de la série E10 doivent se trouver dans `rg-h0` pour activer le traitement strict du retrait. Le mode propriétaire requiert en plus la décision OPA signée par la chaîne externe.

Préparer sur le worker une zone d’état persistante `/var/lib/runtime-guard-agent`, le périphérique `/dev/tpmrm0` et le dossier protégé `/run/rg-h0-agent` monté en lecture seule dans l’agent. Ce dernier doit contenir trois fichiers.

| Fichier | Contenu |
|---|---|
| `decision.pub` | Clé publique de l’ordonnanceur préinstallée, hexadécimale sans retour en fin de ligne, identique à l’ancre Kubernetes et distincte de la clé GPU |
| `permit.json` | Affectation signée renouvelée par le vérificateur |
| `tpm.json` | Référence TPM liée au contexte d’attestation |

Les fichiers doivent être ordinaires, appartenir à root et refuser les écritures du groupe et des autres utilisateurs. Définir les variables ci-dessous d’après la session du vérificateur. `GPU_HOSTNAME` désigne la valeur du label `kubernetes.io/hostname`. `GPU_PUBLIC_HEX` représente uniquement la clé publique Ed25519 du vérificateur.

```sh
CHART=oci://ghcr.io/ihsenalaya/charts/runtimeguard
helm upgrade --install runtimeguard "$CHART" --version 2.0.0 \
  --namespace runtimeguard-system --create-namespace --wait \
  --set-string 'global.imagePullSecrets[0].name=ghcr-pull' \
  --set profile=h100-owner \
  --set-string gpu.nodeName="$GPU_HOSTNAME" \
  --set-string gpu.session="$GPU_SESSION" \
  --set-string gpu.verifierKeyHex="$GPU_PUBLIC_HEX"
```

Choisir `--set profile=h100` pour le profil GPU sans obligation propriétaire. Les deux profils utilisent `gpu.agentImage` avec l’objet eBPF H100 et un digest distinct du profil CPU. Les intervalles GPU sont de 1 s pour la consultation des politiques et 2 s pour les preuves. La signature logicielle via Secret est incompatible avec ces profils. Le chart couvre le déploiement des composants RuntimeGuard. Les essais, le modèle, OPA, le vérificateur et les services de clés restent à fournir par le laboratoire. Une installation réussie ne valide ni le matériel ni une campagne.

## Vérification et mises à niveau

```sh
kubectl -n runtimeguard-system get deployment/runtimeguard-operator daemonset/runtimeguard-agent
kubectl -n runtimeguard-system logs daemonset/runtimeguard-agent --tail=40
kubectl get runtimesecuritypolicies.aiops.imperium.io -A
kubectl -n aiops-system get runtimeplacementevidences.aiops.imperium.io
```

Vérifier que le nombre de Pods souhaités de l’agent correspond au nombre de workers préparés et que les journaux confirment le mode attendu. Helm peut considérer un DaemonSet sans nœud éligible comme prêt. Vérifier également l’état et la signature de chaque preuve attendue.

Helm installe les deux CRD depuis `crds/` si elles sont absentes. Lors d’une migration, examiner et mettre à niveau les CRD existantes séparément avant de changer le gestionnaire. Pour inspecter les définitions de la version, utiliser `helm show crds "$CHART" --version 2.0.0`. Les données de l’hôte et le registre de décisions survivent à la désinstallation.

Les mainteneurs peuvent lancer `python -B charts/runtimeguard/tests/render.py` depuis la racine du dépôt avec Helm 3 et PyYAML pour vérifier les trois profils hors ligne.
