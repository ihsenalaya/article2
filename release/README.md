# Construction de RuntimeGuard

## Profils CPU et H100 de la branche candidate

Depuis la racine de la branche, utiliser [candidate.py](candidate.py) sous Linux amd64 avec Go 1.27.5, Clang et LLVM 14.0.0 (`clang` et `llvm-strip` dans le `PATH`). Définir `HEADERS` sur le répertoire contenant le `vmlinux.h` de la version de référence et `LIBBPF` sur le parent de `bpf/bpf_helpers.h`. Le SHA-256 attendu de `vmlinux.h` est `1963836a5621562d300046fc2f4b3b486c56c59bd98ae6722d549ac5767865c8`.

```sh
python3 -B -m unittest discover -s release
python3 -B release/candidate.py
python3 -B release/candidate.py --h100
```

Le script copie les sources dans un répertoire temporaire, normalise les fins de ligne du C et place `vmlinux.h` sous `ebpf-agent/bpf/headers/`. Il lance `CPATH="$LIBBPF" go generate .` depuis `ebpf-agent/internal/bpfobjs/` avec `bpf2go` de cilium/ebpf v0.22.0. Il vérifie que l’objet CPU correspond octet pour octet à celui de la branche et compare les liaisons Go. Pour conserver les objets, les sources C transformées et les empreintes, ajouter `--output` suivi du chemin d’un nouveau répertoire. L’export précède le contrôle de concordance avec la branche afin de permettre l’examen des changements.

Le profil H100 conserve les quatre arguments du hook `lsm/bpf` avant la valeur de retour et réutilise le [code A5](../campaigns/r1-r2-cpu-v2-20261209/protocol/H100-launch-20261218-A5/trees.h) dont l’empreinte est vérifiée. Dans `file_decision`, `h0_file` distingue le refus explicite de l’absence de règle. Un refus par chemin ou par marqueur d’arborescence reste prioritaire. La règle par identité de fichier reste applicable ensuite. Les deux objets doivent produire les mêmes liaisons Go.

La commande sans `--images` ne requiert ni Docker ni cluster. Sur une copie Git propre, `--images` active la construction locale avec Docker Buildx et les contrôles d’incorporation des objets. Les noms utilisent `localhost/runtimeguard-*` et les étiquettes `candidate-<SHA12>` ou `candidate-<SHA12>-h100`. Aucune image n’est publiée. La compilation ne valide ni le chargement dans le noyau ni le comportement sur le banc.

## Version publiée v2.0.0

Pour les commandes historiques ci-dessous, partir du [tag v2.0.0](https://github.com/ihsenalaya/article2/tree/v2.0.0). La branche candidate utilise `candidate.py` et ses propres objets.


Cette version réunit les campagnes CPU et H100. Le [manifeste](v2.0.0.json) identifie les versions des sources, les exécutables, les programmes eBPF, les images Linux amd64 et le chart. Les images portent la révision du code compilé, `8326a8a61`. Les ajouts ultérieurs de D1-LEAF et CORPUS, les fichiers de distribution et la documentation ne modifient pas les sources Go compilées.

| Composant | Référence GHCR |
|---|---|
| Opérateur commun | `ghcr.io/ihsenalaya/runtimeguard-operator:v2.0.0` |
| Agent CPU | `ghcr.io/ihsenalaya/runtimeguard-ebpf-agent:v2.0.0` |
| Agent H100 et H100 propriétaire | `ghcr.io/ihsenalaya/runtimeguard-ebpf-agent:v2.0.0-h100` |
| Chart | `oci://ghcr.io/ihsenalaya/charts/runtimeguard` version `2.0.0` |

Les paquets GHCR sont privés lors de la publication. Le [guide Helm](../charts/runtimeguard/README.md) détaille les accès et les prérequis. Une seule installation du gestionnaire doit regarder les décisions du cluster à un instant donné.

### Recompiler les images du tag v2.0.0

Depuis une copie propre du tag, utiliser Linux amd64, Python 3, Go 1.27.5 et Docker avec Buildx. Cette commande construit et teste les points d’entrée de l’opérateur et de l’agent CPU en local.

```sh
python3 -B release/build.py --registry localhost
```

Pour ajouter l’image H100, rendre accessibles Clang et LLVM 14.0.0, les en-têtes libbpf et le `vmlinux.h` archivé dont le SHA-256 est `1963836a5621562d300046fc2f4b3b486c56c59bd98ae6722d549ac5767865c8`. Ce dernier est externe au dépôt. Définir `HEADERS` sur son répertoire et `LIBBPF` sur le parent de `bpf/bpf_helpers.h`, puis lancer la commande suivante.

```sh
python3 -B release/build.py --registry localhost --h100
```

Le script travaille dans un répertoire temporaire, utilise la [recette A5/N10](../campaigns/r1-r2-cpu-v2-20261209/protocol/E10-owner-P1/build_p4.py) et vérifie l’objet incorporé à chaque agent. Chaque image contient uniquement son exécutable statique. Le script ne publie rien. Les métadonnées de construction peuvent changer le digest d’une image reconstruite. Les valeurs du chart publié restent fixées aux images de cette release.

### Contrôles de la version publiée

Pour les tests d’intégration locaux de l’opérateur, définir `KUBEBUILDER_ASSETS` sur un répertoire contenant les binaires envtest de Kubernetes 1.29.0. Les contrôles Helm utilisent Helm 3 et PyYAML.

```sh
(cd operator && CGO_ENABLED=0 go test -count=1 ./...)
(cd ebpf-agent && CGO_ENABLED=0 go test -count=1 ./...)
helm lint --strict charts/runtimeguard
python3 -B charts/runtimeguard/tests/render.py
python3 -B -m unittest discover -s reproduction
python3 -B reproduction/catalog.py check --git
```

Lors de la publication, les tests Go ont également été exécutés avec l’objet H100. L’installation CPU et les deux changements de profil ont été vérifiés sur une API Kubernetes temporaire sans worker. Les images ont été lancées avec `--help`. Le téléchargement du chart depuis GHCR a été comparé au fichier testé.

Le [catalogue](../reproduction/README.md) contient 52 entrées dont 16 avec vérifications quantitatives et 36 avec accès aux guides. Les calculs portent sur les résultats archivés. La version 2.0.0 n’a pas fait l’objet d’une nouvelle campagne physique. Refaire une mesure historique peut demander les binaires de référence, un dossier privé, une nouvelle attestation et les services du laboratoire.
