# harness-export

**Transférer la configuration complète de ses agents IA d'un ordinateur à un
autre — chiffrée, vérifiable, sans rien laisser derrière.**

`harness-export` produit une archive unique de tout ce que vos agents gardent dans
votre dossier personnel : réglages, skills, hooks, règles, commandes, sous-agents,
plugins, mémoires, serveurs MCP, identifiants, sessions, bases SQLite, tâches
planifiées et données. Restaurée sur une autre machine, vous retrouvez votre
environnement de travail à l'identique.

C'est un outil de **sauvegarde/restauration**, pas un démon de synchronisation et
pas un convertisseur entre harness.

- Python ≥ 3.10, **aucune dépendance Python** (bibliothèque standard uniquement).
- Un exécutable externe : `gpg` (GnuPG) pour le chiffrement.
- 81 harness et 112 emplacements connus d'origine — voir [CATALOG.md](CATALOG.md).
- 217 tests (unitaires, fonctionnels, bout en bout, sécurité, non-régression), aucun accès réseau à l'exécution.

## Installation

Depuis GitHub avec pipx (recommandé, environnement isolé) :

```bash
pipx install git+https://github.com/ZiRaOmega/harness-export.git
```

Avec uv :

```bash
uv tool install git+https://github.com/ZiRaOmega/harness-export.git
```

Depuis un clone, sans rien publier :

```bash
git clone https://github.com/ZiRaOmega/harness-export.git
cd harness-export
pipx install .
# ou, sans étape de packaging :
./install.sh          # lien symbolique ~/.local/bin/harness-export -> ./bin/harness-export
```

`install.sh` ne crée qu'un lien symbolique ; le supprimer désinstalle. On peut
aussi lancer l'outil sans rien installer :

```bash
python3 -m harness_export --help
```

## Démarrage rapide

```bash
# Sur la machine source
harness-export scan                  # lecture seule : ce qui partirait, et pourquoi
harness-export export                # archive chiffrée + <archive>.sha256

# Copier l'archive, son fichier .sha256 et la passphrase par des canaux séparés

# Sur la machine cible
harness-export verify  harness-export-2026-01-31.tar.gz.gpg --passphrase-file pass.txt
harness-export import  harness-export-2026-01-31.tar.gz.gpg --dry-run
harness-export import  harness-export-2026-01-31.tar.gz.gpg
```

`export` demande une passphrase (8 caractères minimum, confirmée deux fois) sauf
si `--passphrase-file` ou `--passphrase-fd` est fourni. `import` n'écrit rien sans
`--yes` ni réponse « oui » explicite, et sauvegarde chaque fichier remplacé.

Lancé sans argument dans un terminal, l'outil affiche un menu à deux choix :

```
Que souhaitez-vous faire ?
  1) Créer une sauvegarde chiffrée
  2) Restaurer une sauvegarde
  0) Quitter
```

Dans un tube ou un script (pas de TTY), il affiche une aide courte et rend la main
au lieu d'attendre une saisie.

## Langue

La langue est détectée via `LANGUAGE`, `LC_ALL`, `LC_MESSAGES` et `LANG` : français
si la locale commence par `fr`, anglais sinon. Forcez-la avec `--lang fr` ou
`--lang en`, avant ou après la sous-commande :

```bash
harness-export --lang fr export --help
harness-export export --help --lang en
```

L'aide, le menu interactif et les questions sont bilingues. Les rapports détaillés
de `scan`, `export` et `import` sont encore en français : c'est une limite connue,
notée dans le changelog.

## Commandes

| Commande | Rôle |
|---|---|
| `list` | harness connus, emplacements, et lesquels sont présents ici |
| `scan` | inventaire en lecture seule : inclus, exclus, et la raison |
| `export` | crée l'archive (`.tar.gz.gpg` par défaut) et son `.sha256` |
| `verify` | vérifie l'empreinte de l'archive et chaque membre via le manifeste |
| `inspect` | inventaire de l'archive : harness, tailles, avertissements, liste des fichiers (`--files`) |
| `diff` | compare deux archives, ou une archive avec cette machine (`--home`) ; sortie 6 si différences |
| `doctor` | préflight hors ligne : GnuPG, droits de HOME, catalogue, espace disque, fichiers ouverts |
| `import` | restaure dans `$HOME`, avec plan, confirmation et sauvegardes |
| `catalog` | déclare vos propres harness (`list`, `add`, `remove`, `path`) |

Codes de sortie stables, utilisables en script :

| Code | Signification |
|---|---|
| 0 | succès |
| 1 | erreur d'usage ou erreur générique |
| 2 | archive invalide ou altérée |
| 3 | restauration refusée (garde-fou) |
| 4 | mauvaise passphrase |
| 5 | export incomplet (fichier disparu ou illisible) |
| 6 | `diff` a trouvé des différences |

## Voir dedans, comparer, vérifier la machine

Trois commandes en lecture seule répondent aux questions d'une migration :

```bash
harness-export inspect sauvegarde.tar.gz --files        # inventaire, sans extraction
harness-export inspect sauvegarde.tar.gz --harness claude-code --json
harness-export diff ancienne.tar.gz nouvelle.tar.gz     # ce qui a changé entre deux sauvegardes
harness-export diff sauvegarde.tar.gz --home ~          # cette machine correspond-elle à l'archive ?
harness-export doctor                                   # cette machine peut-elle exporter et restaurer ?
```

`diff` hache les fichiers de cette machine quand il compare une archive à un HOME :
il prouve que chaque fichier de configuration est arrivé octet pour octet. Les
bases SQLite vivantes sont signalées « non comparées » : l'archive contient un
instantané cohérent, et hacher une base pendant qu'un agent écrit dedans
différerait toujours. `diff` sort en 6 dès qu'il trouve une différence (0 si tout
est identique), ce qui en fait un garde-fou de fin de migration :

Sur une archive chiffrée, le manifeste est le dernier membre : `inspect` et `diff`
déchiffrent donc tout le flux (comme `verify`, mais sans hacher chaque membre).

```bash
harness-export import sauvegarde.tar.gz.gpg --yes --passphrase-file ~/.backup-pass
harness-export diff sauvegarde.tar.gz.gpg --home ~ --passphrase-file ~/.backup-pass \
  && echo "migration vérifiée"
```

`doctor` est hors ligne et en lecture seule : version de Python, GnuPG, droits de
HOME, validité du catalogue, espace disque, détection des fichiers ouverts. Il
sort en 1 si un contrôle requis échoue, pour qu'une tâche cron s'arrête avant
d'écrire une archive inutile.

`export --verify` relit l'archive une fois écrite et vérifie chaque membre ainsi
que l'empreinte. Cela double le temps d'export ; à réserver aux sauvegardes
automatiques.

## Profils

`--profile` choisit la profondeur :

- `core` — réglages, skills, hooks, règles, commandes, agents, plugins, mémoires,
  configuration MCP, identifiants, identité.
- `full` (défaut) — `core` + sessions, bases SQLite, cron, instantanés, données.
- `everything` — ajoute caches, historiques, archives, espaces de travail et logs.

`--only`, `--include` et `--exclude` affinent la sélection. Les chemins ajoutés
avec `--include` hors de `$HOME` exigent `--allow-external` à la restauration.

## Ce qui ne part jamais

- Verrous, fichiers PID, sockets et fichiers transitoires (`*.tmp`, heartbeat du
  planificateur, `catch_up_occurrences`).
- Sidecars SQLite (`-wal`, `-shm`, `-journal`) : l'instantané contient déjà leur
  contenu.
- Les dépôts git des dossiers de travail. L'archive retient leur commit, leur
  branche et leur distant, et l'export **nomme les dépôts avec du travail non
  versionné** pour que l'omission soit visible. Pour en emporter un :
  `--include CHEMIN`.
- Les poids des modèles Ollama (plusieurs Go). Seuls les manifests partent ;
  `ollama pull` recrée les modèles sur la cible. Si le service Ollama système
  possède son magasin, les manifests peuvent être non inscriptibles à l'import :
  l'outil le dit et propose `--ollama-models DIR` ou un simple `ollama pull`.
- Répertoires d'exécution, `node_modules`, navigateurs embarqués.

## Harness personnalisés

Si un harness n'est pas au catalogue, déclarez-le une fois :

```bash
harness-export catalog add mytool --path .mytool --name "My Tool"
harness-export catalog add acme --path .config/acme,.acme-cache --name "Acme CLI" \
    --rule "skills/**=skills" --rule "cache/**=cache"
harness-export catalog list
harness-export catalog remove mytool
```

Les chemins doivent être relatifs à `$HOME`, normalisés, sans `..`. Un identifiant
ne peut pas masquer un harness intégré, et une racine ne peut pas chevaucher la
sienne. La déclaration vit dans `~/.config/harness-export/harnesses.json`
(surchargeable par `HARNESS_EXPORT_CONFIG`, ou via `XDG_CONFIG_HOME`), est validée
à chaque lecture et fusionnée avec le catalogue intégré. Une entrée invalide est
signalée puis ignorée ; elle ne corrompt jamais le reste. Voir
[examples/harnesses.example.json](examples/harnesses.example.json).

Les règles de sécurité continuent de s'appliquer : une racine déclarée par
l'utilisateur ne peut jamais rendre exportables les verrous, fichiers temporaires
ou sidecars SQLite.

## Modèle de sécurité

- L'archive contient **tous vos identifiants**. Elle est chiffrée par défaut avec
  GnuPG (AES-256, dérivation S2K SHA-512 renforcée). Archive, `.partial`,
  `.sha256` et fichiers porteurs de passphrase sont créés en `0600` quelle que
  soit la valeur de `umask`. Aucune copie en clair n'est écrite sauf `--plaintext`.
- Chaque membre est haché en SHA-256 au moment où il entre dans l'archive ; le
  manifeste est le **dernier** membre, donc une archive tronquée est détectable.
  `verify` relit toute l'archive et compare chaque fichier.
- Les archives chiffrées sont authentifiées : une mauvaise passphrase ou un octet
  modifié échoue bruyamment (code 2 ou 4).
- Les bases SQLite passent `PRAGMA quick_check` **avant** d'être mises en place.
- L'exécution ne fait aucune requête réseau.

Traitez l'archive et la passphrase comme deux secrets distincts, transportés par
deux canaux distincts. Ne commitez jamais ni l'une ni l'autre.

## Restauration sans surprise

1. `import --dry-run` affiche le plan et n'écrit rien.
2. Rien n'est écrit sans `--yes` ou réponse « oui ».
3. Chaque fichier remplacé est sauvegardé d'abord dans
   `~/.harness-export-restore-backup-DATE/`, sauf avec `--no-overwrite`.
4. Avant toute écriture, refus : archive dont le SHA-256 ne correspond pas, archive
   différente de celle du plan, chemin sortant de `$HOME` (`..`, parent symbolique),
   fichier tenu ouvert par un agent (sauf `--force`), exécution en root, espace
   disque insuffisant.
5. Les droits des fichiers **et des dossiers** sont conservés (un coffre en `0700`
   revient en `0700`). Les agents en marche sur la cible sont nommés : arrêtez-les.
6. Les archives d'un format plus récent sont refusées ; les plus anciennes se
   restaurent telles quelles.

## Limites

- **Jetons OAuth à rotation** (Claude Code, Codex, OpenCode, Hermes) : copiés mais
  non liés à la machine ; celui qui rafraîchit en premier invalide l'autre.
  Arrêtez les agents sur l'ancienne machine, ou ré-authentifiez sur la nouvelle.
- Les clés liées à la machine ou à l'installation doivent être ré-authentifiées.
- L'export est cohérent fichier par fichier, pas à un instant unique. Un fichier
  modifié pendant l'écriture peut partir dans son état précédent ; un fichier qui
  disparaît est signalé et le code de sortie vaut 5.
- La détection des fichiers utilisés repose sur `/proc` : Linux uniquement. Sur
  macOS le plan fonctionne mais ne peut pas avertir : arrêtez vos agents avant.
- `diff` compare l'inventaire de l'archive : les fichiers présents uniquement sur
  cette machine ne sont pas listés. Les bases SQLite vivantes sont « non comparées ».
- Deux archives chiffrées comparées dans un même `diff` doivent partager la même
  passphrase.
- Aucune conversion entre harness et aucune synchronisation continue.

## Développement

```bash
python3 -m unittest discover -s tests -t .    # 217 tests, HOME temporaires isolés
ruff check .
python3 -m build && python3 -m twine check dist/*
```

La suite est organisée en couches, documentées dans [tests/README.md](tests/README.md) :
unitaire, fonctionnel CLI, sécurité, bout en bout en sous-processus, contrats de
non-régression et régressions de bugs passés. Deux garde-fous supplémentaires :

```bash
python3 -m coverage run --branch --source=harness_export -m unittest discover -s tests -t .
python3 -m coverage report --omit='harness_export/catalog_data.py'   # actuel : 87 % de branches
python3 tools/mutation_check.py    # casse sept comportements, attend le rouge, restaure
```

Les compromis de conception et les fonctionnalités volontairement reportées sont
consignés dans [ROADMAP.md](ROADMAP.md).

Arborescence :

- `harness_export/catalog_data.py` — généré par `tools/build_catalog.py` depuis le
  catalogue public [clients.dev](https://clients.dev/llms.txt) ; ne pas éditer à la main.
- `harness_export/catalog.py` — catalogue, règles de classement, fusion du
  catalogue utilisateur.
- `harness_export/scan.py` — inventaire en lecture seule.
- `harness_export/archive.py` — tar en flux + gpg, manifeste, vérification.
- `harness_export/restore.py` — plan, garde-fous, application atomique.
- `harness_export/cli.py` — ligne de commande, aide/menu bilingues, codes de sortie.

Voir [CONTRIBUTING.md](CONTRIBUTING.md) pour le workflow test-first et
[SECURITY.md](SECURITY.md) pour signaler une vulnérabilité.

## Licence

MIT — voir [LICENSE](LICENSE). Copyright (c) 2026 ZiRaOmega.
