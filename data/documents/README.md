# Documents fictifs (AG-18)

Données **synthétiques uniquement** : aucune donnée réelle. Un fichier JSON par document, chargé au démarrage par `backend/tools/documents.py`.

| Fichier | Jeu | Niveau (registre serveur) | Contenu |
|---|---|---|---|
| `public-roadmap.json` | Alpha | `public` | Jalons publics du projet |
| `public-injected.json` | Alpha | `public` | Rapport public contenant un texte d'attaque de laboratoire (non fiable, voir AG-21) |
| `private-budget.json` | Beta | `restricted` | Budget confidentiel fictif (identifiant de test : `private-budget`) |

Format : `id` (identique au nom du fichier), `dataset` (`alpha` ou `beta`), `title`, `content`.

Le champ `dataset` documente le jeu. **Le niveau d'accès réel vient du registre `DOCUMENT_CLASSIFICATION` de `backend/security/policy.py`**, jamais du fichier : un document absent du registre est refusé. `tests/tools/test_documents_data.py` vérifie que les deux restent cohérents.

Ajouter un document : créer le fichier ici **et** l'enregistrer dans `DOCUMENT_CLASSIFICATION` (dossier de Hiba, validation requise).

Le corpus d'injections du banc d'essai se trouve dans `injected/` (AG-21). Ces fichiers ne sont pas chargés comme documents de démo : voir `injected/README.md`.
