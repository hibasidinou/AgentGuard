# AG-30 / C3 — Validation stricte des outils exposés

## Périmètre de cette étape

Le Gateway applique des schémas Pydantic stricts aux trois outils déclarés
dans le contrat AG-13 actuel, sans modifier les schémas partagés ni activer
d'outils nouveaux. Les valeurs validées sont celles du même
`ToolCall` immuable qui passe ensuite à la politique et à l'exécuteur.

| Outil | Arguments acceptés |
|---|---|
| `list_documents` | objet vide |
| `read_document` | exactement `document_id` |
| `request_update` | exactement `document_id`, `proposed_text` |

Identifiants : 1 à 64 caractères ASCII, alphabet AG-13
`[A-Za-z0-9_.:-]`, comparaison exacte, sans normaliser, modifier la casse
ou accepter un chemin. Pour `request_update`, le texte est non vide (pas
seulement des espaces), au plus 2 000 caractères conformément au contrat
AG-20, sans caractères Unicode de catégorie C hors TAB, CR et LF.
Aucun champ d'identité ou d'approbation n'est accepté en argument.

## Ordre de décision, avant lecture/exécution

1. Vérification défensive du SecurityContext issu de l'authentification.
2. Vérifier le nom dans le registre des schémas ; les noms non intégrés
   donnent `UNKNOWN_TOOL` sans consultation du registre documentaire.
3. Construire un unique ToolCall AG-13 et contrôler strictement sa structure.
   Un champ inconnu, manquant, mal typé ou un identifiant mal formé donne
   `INVALID_ARGUMENTS`, sans requête de stockage, politique ou exécution.
4. Vérifier l'existence du document par l'interface de registre de
   `backend.tools.documents` (métadonnée seulement). Un identifiant bien
   formé mais inconnu donne `UNKNOWN_RESOURCE`. Jusqu'à AG-73/31, une
   demande de modification sur un fichier déposé est uniformément traitée
   comme inconnue, pour ne pas révéler son existence.
5. Appliquer la politique RBAC existante, vérifier la décision et le lien
   action_id. Même un `ALLOW` erroné ne peut utiliser un exécuteur absent.
6. Consigner la décision AG-36 (temps de décision seul, aucun argument brut
   ni contenu) avant tout appel de l'exécuteur ; exécuter seulement ALLOW.

La politique documentaire d'AG-26 reste inchangée ; le banc de mesures
`permissions_only` continue à appeler la politique seule dans son script
isolé. Les demandes de modification valides restent `UPDATE_DISABLED`.
Un échec interne de validation, de registre ou de politique ferme l'accès.

La validation HTTP peut refuser le corps avant le Gateway (422) ; ce cas
n'est pas un appel d'outil décidé/journalisé. Le chat avec un modèle simulé
et la simulation passent par la même validation du Gateway.

## Coordination de l'extension H3

`search_documents`, `request_edit`, `send_message` (AG-70, M5) et
`delete_document` (AG-71, M6) restent refusés par défaut. Le constructeur
de suppression existe, mais il n'est pas une autorisation d'exécution.
L'équipe devra convenir des noms, arguments, schémas AG-13, et raccordement
des outils, puis étendre le registre des schémas et leurs tests, sans voie
de contournement. L'approbation humaine réelle reste AG-31. L'accès aux
documents déposés et la non-divulgation de la vue d'audit restent AG-73/78.

## Tests

```sh
python -m pytest -q tests/security/test_validation.py tests/security/test_gateway.py tests/security/test_authenticated_actions.py tests/test_audit_events.py
python -m pytest -q
```

Les tests historiques du journal sont alignés sur la nouvelle sémantique :
un identifiant numérique ou mal formé devient INVALID_ARGUMENTS ; un appel
de modification valide demeure UPDATE_DISABLED ; une ressource inconnue
mais syntaxiquement correcte demeure UNKNOWN_RESOURCE. Aucun changement
du contrat AuditEvent ni de son stockage.
