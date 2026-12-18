# AG-72 — Validation des dépôts (H1)

## Interface de validation

```python
from backend.security.upload_validation import validate_upload, UploadValidationError

name, data = validate_upload(filename, content)
# name: str normalisée (trim, NFC), data: bytes UTF-8 exacts
```

Signature : `validate_upload(filename: object, content: object) -> tuple[str, bytes]`.
Le nom est contrôlé en premier. Les limites D3 sont celles de `backend/config.py`
(100 caractères après normalisation ; 64 KiB en UTF-8).
Les trois codes possibles de `UploadValidationError.code` sont :

| Code interne | Règle |
|---|---|
| `INVALID_NAME` | Nom vide, trop long, type invalide, séparateur de chemin, caractère Unicode de catégorie C après nettoyage |
| `INVALID_CONTENT` | Contenu vide, non textuel, Unicode invalide ou caractères de contrôle C0/C1 hors TAB, LF, CR |
| `FILE_TOO_LARGE` | Dépassement de 64 KiB en UTF-8 |

`str(exc)` et `exc.args` ne contiennent que `File rejected` ; aucune donnée
du fichier n'est mise dans l'exception. Utiliser `exc.code` pour le journal
admin, pas dans le détail renvoyé à l'utilisateur.

## Intégration à réaliser par Malak

- Appeler `validate_upload(filename, content)` dans `DocumentStore.add`, avant
  tout enregistrement ; utiliser le nom retourné, `len(data)` et
  `hashlib.sha256(data).hexdigest()` pour les métadonnées. Ne pas normaliser le
  contenu. Garder les contrôles de classification et d'identité serveur.
- Supprimer les validations dupliquées ; si des appelants utilisent toujours
  `clean_filename`, ce dernier peut déléguer à `validate_upload_filename`.
  Préserver la compatibilité des exceptions de stockage lors de l'intégration.
- Conserver la vérification du quota (20 fichiers / 1 MiB) dans la même
  transaction `BEGIN IMMEDIATE` que l'insertion ; code `QUOTA_REACHED`.
  Ne pas faire de vérification de quota dans le validateur pur.
- Journaliser les refus dans une table séparée du journal des appels d'outils
  (D9), avec uniquement horodatage UTC, identifiant utilisateur serveur
  ou NULL, et code fixe parmi les quatre convenus. Les refus HTTP trop
  volumineux (256 KiB) avant authentification ont `user_id=NULL`, code
  `FILE_TOO_LARGE` ; ne jamais déduire l'identité d'une entrée client.
  Le motif est réservé à la vue admin (D5/AG-78).
- Ne jamais enregistrer dans ce journal le nom, le contenu, le jeton, le
  hash du fichier ou des arguments bruts. Conserver les statuts HTTP
  convenus ; les détails des refus sont génériques côté utilisateur.
- Vérifier la compatibilité des appels, les quotas concurrents, l'absence
  de document/quota consommé après refus, la journalisation et sa visibilité.
  Un journal de refus ne doit pas être annulé avec la transaction du dépôt
  rejeté.

La présente PR ne branche pas le validateur dans `document_store.py` et ne
modifie pas `main.py`, la base SQLite, le frontend ou le journal actuel.
AG-72 n'est intégralement terminé qu'après intégration et validation.

## Limites

L'API reçoit une chaîne JSON déjà décodée, pas les octets originaux : la
validation rejette les types non textuels, Unicode invalide et contrôles
binaires usuels ; elle ne prouve pas le format d'origine. Le navigateur
devrait refuser les octets qui ne décodent pas en UTF-8 strict. Le contenu
imprimable (y compris une injection de prompt) reste une donnée non fiable,
jamais exécutée ni interprétée comme une consigne de sécurité.

```sh
python -m pytest -q tests/security/test_upload_validation.py
python -m pytest -q
```
