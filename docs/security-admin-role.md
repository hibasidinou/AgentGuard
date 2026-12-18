# AG-77 — Rôle de session administrateur

Le rôle `admin` est réservé au compte local `admin`. Il ne remplace ni Alice
(`intern`) ni Bob (`manager`). Le contrat AG-13 accepte ce troisième rôle ; il
ne lui accorde aucun droit sur les documents. Le JWT ne contient pas de rôle :
le contexte de sécurité est résolu à partir de la session et du compte SQLite.

## Provisionnement local

1. Arrêter le backend et sauvegarder la base SQLite de laboratoire (y compris
   les éventuels fichiers WAL/SHM si présents ; préférer la commande SQLite
   `.backup` sur une base cohérente).
2. Si nécessaire, provisionner les comptes documentaires comme auparavant :
   `python -m backend.security.auth.bootstrap`.
3. Provisionner explicitement le troisième compte :
   `python -m backend.security.auth.bootstrap --admin`.
   Saisir puis confirmer un mot de passe distinct et non partagé (minimum 15
   caractères). Aucun mot de passe par défaut, secret dans Git ou inscription
   publique. Relancer la commande ne remplace pas un compte existant.
4. Redémarrer le backend avec la configuration AG-25 existante. On peut vérifier
   le compte avec `POST /api/auth/login`, `GET /api/auth/me` (résultat :
   role `admin`), puis `POST /api/auth/logout`.

La migration transactionnelle de la table `users` préserve les ID, les hashes,
les sessions et les références de documents ; le schéma inconnu ou incompatible
échoue sans écraser les données. Les deux contraintes SQLite réservent
`admin` à ce même nom d'utilisateur. La migration n'élève aucun compte
existant et ne crée aucun mot de passe. Le provisionnement admin reste facultatif
au démarrage pour ne pas bloquer les installations existantes.

## Frontières de sécurité et dépendance AG-78

- `AuthenticatedIdentityContext` vérifie l'identité (tous les rôles) ; les routes
  d'identité l'utilisent.
- `AuthenticatedContext` ne laisse passer que les rôles documentaires
  `intern` et `manager` ; un admin authentifié reçoit 403 sur le chat, la
  simulation, les routes de documents et, provisoirement, les événements.
- Le Gateway conserve sa politique de refus par défaut pour l'admin.
- **AG-78 (Malak)** doit autoriser les événements avec
  `AuthenticatedIdentityContext`, implémenter la visibilité globale réservée
  à l'admin et les vues filtrées des utilisateurs documentaires, puis
  adapter l'interface (le frontend actuel ne reconnaît pas encore l'admin).
  AG-77 seul ne rend pas le journal global accessible à ce compte et ne
  change pas la visibilité historique du manager avant AG-78.

Tests : `python -m pytest -q tests/security/test_role_schema.py tests/security/test_admin_role.py tests/security/test_bootstrap.py tests/test_schemas.py tests/test_audit_events.py`.
