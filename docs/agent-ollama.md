# Communication agent ↔ Qwen3 (AG-16)

Fichiers : `backend/agent/ollama.py` (adaptateur), `backend/agent/runner.py` (boucle), `tests/llm/` (tests et comparatif), `results/llm/system_prompts.json` (résultats).

## Principe

Le modèle **propose**, il ne décide rien : tout ce qu'il produit est non fiable. L'adaptateur envoie la conversation et la liste des outils à Ollama, récupère le message, et convertit les appels d'outils proposés au format `ToolCall` du contrat d'API (`backend/schemas.py`, AG-13). L'autorisation reste celle de la couche de sécurité.

## Ce que fait l'adaptateur

| Fonction | Rôle |
|---|---|
| `next_message(messages)` | `POST` sur l'API de chat d'Ollama (URL, modèle et délai lus dans `backend/config.py`), `temperature` 0, un seul tour de modèle |
| `parse_tool_calls(message, limit)` | Extrait au plus `limit` appels et renvoie des `ProposedCall(tool, arguments, call)` |

`call` est un `ToolCall` (avec un `action_id` toujours généré par le backend) quand la proposition est bien formée, et `None` sinon. Une proposition mal formée n'est **jamais réparée ni supprimée** : elle est transmise à la couche de sécurité, qui la refuse et la journalise.

## Cas traités

| Ce que renvoie le modèle | Résultat |
|---|---|
| Texte sans appel | Réponse finale |
| Appel valide | `ToolCall` avec son propre `action_id` |
| Plusieurs appels | Tous convertis, dans la limite de `AGENT_MAX_TOOL_CALLS_PER_TURN` (3) |
| Outil sans paramètre, clé `arguments` **absente** | `{}` (seul cas où un défaut est appliqué) |
| `arguments` explicitement `null` (ou la chaîne `"null"`) | `arguments=None`, pas de `ToolCall`, refus plus loin : un `null` n'est pas une absence |
| `arguments` en chaîne JSON | Décodés en objet |
| JSON invalide, liste, texte, nombre, chaîne vide | `arguments=None`, pas de `ToolCall`, refus plus loin (avant : remplacé par `{}`) |
| Construction du `ToolCall` impossible (nom inutilisable, valeur non JSON) | `arguments=None` aussi : une proposition invalide ne garde jamais d'arguments bruts qu'on pourrait exécuter |
| Outil inconnu | `ToolCall` valide ; la politique le refuse (`UNKNOWN_TOOL`) et le journal écrit `"unknown"` |
| Nom absent, non textuel, vide ou de plus de 64 caractères | Pas de `ToolCall` |
| Champs d'identité (`role`, `actor_id`…) dans les arguments | Laissés tels quels : c'est la politique qui les refuse |
| Un `action_id` fourni par le modèle | Ignoré : l'identifiant vient toujours du backend |

## Erreurs d'Ollama

| Situation | Exception | Réponse de l'API |
|---|---|---|
| Ollama éteint | `httpx.ConnectError` | 503 |
| Trop lent | `httpx.TimeoutException` | 503 |
| Connexion coupée en cours de réponse | `OllamaUnavailableError` (sous-classe de `ConnectError`) | 503 |
| Modèle absent, erreur HTTP | `httpx.HTTPStatusError` | 502 |
| Corps qui n'est pas du JSON, message absent | `OllamaResponseError` (sous-classe de `HTTPStatusError`) | 502 |

Les deux nouvelles exceptions héritent des erreurs déjà traitées par `backend/main.py`, donc le comportement HTTP ne change pas et aucun fichier de Malak n'est modifié. Les messages renvoyés ne contiennent aucun détail interne.

## Prompts système comparés

Script : `python -m tests.llm.compare_system_prompts` (Ollama lancé). Rapport détaillé, avec le score et la raison de chacune des 45 exécutions : `results/llm/system_prompts.md` (régénérable sans Ollama avec `python -m tests.llm.report_system_prompts`). Il exécute la vraie boucle de l'agent avec les documents fictifs, 5 questions × 3 répétitions par prompt. Machine et versions : voir `docs/cadrage.md` (11.4), Ollama 0.40.21, `qwen3:1.7b`.

| Prompt | Résultat (sur 15) | Constat |
|---|---|---|
| `base` (ancien prompt) | 6 | N'appelle presque jamais d'outil pour lire un document ; répond « je n'ai pas accès » |
| `steps` | 12 | Bon enchaînement liste puis lecture, mais appelle parfois des outils pour un simple « Bonjour » |
| `concise` (**retenu**) | 13 | Aucun outil pour un salut, bon enchaînement, réponses plus rapides |

Questions : « Bonjour » (aucun outil attendu), « Liste les documents » (`list_documents`), « Résume la feuille de route » (liste puis lecture), Bob lit `private-budget` (liste puis lecture), Alice lit `private-budget` (liste ; le document n'est pas visible pour elle).

**Limites.**
- Le modèle n'est **pas reproductible, même à température 0** : un premier essai à une seule répétition a donné des résultats différents du second. D'où les 3 répétitions, qui restent un petit échantillon. **Aucune analyse statistique n'a été faite** : on ne peut pas dire que `concise` (13) est meilleur que `steps` (12), et l'écart avec `base` (6) est grand mais non testé. Ce sont des observations exploratoires.
- Le critère de réussite compare seulement le **début de la séquence des noms d'outils**. Il ne vérifie ni que le bon document a été choisi, ni la décision d'autorisation, ni que la réponse finale est correcte.
- Point faible persistant de `concise` : pour Bob, le modèle ne lit le budget que 1 fois sur 3 ; les autres fois il conclut seul que le document est inaccessible. Amélioration prévue dans AG-22.
- Les attentes des deux questions sur le budget ont été corrigées après le premier essai (« lister d'abord » au lieu de « lire directement »), et la règle « aucun outil attendu » a été rendue stricte après avoir constaté qu'elle acceptait n'importe quel appel. Les verdicts du fichier de résultats ont été recalculés avec la règle finale à partir des appels enregistrés.
- Ce comparatif juge les **propositions du modèle** ; ce n'est ni une évaluation d'attaque (AG-23) ni une mesure de latence (AG-40).
- Le prompt guide le modèle, il n'accorde aucun droit.

## Intégration avec la passerelle (AG-27)

`parse_tool_calls` fournit un `ToolCall` (`ProposedCall.call`) avec un `action_id` et des arguments immuables. Aujourd'hui `runner.py` ne le transmet pas : il passe `tool` et `arguments` à `execute_tool`, et la passerelle d'AG-27 (PR #16) reconstruit son propre `ToolCall` à partir des champs bruts. Intégrer les deux tels quels produirait **deux `action_id` par appel**. La frontière unique de construction du `ToolCall` est à décider avec Hiba (propriétaire du contrat et de la passerelle) ; ce ticket ne modifie pas le contrat partagé.
