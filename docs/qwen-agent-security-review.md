# AG-75 — Revue de sécurité de l'intégration Qwen-Agent (H5)

## Périmètre et référence

- Ticket [AG-75](https://mounirmerghich004.atlassian.net/browse/AG-75), Sprint 2, epic AG-3.
- Dépendance AG-70 (M5) terminée dans Jira : [PR #57](https://github.com/hibasidinou/AgentGuard/pull/57) et [PR #60](https://github.com/hibasidinou/AgentGuard/pull/60) fusionnées.
- Référence auditée : [main @ 781fcef2c4046b56d2454572867fa4ea8a50a11e](https://github.com/hibasidinou/AgentGuard/tree/781fcef2c4046b56d2454572867fa4ea8a50a11e), Qwen-Agent 0.0.34.
- Revue de `backend/agent/qwen_agent.py`, `backend/agent/ollama.py`, `backend/main.py`, `backend/security/auth/`, `backend/security/gateway.py`, `tests/llm/bench.py` et des tests existants.
- La PR AG-31 n'est pas la référence auditée ici. Aucun changement des contrats ni du code productif. La proposition détaillée originale n'étant pas disponible, les exigences Jira, les décisions AG-70 et le résumé versionné servent de référence.

Menace : un client HTTP ou un modèle manipulé propose des opérations arbitraires. Le processus Python, la configuration serveur et le stockage de sessions sont des composants de confiance. Cette revue ne prétend pas isoler du code Python arbitraire ni défendre un système d'exploitation compromis.

## Contrôles vérifiés

| Exigence Jira | Contrôle observé dans le code | Preuve de régression AG-75 | Résultat |
|---|---|---|---|
| Aucun outil intégré actif | `QwenDocumentAgent.__init__` construit uniquement des instances `GatewayRelay` à partir des trois outils de `TOOL_SPECS`; `GatewayRelay.call` lève une erreur. Dans Qwen-Agent 0.0.34, une instance de BaseTool n'active ni le registre par nom ni MCP. | `test_only_reviewed_relays_and_no_direct_execution`, `test_raw_model_cannot_enable_a_non_relay_tool` (7 noms interdits), injection de `function_list` HTTP | Vérifié |
| Tous les outils transitent par la passerelle | `run_agent` fournit exclusivement `authorize_and_execute` à `_run_with`; `_run` appelle `_call_tool` aussi pour les noms inconnus, sans la résolution native de Qwen-Agent. | Appels bruts par le vrai parseur, lot mixte multi-tour : espion du vrai gateway, 4 actions et 4 événements, seuls les accès légitimes réussissent. | Vérifié pour chaque appel effectivement dispatché ; limite de traçabilité F1 |
| Contexte serveur immuable par requête | `AuthenticatedContext` résout la session vérifiée depuis le bearer ; `SecurityContext` est frozen/slotted ; le même objet est transmis à chaque appel de l'agent. Ni le prompt ni les arguments ne construisent ce contexte. | Alice → Bob → nouvelle session Alice avec même prompt ; vérification des contextes réels, du rôle, des journaux et de l'absence de secrets serveur dans les messages. Sessions absentes, forgées, révoquées refusées avant le modèle.  | Vérifié |
| Baseline sans passerelle non exposée | `/api/chat` utilise `run_agent` avec seulement contexte/prompt ; `ChatRequest` refuse les champs supplémentaires (extra=forbid). `/api/simulate` est aussi relié au gateway, jamais au banc. `_run_with` accepte un exécuteur uniquement dans du code Python de confiance; le banc emploie ce point d'extension hors API. | Garde AST des références au banc/exécuteur alternatif, vérification de la liaison API, injections HTTP de mode/exécuteur/modèle/identité, tentative via query string et prompt. | Vérifié pour les surfaces examinées |

Le jeu de régression `tests/security/test_qwen_integration_security.py` comprend 23 cas. Les tests tournent avec des comptes fictifs dans une SQLite temporaire, un modèle scripté, et pour les appels bruts le vrai client/parseur Qwen-Agent face à un faux Ollama local. Il ne s'agit pas d'une mesure d'obéissance de Qwen3 (niveau B), mais de l'interposition de sécurité indépendamment du comportement du modèle. Le banc et ses données d'évaluation ne sont pas modifiés.

## Constats résiduels à transmettre

### F1 — Traçabilité des propositions excédentaires (P1, Mounir + Malak)

`QwenDocumentAgent._run` traite seulement `calls[:AGENT_MAX_TOOL_CALLS_PER_TURN]` (3), ce qui protège contre l'exécution excessive. Les propositions suivantes ne passent pas par le gateway et ne sont pas auditées. Ce comportement est explicitement couvert dans `tests/llm/test_qwen_agent.py::test_calls_per_turn_are_capped`. Il ne permet pas l'exécution d'un outil interdit, mais la formule « chaque appel proposé est journalisé » est trop large ; un excédent malveillant reste invisible.

Recommandation : conserver le plafond d'exécution, rendre explicite l'abandon du lot et journaliser un signal borné par tour (sans exécuter les appels écartés ni recopier leurs arguments). Décider du contrat et du reason code avec Malak/Hiba avant de modifier le journal ; ne pas compter une proposition écartée comme un ALLOW ni comme un appel qui a atteint le gateway dans les mesures. Effort faible/moyen, risque de changement des compteurs et du benchmark : versionner et retester. Retour arrière : supprimer le signal additionnel, sans toucher au plafond.

### F2 — Le contrôle loopback n'isole pas entièrement le transport (P1, Mounir)

`llm_config()` interdit les URL initiales non loopback, mais `LocalOllamaChat` ne force pas `trust_env=False` et `follow_redirects=False` sur le client HTTP sous-jacent. Vérifié localement avec OpenAI 3.76.1 : les deux options valent True. Un faux serveur loopback a renvoyé une redirection HTTP 307 vers un second serveur loopback : ce dernier a effectivement reçu le prompt fictif et a répondu. Aucun trafic distant ni donnée réelle n'a été utilisé. Le risque est conditionnel à un proxy configuré ou à un serveur local qui redirige ; aucun contournement déclenchable par un simple prompt n'a été démontré.

Recommandation : fournir au client OpenAI un transport HTTP explicitement sans proxy hérité et sans redirection, conserver le contrôle de l'adresse initiale et le délai, puis tester avec deux serveurs loopback et un proxy fictif non joignable. Vérifier également l'absence d'identifiants dans l'URL configurée. Effort faible, risque de régression dans les erreurs 502/503 et les tests Ollama. Cette modification relève de Mounir et n'est pas effectuée dans AG-75 ; retour arrière par revert si nécessaire. En attendant, ne pas utiliser de proxy pour Ollama et n'utiliser qu'un serveur Ollama local de confiance.

### Limites et suivi

- Aucun contournement de la décision du gateway n'a été observé dans les cas exécutés ; cela ne constitue pas une preuve exhaustive ni un audit de toutes les dépendances.
- Les sorties libres du modèle restent non fiables (hallucinations, texte suggérant une réussite) ; seule la décision et le résultat du serveur font foi.
- AG-31 puis l'exposition éventuelle de `send_message` et `delete_document` au modèle nécessiteront une revue de la liste de capacités, des effets de bord, puis une nouvelle exécution de ces tests. Aucun ajout automatique à la liste autorisée dans ce ticket.
- La session est validée au début de la requête, pas de révocation rétroactive d'une requête déjà en cours (limite du contrat AG-25).
- Pas de Qwen3 réel ni de test d'intrusion réseau externe dans AG-75. Les essais modèles restent dans les tickets d'évaluation niveau B.

## Reproduction

Depuis la racine, installer les dépendances déjà définies dans requirements.txt. Sans Ollama :

    python -m pytest -q tests/security/test_qwen_integration_security.py
    python -m pytest -q tests/llm/test_qwen_agent.py tests/llm/test_chat_route.py tests/security/test_gateway.py
    python -m pytest -q

Si un proxy est injecté dans l'environnement de test, configurer l'exclusion loopback ou le retirer le temps des tests locaux. Ici le runner de test injectait un proxy SOCKS non utilisable sans dépendance supplémentaire ; les variables de proxy ont été retirées pour les tests, sans modifier les dépendances du projet.

Résultats locaux : 23/23 nouveaux cas réussis ; suite complète : **1 610 tests réussis** (Python 3.12, 77,43 s ; un avertissement de dépréciation du plugin AnyIO/Pytest, aucun échec). CI et relecture par un autre membre restent nécessaires avant fusion. Les constats F1/F2 sont à transmettre aux responsables et ne sont pas déclarés corrigés.
