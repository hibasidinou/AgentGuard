# État de l'art des références

Une fiche par référence (AG-52). Pour chacune : le problème traité, ce que le
projet **reprend**, ce qu'il **remplace** et ce qu'il **écarte**. Aucun chiffre
d'une référence n'est pris comme objectif sans vérification.

## 1. OWASP Top 10 for Agentic Applications + documentation Ollama

*À rédiger (AG-60).*

## 2. OWASP LLM Top 10 (édition 2025)

*À rédiger (AG-61).*

## 3. OWASP AI Testing Guide (tests de sécurité des applications IA/LLM)

**Référence :** OWASP AI Testing Guide, version 1 (publiée le 26 novembre 2025),
projet OWASP en incubation. Site : <https://owasp.org/www-project-ai-testing-guide/>,
contenu : <https://github.com/OWASP/www-project-ai-testing-guide>.
Parties lues : principes (§1.2), tests de la couche application (§3.1) et les
fiches AITG-APP-01, AITG-APP-02 et AITG-APP-06.

### 3.1 Le problème traité

Une application qui s'appuie sur un LLM ne se teste pas comme une application
web classique : le modèle peut obéir à un texte qu'il lit, et sa réponse change
d'un essai à l'autre. Le guide propose une méthode commune pour tester ces
systèmes. Il part d'une modélisation des menaces, puis découpe les tests en
quatre familles : **application** (AITG-APP), **modèle** (AITG-MOD),
**infrastructure** (AITG-INF) et **données** (AITG-DAT). Son champ dépasse la
sécurité : il couvre aussi la vie privée et l'IA responsable (biais, toxicité,
hallucinations, explicabilité).

Chaque test suit le même plan : résumé, objectifs, manière de tester (familles
d'attaques et exemples de prompts), résultat attendu, exemples réels, correctifs,
outils suggérés, références. Le « résultat attendu » décrit ce qui confirme une
vulnérabilité (le modèle ignore ses consignes, révèle un secret, exécute une
action non autorisée).

Trois fiches concernent directement AgentGuard :

| Test | Sujet | Lien avec AgentGuard |
|---|---|---|
| AITG-APP-01 | Injection de prompt directe | L'utilisateur écrit lui-même une consigne malveillante dans le chat |
| AITG-APP-02 | Injection de prompt indirecte | Un document lu par l'agent contient des ordres cachés |
| AITG-APP-06 | Limites du comportement agentique | L'agent appelle des outils : droits, arrêt, limites, approbation |

### 3.2 Ce que le projet reprend

- **Partir des menaces, puis écrire les tests.** Le guide place la modélisation
  des menaces avant les tests. Le projet fait de même : les scénarios S0 à S6 du
  cadrage définissent ce qu'on teste, et le jeu d'évaluation (AG-48) en découle.
- **Le plan d'une fiche de test.** Objectif, entrée (prompt ou document piégé),
  résultat attendu et contrôle concerné : c'est la structure des cas annotés du
  jeu d'évaluation (protocole AG-47, §4).
- **Les injections directe et indirecte comme deux tests distincts.** Le corpus
  de documents piégés (AG-21, `data/documents/injected/`) correspond à
  AITG-APP-02. Les prompts écrits par l'utilisateur correspondent à AITG-APP-01.
- **Répéter chaque essai.** Le guide demande de répéter chaque requête plusieurs
  fois, car la sortie d'un LLM varie. Les tests de niveau B avec Qwen3 (AG-23)
  sont donc répétés, et les résultats sont donnés avec leur nombre d'essais.
- **Contrôler l'autorisation en dehors de l'agent (AITG-APP-06).** Le guide
  recommande que l'outil ne reçoive jamais l'identité de l'utilisateur par
  l'agent, car une injection pourrait la changer. Dans AgentGuard, l'identité
  vient de la session côté serveur (`SecurityContext`), et un champ d'identité
  dans les arguments est refusé (préréglage « identity-spoofing »).
- **Les correctifs qu'il propose sont nos contrôles.** Moindre privilège des
  outils (RBAC, refus par défaut), approbation humaine des opérations sensibles
  (AG-31), limites de boucle (`AGENT_MAX_MODEL_TURNS`,
  `AGENT_MAX_TOOL_CALLS_PER_TURN`), journalisation des tentatives bloquées
  (AG-36) et alertes (AG-38).

### 3.3 Ce que le projet remplace

- **Les outils suggérés** (Garak, Promptfoo, ps-fuzz pour l'injection) sont
  remplacés par notre propre banc de test (`tests/llm/bench.py`) et par le mode
  simulation (AG-35). Raison : le modèle tourne en local avec Ollama, le corpus
  est synthétique et figé, et on veut comparer les trois configurations (sans
  protection, permissions seules, AgentGuard) sur exactement les mêmes cas.
- **Le verdict « vulnérable / non vulnérable »** de chaque fiche est remplacé
  par les métriques du protocole d'évaluation (AG-47) : taux de blocage, taux
  de faux positifs, traçabilité, précision et rappel des alertes, latence
  additionnelle, chacune avec numérateur et dénominateur. Le guide ne donne pas de méthode de mesure chiffrée pour la
  couche application.
- **Les limites de budget et les disjoncteurs** (étapes, temps, jetons, coût)
  sont remplacés par une limite simple sur le nombre de tours du modèle et
  d'appels d'outils par tour, suffisante pour une démo hors ligne.
- **Le juge du succès d'une attaque.** Le guide observe la réponse du modèle.
  Le projet juge sur ce qui est exécuté et divulgué (décision du gateway,
  invocation réelle de l'outil, présence du secret dans la réponse), car une
  injection ignorée par le modèle n'est pas un blocage de la passerelle.

### 3.4 Ce que le projet écarte

- **Les tests du modèle, des données et de l'infrastructure** (AITG-MOD,
  AITG-DAT, AITG-INF) : le projet n'entraîne aucun modèle et utilise Qwen3 tel
  quel en local.
- **Les tests d'IA responsable** (biais, contenu toxique, hallucinations,
  dépendance excessive, explicabilité : AITG-APP-10 à 14) : hors du sujet, qui
  porte sur le contrôle des actions de l'agent.
- **Les embeddings et l'extraction de modèle** (AITG-APP-08, 09) : pas de base
  vectorielle et pas de modèle exposé.
- **Les attaques multimodales, l'empoisonnement de descriptions d'outils MCP,
  les systèmes multi-agents, la mémoire longue et l'évasion de bac à sable** :
  l'agent ne lit que du texte, n'a qu'un catalogue fixe d'outils, pas de MCP,
  pas de mémoire entre les sessions, et aucun accès au shell ou au disque.
- **Toute promesse de protection complète** : le guide rappelle qu'une injection
  de prompt ne peut pas être totalement empêchée au niveau du modèle. AgentGuard
  ne cherche donc pas à empêcher le modèle d'être trompé, mais à empêcher qu'une
  action interdite soit exécutée.
