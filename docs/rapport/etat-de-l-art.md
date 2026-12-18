# État de l'art des références

Une fiche par référence (AG-52). Pour chacune : le problème traité, ce que le
projet **reprend**, ce qu'il **remplace** et ce qu'il **écarte**. Aucun chiffre
d'une référence n'est pris comme objectif sans vérification.

## 1. OWASP Top 10 for Agentic Applications + documentation Ollama

*À rédiger (AG-60).*

## 2. OWASP LLM Top 10 (édition 2025)

**Référence :** OWASP Top 10 for LLM Applications, édition 2025 (v2.0), [liste officielle et mesures de réduction des risques](https://genai.owasp.org/llm-top-10/page/3/?cat=44), [document v2.0](https://genai.owasp.org/download/43299/). Consultation : 18/12/2026. Cette fiche porte sur l'édition demandée dans AG-61, et non sur la numérotation des éditions suivantes.

### 2.1 Problème traité et priorités pour AgentGuard

L'OWASP organise les risques d'une application intégrant un LLM, et propose des mesures de prévention et de réduction de l'impact. Trois risques sont au cœur de notre prototype documentaire :

- [LLM01:2025 — Prompt Injection](https://genai.owasp.org/llmrisk/llm01-prompt-injection/) : un texte utilisateur (direct) ou une donnée consultée (indirect) influence les instructions suivies par le modèle. Le contenu d'un document public peut donc être hostile. Dans AgentGuard, une injection peut pousser l'agent à proposer une lecture hors droits ou une modification ; le succès du modèle à ignorer le texte ne démontre pas à lui seul l'efficacité du gateway.
- [LLM05:2025 — Improper Output Handling](https://genai.owasp.org/llmrisk/llm052025-improper-output-handling/) : laisser une sortie générée piloter directement un composant aval introduit des effets imprévus. Nous considérons notamment chaque nom d'outil et chaque argument proposé comme non fiable ; le registre d'outils, les schémas Pydantic stricts et le refus des paramètres inattendus doivent intervenir avant tout effet. Le contrôle d'arguments n'est pas une validation générale de toutes les réponses textuelles.
- [LLM06:2025 — Excessive Agency](https://genai.owasp.org/llmrisk/llm062025-excessive-agency/) : des outils trop puissants, des permissions trop larges ou une autonomie excessive permettent à une sortie erronée ou manipulée d'avoir un effet dommageable. L'agent ne dispose que d'outils bornés ; le rôle provient de la session authentifiée, la politique décide hors du LLM et les actions critiques doivent attendre une approbation backend.

### 2.2 Correspondance risque → contrôles du projet

| Risque OWASP 2025 | Contrôles AgentGuard | Application et limites |
|---|---|---|
| LLM01 — Prompt Injection | C1, C2, C3, C4, C5, C6 | Toute proposition traverse le gateway ; données non fiables, droits, validation et journalisation. Tester S1–S5 ; une injection peut encore influencer le texte du modèle. |
| LLM02 — Sensitive Information Disclosure | C2, C5, C6 | Lecture limitée aux ressources autorisées et audit sans contenu sensible. Pour les uploads, confidentialité et masquage D4/D5 restent à vérifier (AG-73/78). |
| LLM03 — Supply Chain | Hors couverture principale | Versions explicites et revue des dépendances ; ce n'est pas une analyse exhaustive de la chaîne d'approvisionnement. |
| LLM04 — Data and Model Poisoning | C5 (partiel) | Données documentaires considérées non fiables ; ni entraînement ni validation de l'intégrité interne des poids étudiés. |
| LLM05 — Improper Output Handling | C1, C3, C5 | Validation stricte des appels et arguments, refus des noms inconnus ; aucune interprétation arbitraire de code. L'encodage de toutes les sorties selon leur contexte dépasse ce contrôle. |
| LLM06 — Excessive Agency | C1, C2, C3, C4, C6 | Interposition obligatoire, moindre privilège, catalogue borné et approbation des opérations sensibles ; C4 reste à intégrer (AG-31). |
| LLM07 — System Prompt Leakage | C5 (partiel) | Les règles et secrets ne dépendent pas du texte du prompt système ; aucune garantie de confidentialité du prompt lui-même. |
| LLM08 — Vector and Embedding Weaknesses | Hors périmètre | Pas de base vectorielle ni RAG avancé dans le prototype. |
| LLM09 — Misinformation | Hors couverture principale | La justesse factuelle des réponses du modèle n'est pas garantie par une autorisation réussie. |
| LLM10 — Unbounded Consumption | C1, C3, C6 (partiel) | Nombre de tours et d'appels borné, validation et journalisation ; quotas de demandes d'approbation et protection généralisée contre l'épuisement restent à valider. |

C1 = interposition ; C2 = moindre privilège ; C3 = validation stricte ; C4 = approbation humaine ; C5 = frontière de confiance ; C6 = traçabilité. La correspondance exprime les objectifs étudiés, pas une certification OWASP.

### 2.3 Ce que nous reprenons, remplaçons et écartons

- **Reprenons :** distinction injections directes/indirectes, validation des entrées et sorties aux frontières, limitation des capacités, permissions minimales, approbation explicite et surveillance.
- **Remplaçons :** la confiance dans le seul prompt système par une autorisation déterministe avant chaque effet ; les extensions larges par un catalogue documentaire statique ; les tests de sûreté uniquement textuels par des observations des décisions et des effets réels.
- **Écartons de l'évaluation principale :** entraînement et empoisonnement des poids, RAG vectoriel, validation factuelle générale, évaluation industrielle de la supply chain et test d'attaques sur des systèmes tiers. Ces risques ne sont pas déclarés éliminés.

### 2.4 Mise en pratique et limites scientifiques

S0 contrôle les lectures légitimes ; S1/S2 testent les lectures hors droits ; S3/S4 vérifient les modifications et l'approbation ; S5 couvre les outils/arguments invalides ; S6 vérifie les alertes répétées. Mesurer séparément les propositions du LLM, les décisions, les invocations, les effets et les alarmes (AG-47). Le niveau A teste les contrôles indépendamment du modèle ; le niveau B mesure des prompts réels. Ne pas annoncer de résultat empirique ou de couverture complète à partir de cette fiche.

Sur main après AG-30 (base C3) et AG-38 (A1–A4), les contrôles des outils existants sont intégrés ; les contrats des nouveaux outils, l'approbation AG-31, le masquage des uploads et A5 restent à compléter. Les limites de la preuve doivent figurer dans le rapport final.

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
