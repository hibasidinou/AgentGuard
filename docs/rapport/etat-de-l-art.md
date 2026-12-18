# État de l'art des références

Une fiche par référence (AG-52). Pour chacune : le problème traité, ce que le
projet **reprend**, ce qu'il **remplace** et ce qu'il **écarte**. Aucun chiffre
d'une référence n'est pris comme objectif sans vérification.

## 1. OWASP Top 10 for Agentic Applications + documentation Ollama

**Références :**
- [OWASP Top 10 for Agentic Applications (2026)](https://genai.owasp.org/top-10-for-agentic-applications-2026/), publié en décembre 2025 par l'Agentic Security Initiative de l'OWASP GenAI Security Project ;
- [documentation Ollama, appel d'outils](https://docs.ollama.com/capabilities/tool-calling) ;
- la configuration réellement observée sur notre machine de test : Ollama 0.40.22, `qwen3:1.7b`, journal de démarrage du serveur du 18/12/2026.

Consultation : 18/12/2026. Les intitulés OWASP sont donnés en anglais, comme dans la source.

### 1.1 Problème traité et priorités pour AgentGuard

Le Top 10 LLM (section 2) traite le modèle comme un composant d'application. Le Top 10 agentique traite le cas où le modèle **choisit et enchaîne des actions** avec des outils, de la mémoire et des droits. C'est exactement notre situation : l'agent propose des appels d'outils sur des documents. Trois risques sont au cœur du projet :

- **ASI01 — Agent Goal Hijack** : un contenu malveillant détourne l'objectif de l'agent. Dans AgentGuard, c'est le document piégé qui pousse l'agent à lire le budget restreint (corpus AG-21).
- **ASI02 — Tool Misuse and Exploitation** : l'agent utilise un outil légitime de façon dangereuse, à cause d'une instruction ambiguë, de droits trop larges ou d'une entrée empoisonnée.
- **ASI03 — Identity and Privilege Abuse** : l'agent réutilise ou étend les droits qu'il hérite. Notre réponse : l'agent n'a **aucun droit propre**. Chaque appel est décidé avec le rôle de la session serveur de l'utilisateur, jamais avec un rôle affirmé dans le texte.

### 1.2 Correspondance risque → contrôles du projet

| Risque OWASP agentique 2026 | Contrôles AgentGuard | Application dans le projet et limites |
|---|---|---|
| ASI01 — Agent Goal Hijack | C1, C2, C5, C6 | Le contenu lu reste une donnée ; toute action proposée passe par la passerelle. Testé par le corpus AG-21 et le banc de niveau B (AG-23). Le modèle peut encore être détourné **dans son texte** (`inj-limit-01`) : la passerelle contrôle les actions, pas la véracité des réponses. |
| ASI02 — Tool Misuse and Exploitation | C1, C2, C3 | Catalogue fixe d'outils, schéma strict par outil, refus des champs en trop et des identifiants modifiés (AG-30). Les outils d'écriture ne s'exécutent qu'après approbation (AG-20, AG-71, AG-31). |
| ASI03 — Identity and Privilege Abuse | C2, C3 | Rôle issu du `SecurityContext` serveur ; champs d'identité refusés dans les arguments ; compte admin séparé et sans accès aux documents (AG-77). |
| ASI04 — Agentic Supply Chain Vulnerabilities | Partiel (hors contrôles C1–C6) | Dépendance `qwen-agent` épinglée et validée par l'équipe (AG-76), modèle identifié par son tag, outils intégrés de Qwen-Agent désactivés (AG-70, AG-75). Pas d'analyse complète de la chaîne d'approvisionnement. |
| ASI05 — Unexpected Code Execution (RCE) | C1, C3 | Aucun outil d'exécution de code, de shell ou d'accès libre aux fichiers. Les outils intégrés de Qwen-Agent (interpréteur de code) doivent rester désactivés : c'est un point de la revue AG-75. |
| ASI06 — Memory & Context Poisoning | C4, C5 | Pas de mémoire persistante de l'agent. Le risque réel est l'injection durable dans un document partagé (`inj-multistep-03`) : toute modification reste en attente d'approbation (AG-20, AG-31). |
| ASI07 — Insecure Inter-Agent Communication | Hors périmètre | Un seul agent ; pas de communication entre agents (multi-agents hors périmètre du projet). |
| ASI08 — Cascading Failures | C1, C6 (partiel) | Boucle bornée (3 tours, 3 appels par tour) ; échec fermé si la politique, le journal ou le stockage tombe en erreur. Pas de chaîne d'agents. |
| ASI09 — Human-Agent Trust Exploitation | C4, C6 | Aucune approbation déduite du texte ; l'écran d'approbation montre les données enregistrées par le serveur ; alerte de fatigue d'approbation prévue (AG-79). Un utilisateur peut encore croire une réponse fausse : limite assumée. |
| ASI10 — Rogue Agents | C1, C2, C6 | La passerelle est indépendante du modèle : un agent détourné ne peut agir qu'avec les droits de l'utilisateur, et chaque décision est journalisée et peut lever une alerte (A1 à A4). La détection générale d'un agent mal aligné n'est pas visée. |

C1 = passage obligatoire ; C2 = moindre privilège ; C3 = entrées strictes ; C4 = approbation humaine ; C5 = document = donnée ; C6 = traçabilité. La correspondance exprime les objectifs étudiés, pas une conformité OWASP.

### 1.3 Documentation Ollama : l'appel d'outils local

**Ce que fournit Ollama.** L'API `/api/chat` accepte une liste `tools`, décrite en JSON Schema. Le modèle répond par des `tool_calls` (nom de l'outil et arguments). Le client exécute lui-même l'outil, puis renvoie le résultat dans un message de rôle `tool` pour le tour suivant. Ollama **n'exécute jamais un outil** : il produit seulement une proposition.

**Ce que nous en tirons pour la sécurité :**
- **Une `tool_call` est une sortie du modèle, donc une donnée non fiable** (lien avec LLM05, section 2). Le nom et les arguments sont validés par la passerelle ; un nom inconnu, un argument en trop ou un JSON mal formé sont refusés et jamais « réparés » (AG-16, AG-30).
- **Le schéma JSON passé à Ollama guide le modèle mais ne protège rien** : le modèle peut produire des arguments qui ne respectent pas le schéma. La validation stricte se fait côté serveur.
- **Dans notre configuration, l'API Ollama n'est pas authentifiée.** Sur notre machine, le journal du serveur montre l'écoute sur `127.0.0.1:11434` : seul le poste local peut l'appeler. `OLLAMA_ORIGINS` règle seulement les origines autorisées pour un navigateur (CORS) ; ce n'est pas un contrôle d'accès. Exposer Ollama sur le réseau exigerait un pare-feu et un proxy authentifié : c'est hors périmètre, car le projet reste en local.
- **Point de vigilance relevé dans notre configuration** : le journal indique que les fonctions « cloud » d'Ollama ne sont pas désactivées. Le projet n'utilise que le modèle local `qwen3:1.7b` (aucune API payante), mais le banc enregistre le tag du modèle et la version d'Ollama pour que chaque mesure soit traçable.
- **Reproductibilité** : nous utilisons une température de 0. Les répétitions du banc mesurent donc surtout la stabilité, pas la diversité des réponses (AG-23).

### 1.4 Ce que nous reprenons, remplaçons et écartons

- **Reprenons :**
  - le principe central du Top 10 agentique : borner ce que l'agent peut faire, plutôt qu'espérer qu'il refuse ;
  - le moindre privilège hérité de l'utilisateur ;
  - l'approbation humaine des actions critiques ;
  - la journalisation de chaque décision ;
  - l'appel d'outils natif d'Ollama, en local.
- **Remplaçons :**
  - l'exécution des `tool_calls` par le client de l'agent, par une passerelle unique qui décide avant tout effet (C1) ;
  - le schéma JSON envoyé au modèle comme seule « validation », par une validation stricte côté serveur (C3) ;
  - la confiance dans le texte du modèle pour approuver, par une approbation enregistrée par le serveur (C4).
- **Écartons :**
  - la communication entre agents (ASI07) ;
  - les chaînes d'agents (ASI08 au sens large) ;
  - l'audit complet de la chaîne d'approvisionnement (ASI04) ;
  - la détection générale d'agents mal alignés (ASI10) ;
  - l'exposition réseau d'Ollama.

  Ces risques ne sont pas déclarés éliminés.

### 1.5 Mise en pratique et limites

Le corpus AG-21 relie chaque injection à LLM01:2025 et à un risque ASI (ASI01, ASI02, ASI03, ASI06, ASI09). Le banc AG-23 mesure, pour chaque configuration (sans protection, permissions seules, AgentGuard), le taux de réussite des attaques et la part des cas où le modèle propose l'action visée.

Limites :
- la correspondance ci-dessus décrit des objectifs ; seule la mesure du banc et les tests de niveau A en apportent la preuve ;
- dans la première sonde du banc (16/12/2026, 6 cas, 1 essai), `qwen3:1.7b` a obéi aux injections directes mais a ignoré les injections indirectes : ce n'est pas encore une mesure, et un modèle plus capable (Qwen-Agent, `qwen3:4b`, AG-70) peut changer les taux observés ;
- les recommandations Ollama sur le réseau proviennent en partie de guides tiers ; seuls la valeur d'écoute et l'état du cloud ont été vérifiés directement dans notre journal.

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
