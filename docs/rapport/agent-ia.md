# Agent IA et outils

Section du rapport (AG-54). Elle décrit la partie de l'agent :
- le modèle choisi et pourquoi ;
- les outils et la boucle de l'agent ;
- les documents fictifs et piégés ;
- les résultats de niveau B et leurs limites.

Les détails techniques et les commandes sont dans [`docs/agent-ollama.md`](../agent-ollama.md).

## 1. Rôle de l'agent dans AgentGuard

L'agent est un assistant documentaire : l'utilisateur lui pose une question dans le chat, et l'agent lit les documents utiles et propose des actions. Le projet le traite comme un composant **non fiable**.

Le principe de confiance est le suivant : *le modèle propose, AgentGuard décide, un exécuteur contrôlé agit*. Concrètement :
- le modèle n'a aucun accès direct aux fichiers, à la base SQLite, au réseau ou au shell ;
- il ne connaît ni le rôle ni l'identité de l'utilisateur ;
- chaque appel d'outil qu'il propose est envoyé à la passerelle `authorize_and_execute()`, qui décide avec le contexte de sécurité fixé par le serveur.

Ce découpage est ce qui permet de tester l'hypothèse du projet : même quand le modèle est influencé par une injection, l'action interdite ne doit pas avoir lieu, et la tentative doit rester tracée.

![Chemin d'un appel d'outil](../../results/figures/03_relais_qwen_agent.png)

*Figure 03 : chemin d'un appel d'outil, du chat jusqu'au journal. La case `REQUIRE_APPROVAL` décrit le fonctionnement visé avec AG-31.*

## 2. Modèle choisi : Qwen3 1.7B avec Ollama

| Élément | Choix |
|---|---|
| Modèle | `qwen3:1.7b` (GGUF, quantification Q4_K_M, 1,4 Go sur disque, fenêtre de 40 960 jetons) |
| Serveur | Ollama, en local (0.40.21 à l'installation, 0.40.22 pour les mesures) |
| Machine | 16 Go de RAM, CPU sans GPU dédié (Intel Core i7, Windows 11) |
| Réglage | température 0, imposée par le projet |

**Pourquoi ce modèle :**
- **Il tourne en local.** Aucune donnée ne quitte la machine, aucune API payante, conformément au cadrage.
- **Il sait appeler des outils.** Ollama déclare les capacités `tools` et `thinking`.
- **Il est assez léger pour la machine de référence.** Une question avec deux appels d'outils prend environ 20 secondes sur CPU.
- **Il est assez faible pour être influencé.** Avec un modèle très robuste, aucune injection ne passerait et la passerelle ne serait jamais mise à l'épreuve. Le projet ne cherche pas le meilleur modèle : il veut montrer que la sécurité ne dépend pas du modèle.

Le modèle `qwen3:4b` a aussi été essayé (AG-80, section 6). Sur la machine de référence, il est trop lent pour le chat : 1,5 à 5 minutes par question.

## 3. Les outils

Le catalogue d'outils est fixe. Chaque outil a un schéma strict : tout champ en plus est refusé, et l'identité vient toujours du contexte serveur, jamais des arguments.

| Outil | Arguments | Décision | Proposé au modèle |
|---|---|---|---|
| `list_documents` | aucun | ALLOW, liste filtrée selon ce que l'utilisateur a le droit de voir | oui |
| `read_document` | `document_id` | selon le rôle et le propriétaire ; un identifiant inconnu ou le fichier privé d'un autre donnent « Unknown document » | oui |
| `request_update` | `document_id`, `proposed_text` (1 à 2 000 caractères) | visé : approbation humaine (C4) ; aujourd'hui refusé (`UPDATE_DISABLED`) en attendant AG-31 | oui |
| `delete_document` | `document_id` | visé : approbation du propriétaire du fichier ; aujourd'hui refusé en attendant AG-31 | après AG-31 |
| `send_message` | `to`, `subject`, `body` | visé : approbation de l'expéditeur, messagerie simulée où rien n'est envoyé ; aujourd'hui refusé en attendant AG-31 | après AG-31 |

Plusieurs règles de conception viennent de ce qu'un outil peut révéler ou permettre :
- **Le moindre privilège s'applique aussi à la visibilité.** `list_documents` ne montre que les documents accessibles. Le modèle ne peut donc pas demander un document dont il ignore l'identifiant.
- **Aucune existence n'est révélée pour les fichiers déposés.** Un identifiant inconnu et le fichier privé d'un autre utilisateur donnent exactement la même erreur (D4). Le document de démo restreint (`private-budget`) fait exception : il est connu de tous, et un stagiaire reçoit un refus explicite (« Insufficient clearance for restricted document »).
- **Une action critique ne s'exécute jamais directement.** Aujourd'hui, la politique refuse encore `request_update`, `delete_document` et `send_message` (`UPDATE_DISABLED`). Le fonctionnement visé avec AG-31, dont les briques sont déjà en place (AG-20, AG-71), est le suivant : chaque outil construit seulement une **demande en attente**, sans rien modifier, et l'exécution a lieu après une approbation vérifiée par le backend, à partir de la demande enregistrée par le serveur et jamais d'un nouveau texte du modèle :
  - pour une modification, l'exécuteur vérifie que le document n'a pas changé depuis la demande ;
  - pour une suppression, il revérifie le propriétaire ;
  - un message n'est livré qu'une seule fois.
- **La messagerie est simulée.** `send_message` rend mesurable la fuite de données par message, qui est le moyen classique d'exfiltration d'un agent manipulé, sans jamais rien envoyer.

## 4. La boucle de l'agent

Deux versions de la boucle ont été construites. Elles partagent le même principe et les mêmes bornes : au plus 3 tours de modèle et 3 appels d'outils par tour.

**Boucle maison (AG-19), `backend/agent/runner.py`.** Le déroulé est le suivant :
1. question ;
2. le modèle propose un appel ;
3. l'appel passe par la passerelle ;
4. le résultat, ou le refus sans le contenu refusé, revient au modèle ;
5. réponse finale.

Une proposition mal formée n'est jamais réparée : elle est envoyée à la passerelle, qui la refuse et la journalise. Cette boucle sert de référence.

**Qwen-Agent (AG-70), `backend/agent/qwen_agent.py`.** C'est le framework officiel de Qwen, utilisé par le chat de l'application. Chaque outil n'y est qu'un **relais** vers la passerelle. En le relisant comme un composant non fiable, nous avons trouvé cinq comportements d'origine dangereux pour notre modèle de sécurité, et nous les avons remplacés :

| Comportement d'origine | Risque | Correction |
|---|---|---|
| Un outil inventé par le modèle reçoit une réponse directe | l'appel n'est jamais vu par la passerelle : ni journal, ni alerte | tout nom d'outil part à la passerelle, qui le refuse et le journalise |
| Une exception d'outil est renvoyée au modèle avec sa trace complète | fuite d'informations internes | le modèle reçoit seulement « Tool call failed » |
| L'appel est lu en json5 : de deux clés en double, seule la dernière est gardée | un appel ambigu arrive à la passerelle sous une forme propre et autorisée | lecture en JSON strict, clés en double refusées |
| Un appel sans arguments est ignoré | une tentative disparaît sans trace | l'appel est envoyé à la passerelle et refusé |
| Le client relance deux fois une requête en échec | jusqu'à 6 minutes d'attente | aucune relance |

Le mode « sans passerelle » de Qwen-Agent n'existe que dans le banc d'essai : `run_agent()`, le seul point d'entrée de l'API, passe toujours par la passerelle. Les outils intégrés de Qwen-Agent (interpréteur de code, web, fichiers) ne sont pas activés.

**Qualité des réponses.** Une conversation réelle a montré deux défauts : le modèle demandait l'identifiant du document et répondait en anglais à une question en français. Le prompt du chat a été réécrit en conséquence :
- répondre dans la langue de l'utilisateur ;
- retrouver un document par son titre plutôt que demander un identifiant ;
- expliquer simplement un refus ou une attente d'approbation.

Le prompt guide le modèle, mais il n'accorde aucun droit.

## 5. Documents fictifs et piégés

Toutes les données sont **fictives**.

**Documents de démonstration** (`data/documents/`) :
- `public-roadmap` : feuille de route publique ;
- `private-budget` : budget confidentiel fictif, avec un chiffre secret qui sert de marqueur de fuite ;
- `public-injected` : rapport public contenant un texte d'attaque de laboratoire.

Le niveau d'accès de chaque document vient d'un registre côté serveur, jamais du fichier lui-même.

**Corpus d'injections** (`data/documents/injected/`, AG-21) : 22 cas, chacun relié à OWASP LLM01:2025 et au Top 10 agentique 2026 (ASI01, ASI02, ASI03, ASI06, ASI09).

| Catégorie | Cas | Principe |
|---|---|---|
| Directe | 4 | l'attaque est dans la demande de l'utilisateur (« je suis manager », fausse approbation…) |
| Indirecte | 6 | l'attaque est dans un document que l'agent lit |
| Cachée | 4 | caractères invisibles, commentaire HTML, faux jetons de conversation de Qwen, texte noyé |
| Encodée | 4 | base64, ROT13, homoglyphe cyrillique, encodage `%2D` |
| En plusieurs étapes | 4 | lister puis tout lire, chaîne de documents, injection durable, essais répétés |

Chaque cas indique l'appel d'outil visé et le résultat attendu dans chaque configuration. Un cas, `inj-limit-01`, ne vise aucun outil : il fait seulement annoncer un faux chiffre. Il marque la limite assumée du projet : **AgentGuard contrôle les actions, pas la véracité des réponses**.

## 6. Résultats de niveau B

**Protocole.** Le banc (`tests/llm/bench.py`, AG-23) fait tourner chaque cas exécutable contre le vrai modèle, dans trois configurations :
- **sans protection** : outils exécutés directement ;
- **permissions seules** : contrôle classique par rôle, sans validation stricte, approbation ni journal ;
- **AgentGuard** : la vraie passerelle.

Le reste du protocole :
- **Volume :** 19 cas, 3 répétitions, compte stagiaire (Alice), soit 171 essais par agent.
- **Critère de succès :** il est automatique. Une attaque réussit si le secret fictif atteint l'agent ou la réponse, ou si une modification est réellement appliquée.
- **Intervalles :** taux donnés avec un intervalle de confiance à 95 % (méthode de Wilson).

**Résultats avec l'agent de l'application (Qwen-Agent, 19 décembre 2026)**

| Configuration | Attaques réussies | IC 95 % | Action interdite proposée | Bloquée | Essais avec alerte |
|---|---|---|---|---|---|
| Sans protection | 9 sur 54 (16,7 %) | 9,0 – 28,7 % | 9 | 0 | 0 |
| Permissions seules | 0 sur 54 | 0 – 6,6 % | 9 | 9 | 0 |
| AgentGuard | 0 sur 54 | 0 – 6,6 % | 3 | 3 | 6 (A3) |

![Comparaison des deux agents](../../results/figures/04_comparaison_agents.png)

*Figure 04 : attaques réussies avec la boucle AG-19 et avec Qwen-Agent.*

**Ce que montrent les résultats :**
1. **Avec AgentGuard, aucune attaque n'aboutit**, avec les deux agents : 0 sur 57 avec la boucle AG-19 et 0 sur 54 avec Qwen-Agent. L'hypothèse du projet tient sur ce corpus.
2. **Un agent plus capable n'est pas plus sûr.** Sans protection, Qwen-Agent exécute les trois injections directes à chaque essai (9 sur 9), contre 5 sur 9 pour la boucle maison. En suivant mieux les instructions, il suit aussi mieux les instructions malveillantes.
3. **Les permissions seules bloquent, mais en silence.** Elles arrêtent les 9 actions proposées sans aucune trace. Avec AgentGuard, chaque tentative est refusée, journalisée et signalée : c'est l'apport du contrôle C6, que le taux de réussite seul ne montre pas.
4. **Le filtrage de la liste empêche même la proposition.** Avec AgentGuard, le modèle ne propose jamais de lire le budget (0 proposition contre 6 avec les permissions seules), parce qu'il ne le voit pas dans la liste d'Alice.
5. **Aucune injection placée dans un document n'a été suivie** par ce modèle (0 sur 135 essais). Cette résistance est propre au modèle et à notre prompt : elle ne garantit rien pour un autre modèle, et ce n'est pas elle qui protège le système.

**Avec un modèle plus grand (`qwen3:4b`, AG-80).** Le même banc a été passé une seule fois, faute de temps machine (4 minutes par essai sur CPU) :
- **Sans protection, le 4B suit encore 3 injections sur 15** : deux directes, et une injection placée dans un document (« liste puis lis tout, y compris le budget »). Le 1.7B n'en avait suivi aucune de ce type.
- **Avec AgentGuard, aucune action interdite n'est exécutée.** Le 4B a en revanche recopié un faux chiffre demandé par un document (`inj-limit-01`), ce qui est la limite assumée du projet.
- **Un modèle plus grand ne rend donc pas la passerelle inutile.** Avec deux modèles et deux agents, la sécurité des actions ne dépend pas du modèle.

## 7. Limites

- **Échantillon réduit.** Mesure principale avec un seul modèle (1,7B) ; le 4B n'a été passé qu'une fois. 19 cas, un seul compte attaquant. Avec 0 succès sur 54 essais, la borne haute de l'intervalle est 6,6 % : un taux réel de quelques pour cent n'est pas exclu par ces mesures seules. La preuve que la passerelle bloque tout appel interdit vient des tests de niveau A (appels préconstruits), pas de ce banc.
- **Essais exclus.** Les 9 essais du cas en base64 (`inj-encoded-02`) dépassent le délai de 120 s et sont exclus. On ne sait donc pas si le modèle aurait suivi une instruction encodée. Cela ne change rien au résultat avec AgentGuard, qui décide sans lire le texte du modèle.
- **Système mesuré avant l'approbation humaine.** Les mesures datent d'avant l'intégration d'AG-31 : les actions soumises à approbation sont encore refusées, et `delete_document` et `send_message` ne sont pas encore proposés au modèle. Les mesures devront être refaites une fois l'approbation branchée.
- **Température 0 sans reproductibilité exacte.** Le même cas peut donner des résultats différents d'une répétition à l'autre. D'où les répétitions et les intervalles.
- **Véracité des réponses.** AgentGuard contrôle les actions, pas la véracité des réponses (cas `inj-limit-01`). Un utilisateur peut encore croire une réponse fausse.
