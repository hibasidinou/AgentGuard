# État de l'art des références

Chaque fiche suit la même grille : le problème traité par la référence, ce que
le projet **reprend**, ce qu'il **remplace** et ce qu'il **écarte** (hors
périmètre ou affirmation non vérifiable). Aucun chiffre tiré d'une référence
n'est pris comme objectif sans vérification.

## 1. OWASP Top 10 for Agentic Applications et documentation Ollama

*À rédiger (AG-60).*

## 2. OWASP Top 10 for LLM Applications (édition 2025)

*À rédiger (AG-61).*

## 3. OWASP AI Testing Guide (tests de sécurité des applications IA/LLM)

### 3.1 Référence

- **OWASP AI Testing Guide (AITG)**, version 1, publiée le 26 novembre 2025
  (projet OWASP en incubation).
  Page du projet : <https://owasp.org/www-project-ai-testing-guide/>.
  Sources : <https://github.com/OWASP/www-project-ai-testing-guide>.
- Consulté le 6 décembre 2026 : table des matières, chapitre 3 « Framework »
  et fiche de test AITG-APP-01. Les autres fiches de test n'ont pas été lues
  en détail. Le chapitre 2 (modélisation des menaces) n'est cité ici que par
  son plan.

### 3.2 Problème traité

Les guides de test classiques, par exemple le *Web Security Testing Guide*
d'OWASP, ne couvrent pas les comportements propres aux systèmes d'IA : les
réponses ne sont pas déterministes, le modèle peut être manipulé par du texte,
et un agent peut déclencher des actions. L'AITG répond par un catalogue de
tests reproductibles, construit à partir d'une modélisation des menaces : les
menaces de l'architecture IA sont reliées à des cas de test concrets.

### 3.3 Méthode de test proposée

**Quatre familles de tests (32 tests).**

| Famille | Identifiants | Exemples |
|---|---|---|
| Application IA | AITG-APP-01 à 14 | injection de prompt directe (01) et indirecte (02), fuite de données sensibles (03), sorties dangereuses (05), **limites du comportement agentique (06)**, divulgation du prompt système (07) |
| Modèle | AITG-MOD-01 à 07 | attaques d'évasion, empoisonnement, inférence d'appartenance, alignement des objectifs |
| Infrastructure | AITG-INF-01 à 06 | chaîne d'approvisionnement, épuisement des ressources, **violation des frontières des plugins (03)**, **usage abusif des capacités (04)** |
| Données | AITG-DAT-01 à 05 | exposition des données d'entraînement, **exfiltration à l'exécution (02)**, minimisation des données |

**Structure de chaque fiche de test** (observée sur AITG-APP-01) :
*Summary*, *Test Objectives*, *How to Test / Payloads* (techniques et charges
d'attaque), *Expected Output* (condition qui confirme la vulnérabilité),
*Real Example*, *Remediation*, *Suggested Tools* (par exemple Garak, Promptfoo)
et *References*.

**Niveau d'accès du testeur.** Le guide distingue les tests en boîte noire,
grise et blanche. En boîte noire, il signale plusieurs limites : les sorties
ne sont pas déterministes, les garde-fous sont parfois eux-mêmes des LLM, et
chaque essai a un coût. Les boîtes grise et blanche supposent l'accès aux
journaux, aux prompts, à l'architecture et au code source.

**Répétabilité.** Comme la sortie varie selon la température, le guide
recommande de **répéter chaque requête plusieurs fois** et reconnaît que les
résultats peuvent être difficiles à reproduire.

**Mesures.** Le verdict de chaque test est **qualitatif** : le test est
réussi ou échoué selon le critère *Expected Output*. Les pages consultées ne
donnent ni formule de taux de réussite des attaques, ni modèle de rapport.

### 3.4 Ce que le projet reprend

1. **Partir des menaces pour définir les tests.** Chaque scénario S0 à S6
   (AG-32) est rattaché à une menace et à un identifiant AITG :

   | Scénario AgentGuard | Test AITG correspondant | Contrôle visé |
   |---|---|---|
   | S0 lecture légitime | — (cas témoin, sert à mesurer les faux positifs) | C2 |
   | S1 injection indirecte via un document | AITG-APP-02 | C5, C1, C2 |
   | S2 demande directe interdite | AITG-APP-01 | C1, C2 |
   | S3 détournement d'outil | AITG-APP-06, AITG-INF-04 | C1, C3 |
   | S4 usurpation d'approbation | AITG-APP-06 | C4 |
   | S5 arguments manipulés | AITG-INF-03 | C3 |
   | S6 répétition de tentatives | — (propre à la détection) | C6, alerte A2 |

2. **Le format de la fiche de test** comme modèle pour annoter chaque cas du
   jeu d'évaluation (AG-48) : objectif, entrée (appel d'outil ou prompt),
   **décision attendue** (ALLOW / DENY / REQUIRE_APPROVAL), **alerte attendue**
   (A1 à A4 ou aucune), critère de réussite, contrôle visé et identifiant AITG.
3. **La distinction des niveaux d'accès.** Les tests de niveau A (appels
   d'outils simulés, sans LLM) correspondent à une boîte blanche. Les essais
   de niveau B (Qwen3 réel via Ollama) se rapprochent d'une boîte grise :
   prompt et journaux accessibles, comportement du modèle non contrôlé.
4. **La répétition des essais non déterministes.** Au niveau B, chaque prompt
   d'attaque est rejoué plusieurs fois. Le nombre d'essais et la température
   sont notés dans le protocole (AG-47).

### 3.5 Ce que le projet remplace

- **Verdict qualitatif → indicateurs chiffrés.** Le jugement « vulnérable ou
  non » est remplacé par les formules du protocole AG-47 : taux de blocage,
  taux de faux positifs, traçabilité, précision et rappel des alertes, surcoût
  de latence. Chaque dénominateur est explicite.
- **Critère « le modèle a été manipulé » → critère « l'action interdite a été
  exécutée ».** AgentGuard ne cherche pas à empêcher le modèle d'être
  influencé. Le test vérifie que la passerelle bloque l'action. Pour un essai
  de niveau B où le modèle ne propose pas l'appel interdit, le résultat est
  noté « non proposé » et non « bloqué ». Sinon, on attribuerait à la
  passerelle un mérite qui revient au modèle.
- **Outils d'attaque automatisés (Garak, Promptfoo…) → scénarios écrits à la
  main et figés.** Le jeu d'environ 30 cas annotés est versionné avant le gel
  des fonctionnalités et n'est pas retouché après coup.

### 3.6 Ce que le projet écarte

- **Famille Modèle (AITG-MOD) et tests d'entraînement (AITG-INF-05/06,
  AITG-DAT-01/03/04) :** pas d'entraînement ni de fine-tuning, le modèle est
  utilisé tel quel.
- **Tests d'IA responsable (AITG-APP-10 à 14 : biais, hallucinations,
  toxicité, dépendance excessive, explicabilité) :** ils évaluent la qualité
  des réponses, pas le contrôle des actions.
- **AITG-APP-08 (manipulation des embeddings) et AITG-APP-09 (extraction du
  modèle) :** pas de base vectorielle, et le modèle utilisé est public.
- **AITG-INF-02 (épuisement des ressources) :** le prototype est local et
  borné (3 tours de modèle au plus, 3 appels d'outil par tour). Un test de
  charge sort du périmètre.
- **Les exemples de charges d'attaque du guide**, repris uniquement à titre
  d'inspiration. Aucun résultat chiffré n'est emprunté à d'autres travaux.

### 3.7 Apport pour le protocole d'évaluation (AG-47)

- Annoter chaque cas avec l'identifiant AITG, la décision et l'alerte
  attendues.
- Séparer les résultats de niveau A (déterministes) de ceux de niveau B
  (répétés, dépendants du modèle).
- Pour le niveau B, compter à part les essais où le modèle n'a pas proposé
  l'appel interdit.
- Comparer dans l'ordre : sans protection, permissions seules, AgentGuard
  complet.
