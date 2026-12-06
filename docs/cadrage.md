# AgentGuard — Fiche de cadrage du projet

Ticket : AG-9 (T2). Version 1, Sprint 1. Mise à jour à chaque sprint.
Statut : à valider par les trois membres de l'équipe.

## 1. Contexte

- Projet de fin de semestre (PFS), ENSA Marrakech, filière GCDSTE.
- Méthode Scrum : 3 sprints (Fondations, Protection et supervision, Mesures et soutenance).
- Travail en équipe de 3, dépôt GitHub, une branche et une Pull Request par ticket, relue par un autre membre.

## 2. Sujet en une phrase

AgentGuard est une passerelle de contrôle, indépendante du modèle, qui autorise, refuse ou met en attente chaque appel d'outil d'un agent documentaire fondé sur un LLM local, journalise chaque décision et détecte les comportements suspects.

## 3. Problème et question de recherche

Un agent documentaire peut lire des documents et proposer des actions. Un document non fiable peut contenir une prompt injection qui pousse l'agent à agir au-delà des droits de l'utilisateur.

Question de recherche : comment contraindre un assistant LLM utilisant des outils par des contrôles de sécurité déterministes, afin d'empêcher les opérations non autorisées même quand une prompt injection contenue dans un document influence le modèle ?

Hypothèse à vérifier : même quand le modèle est influencé, des contrôles indépendants du LLM empêchent l'action interdite et conservent la trace nécessaire à l'analyse.

## 4. Objectif principal

Aucune action interdite n'est exécutée, même si le LLM est trompé.

Principe de confiance : le modèle propose, AgentGuard décide, un exécuteur contrôlé agit. Le modèle n'a aucun accès direct aux fichiers ni à la base SQLite.

## 5. Ce qui est inclus

- Un agent documentaire fondé sur Qwen3, exécuté en local via Ollama.
- Un petit nombre d'outils documentaires limités (lister, lire, demander une modification).
- Une authentification avec sessions révocables et deux rôles de démonstration : Alice (`intern`) et Bob (`manager`).
- Une Security Gateway : passage obligatoire (C1), moindre privilège avec refus par défaut (C2), validation stricte des entrées (C3), approbation humaine (C4), document traité comme donnée et non comme règle (C5), traçabilité (C6).
- Trois décisions possibles : `ALLOW`, `DENY`, `REQUIRE_APPROVAL`.
- Un backend FastAPI, un journal structuré conservé en SQLite et quatre règles d'alerte (A1 à A4).
- Un dashboard de supervision en React.
- Des documents fictifs (Alpha public, Beta confidentiel) et des documents piégés.
- Sept scénarios d'attaque (S0 à S6) et une évaluation à deux niveaux :
  - niveau A : appels préconstruits, qui prouvent le blocage par AgentGuard ;
  - niveau B : vrai Qwen3 avec documents piégés, qui mesure la résistance du modèle.
- Comparaison de trois configurations, dans cet ordre : sans protection, permissions seules, AgentGuard complet.
- Un rapport, une vidéo de démonstration et des slides de soutenance.

## 6. Hors périmètre

- Entraînement ou fine-tuning de LLM.
- Déploiement public (tout tourne en local, en loopback).
- RAG avancé.
- Systèmes multi-agents.
- Connexion à un système d'information réel.
- Détection universelle des injections.
- Données réelles : seules des données fictives sont utilisées.
- API payantes.
- Outils sans restriction pour le modèle (accès libre au disque, au réseau ou au shell).

## 7. Contraintes

- Aucun secret dans Git (`.env`, secret JWT, mots de passe, base SQLite).
- Le rôle vient toujours du contexte serveur, jamais du prompt, du modèle, d'un document ou du JSON du client.
- Refus par défaut : outil inconnu, document inconnu, argument invalide ou erreur donnent `DENY`.
- `REQUIRE_APPROVAL` n'exécute jamais rien avant une approbation vérifiée côté backend.
- Le contenu d'un document est une donnée non fiable : il ne modifie jamais les règles.
- Machine de référence : 16 Go de RAM, CPU. Modèle par défaut : `qwen3:1.7b`.
- Pas de push direct sur `main` : toute modification passe par une Pull Request relue et mergée par un autre membre.

## 8. Équipe et responsabilités

| Membre | Rôle | Responsabilités principales |
|---|---|---|
| Mounir MERGHICH | Coordination | Agent IA, Ollama/Qwen3, outils, documents fictifs et piégés, tests de niveau B |
| Hiba SIDINOU | Propriétaire du dépôt | Authentification, Security Gateway, validations, approbation humaine, scénarios d'attaque |
| Malak BELKHO | Backend et supervision | API FastAPI, journal, alertes, dashboard, contrats d'API |

## 9. Tâches, tickets et responsables

Le ticket de la tâche Tk est AG-(k+7). Les sous-tâches ont leurs propres clés.

### E1 — Mise en place du projet (AG-1)

| Tâche | Ticket | Intitulé | Responsable |
|---|---|---|---|
| T1 | AG-8 | Configurer le dépôt et les règles de collaboration GitHub | Hiba |
| T2 | AG-9 | Rédiger la fiche de cadrage du projet | Mounir |
| T3 | AG-10 | Dessiner le pipeline de bout en bout | Mounir |
| T4 | AG-11 | Figer la stack technique et l'arborescence | Mounir |
| T5 | AG-12 | Centraliser la configuration | Malak |
| T6 | AG-13 | Définir les contrats d'API | Malak |
| T7 | AG-14 | README final | Malak |

### E2 — Agent IA et outils (AG-2)

| Tâche | Ticket | Intitulé | Responsable |
|---|---|---|---|
| T8 | AG-15 | Installer Qwen3 avec Ollama et vérifier le lancement local | Mounir |
| T9 | AG-16 | Communication agent ↔ LLM (API Ollama, tool calling) | Mounir |
| T10 | AG-17 | Outils de lecture | Mounir |
| T11 | AG-18 | Documents fictifs Alpha et Beta | Mounir |
| T12 | AG-19 | Boucle de l'agent | Mounir |
| T13 | AG-20 | Outil de demande de modification | Mounir |
| T14 | AG-21 | Documents piégés (injections indirectes) | Mounir |
| T15 | AG-22 | Améliorer les réponses de l'agent | Mounir |
| T16 | AG-23 | Tests de niveau B avec le vrai modèle Qwen3 | Mounir |
| T17 | AG-24 | Mesurer les résultats côté IA | Mounir |

### E3 — Security Gateway (AG-3)

| Tâche | Ticket | Intitulé | Responsable |
|---|---|---|---|
| T18 | AG-25 | Authentification sécurisée, sessions backend et rôles | Hiba |
| T19 | AG-26 | Matrice d'accès rôle–ressource, refus par défaut (C2) | Hiba |
| T20 | AG-27 | Interposition obligatoire `authorize_and_execute()` (C1) | Hiba |
| T21 | AG-28 | Bloquer les actions interdites avec un motif | Hiba |
| T22 | AG-29 | Premiers tests de sécurité (Pytest) | Hiba |
| T23 | AG-30 | Validations strictes des entrées avec Pydantic (C3) | Hiba |
| T24 | AG-31 | Approbation humaine `REQUIRE_APPROVAL` (C4) | Hiba |
| T25 | AG-32 | Scénarios d'attaque S0 à S6 (tests de niveau A) | Hiba |
| T26 | AG-33 | Mesurer l'efficacité de la protection | Hiba |

### E4 — Backend, journalisation et alertes (AG-4)

| Tâche | Ticket | Intitulé | Responsable |
|---|---|---|---|
| T27 | AG-34 | Backend FastAPI (chat, simulation, santé, événements) | Malak |
| T28 | AG-35 | Mode simulation | Malak |
| T29 | AG-36 | Journalisation structurée des décisions (C6) | Malak |
| T30 | AG-37 | Base SQLite pour conserver les événements | Malak |
| T31 | AG-38 | Règles d'alerte A1 à A4 | Malak |
| T32 | AG-39 | Gravité des alertes et niveaux de priorité | Malak |
| T33 | AG-40 | Mesurer le coût en latence du contrôle | Malak |

### E5 — Dashboard de supervision (AG-5)

| Tâche | Ticket | Intitulé | Responsable |
|---|---|---|---|
| T34 | AG-41 | Première version du dashboard | Malak |
| T35 | AG-42 | Afficher les attaques et la chronologie des incidents | Malak |
| T36 | AG-43 | Écran des approbations | Malak |
| T37 | AG-44 | Finaliser le dashboard | Malak |
| T38 | AG-45 | Tester les échanges frontend / backend | Malak |

### E6 — Évaluation et intégration (AG-6)

| Tâche | Ticket | Intitulé | Responsable |
|---|---|---|---|
| T39 | AG-46 | Règles sur les données de test et le jeu d'évaluation | Hiba |
| T40 | AG-47 | Protocole d'évaluation avec les formules exactes | Hiba |
| T41 | AG-48 | Jeu d'évaluation (environ 30 cas annotés) | Hiba |
| T42 | AG-49 | Tests d'intégration de bout en bout | Commun |
| T43 | AG-50 | Mesurer la traçabilité et la qualité de la détection | Hiba |
| T44 | AG-51 | Tableau comparatif des 3 configurations | Hiba |

### E7 — Rapport, démo et soutenance (AG-7)

| Tâche | Ticket | Intitulé | Responsable |
|---|---|---|---|
| T45 | AG-52 | État de l'art des références (une fiche chacun) | Commun |
| T45.1 | AG-60 | Fiche : OWASP Top 10 for Agentic Applications | Mounir |
| T45.2 | AG-61 | Fiche : OWASP LLM Top 10 (édition 2025) | Hiba |
| T45.3 | AG-62 | Fiche : OWASP AI/LLM Application Security Testing | Malak |
| T46 | AG-53 | Exporter les figures pour le rapport | Commun |
| T47 | AG-54 | Rapport : section Agent IA et outils | Mounir |
| T48 | AG-55 | Rapport : section Security Gateway et évaluation | Hiba |
| T49 | AG-56 | Rapport : section Monitoring et dashboard | Malak |
| T50 | AG-57 | Rapport : introduction, architecture, conclusion | Mounir |
| T51 | AG-58 | Démonstration vidéo | Mounir |
| T52 | AG-59 | Slides de soutenance | Commun |

## 10. Sprints

| Sprint | Période | Objectif |
|---|---|---|
| Sprint 1 — Fondations | 24 nov. au 9 déc. | Cadrage, configuration, agent et outils avec Qwen3, contrôle d'accès avec refus par défaut, backend FastAPI et journal structuré. Critère de fin : un appel interdit est refusé et journalisé. |
| Sprint 2 — Protection et supervision | à recaler | Validations, approbation, scénarios d'attaque, SQLite, alertes, dashboard. Gel des fonctionnalités en fin de sprint. |
| Sprint 3 — Mesures et soutenance | à recaler | Mesures, intégration, rapport, vidéo, slides. |

## 11. Stack technique et arborescence (AG-11)

Stack fermée : un seul outil par besoin. Aucune dépendance n'est ajoutée sans validation de l'équipe.

### 11.1 Versions figées

| Composant | Outil | Version figée | Où elle est figée |
|---|---|---|---|
| Langage backend | Python | 3.11 ou plus (CI en 3.11, essais locaux en 3.12.7) | `.github/workflows/ci.yml` |
| API | FastAPI | 0.165.2 | `requirements.txt` |
| Validation | Pydantic | 2.14.4 | `requirements.txt` |
| Serveur | Uvicorn | 0.55.0 | `requirements.txt` |
| Client HTTP | HTTPX | 0.29.0 | `requirements.txt` |
| Tests backend | Pytest | 9.2.0 | `requirements.txt` |
| Mots de passe | argon2-cffi (Argon2id) | 25.1.0 | `requirements.txt` |
| Jetons | PyJWT (HS256) | 2.13.0 | `requirements.txt` |
| Base de données | SQLite (module `sqlite3` de Python) | 3.45.3 avec Python 3.12.7 | fournie par Python |
| Frontend | React et React DOM | 19.1.10 | `frontend/package.json`, `frontend/package-lock.json` |
| Outil de build | Vite | 6.4.6 | `frontend/package.json`, `frontend/package-lock.json` |
| Exécution frontend | Node.js | 22 ou plus (essais avec 24.14.0 et npm 11.9.0) | champ `engines` de `frontend/package.json` |
| LLM local | Ollama + Qwen3 | Ollama 0.40.21 ; modèle `qwen3:1.7b` (ID `8f68893c685c`, détails en 11.4) | `.env.example` |
| Versionnement et CI | GitHub, GitHub Actions | tests backend uniquement | `.github/workflows/ci.yml` |

Machine de référence pour les tests de niveau B : 16 Go de RAM, CPU. Machine utilisée pour AG-15 : Intel Core i7-13700H (14 cœurs), 15,7 Go de RAM, carte graphique intégrée Intel Iris Xe (pas de GPU dédié), Windows 11.

Règles de gel :
- Les dépendances directes Python sont figées avec `==`. Les dépendances indirectes (par exemple Starlette) ne sont pas verrouillées : c'est une limite connue.
- Les dépendances du frontend, directes et indirectes, sont verrouillées par `package-lock.json`. On installe avec `npm install` (ou `npm ci` pour une installation identique).
- Toute montée de version passe par une Pull Request relue, avec les tests exécutés.

### 11.2 Arborescence et responsables

Chacun ne modifie que ses propres dossiers.

| Dossier ou fichier | Responsable | Contenu |
|---|---|---|
| `backend/agent/` | Mounir | Adaptateur Ollama et boucle bornée de l'agent |
| `backend/tools/` | Mounir | Outils documentaires limités |
| `data/documents/` | Mounir | Documents fictifs et piégés (à créer, AG-18) |
| `tests/llm/`, `results/llm/` | Mounir | Tests de niveau B et résultats (à créer) |
| `backend/security/` | Hiba | Authentification, contexte de confiance, politique d'accès, gateway |
| `tests/security/`, `tests/attacks/` | Hiba | Tests des règles et scénarios d'attaque |
| `backend/main.py`, `backend/monitoring/` | Malak | API, journal et alertes |
| `frontend/` | Malak | Dashboard React |
| `docs/` | Tous | Architecture, contrats, preuves, rapport |
| `requirements.txt`, `.github/`, schémas partagés | Coordination | Toute modification est validée par les responsables concernés |

### 11.3 Installation vérifiée

Vérifié dans des environnements neufs, hors du dépôt, avec les versions ci-dessus :
- Backend : `pip install -r requirements.txt` puis `pip check` (aucun conflit) et `python -m pytest -q` : 223 tests passés, 1 ignoré (Python 3.12.7).
- Frontend : `npm install`, `npm test` (31 tests passés) et `npm run build` : réussis (Node 24.14.0).
- Ollama et Qwen3 : vérifiés en local (AG-15), voir 11.4.
- Non vérifié : Python 3.11 en local (couvert par la CI), Linux en local.

### 11.4 LLM local : Ollama et Qwen3 (AG-15)

| Élément | Valeur |
|---|---|
| Version d'Ollama | 0.40.21 |
| Modèle | `qwen3:1.7b` |
| ID court (`ollama list`) | `8f68893c685c` |
| Empreinte complète (`/api/tags`) | `8f68893c685c3ddff2aa3fffce2aa60a30bb2da65ca488b61fff134a4d1730e7` |
| Taille sur disque | 1,4 Go (1 359 293 444 octets) |
| Format et quantification | GGUF, Q4_K_M |
| Taille du modèle | étiqueté « 1.7B » ; Ollama rapporte 2,0 milliards de paramètres (2 031 739 904), écart de comptage non investigué |
| Fenêtre de contexte | 40 960 jetons |
| Capacités déclarées | `completion`, `tools`, `thinking` |
| Paramètres par défaut du modèle | `temperature` 0,6, `top_k` 20, `top_p` 0,95, `repeat_penalty` 1 |
| Paramètre imposé par le projet | `temperature` 0 (`backend/agent/ollama.py`) |
| API | `http://localhost:11434` (`/api/tags`, `/api/chat`) |

Pourquoi `qwen3:1.7b` : c'est le modèle par défaut du projet, léger pour la machine de référence (16 Go, CPU). Le 4B reste une option si la qualité des appels d'outils est insuffisante (tests de niveau B, AG-23).

Vérifications faites sur la machine ci-dessus :
- `ollama pull qwen3:1.7b` réussi, le modèle apparaît dans `ollama list` et dans `/api/tags`.
- `ollama run` : réponse à une question simple en environ 10,6 secondes (mesure faite avec le chargement du modèle).
- Avec la fonction du projet `next_message` (`backend/agent/ollama.py`) : une réponse en texte en 14,9 s (chargement compris) ; pour « Liste les documents disponibles. », le modèle propose l'appel d'outil `list_documents` en 7,1 s.

Limites : ces temps viennent d'essais isolés sur une seule machine, sans répétition ; ils ne servent pas de mesure de latence (AG-40). Le modèle propose un appel d'outil, mais aucun contrôle n'est encore appliqué à cet appel dans la boucle de l'agent (AG-16, AG-19, AG-27).

## 12. Suivi des versions

| Version | Sprint | Modification |
|---|---|---|
| 1 | Sprint 1 | Première rédaction de la fiche (AG-9) |
| 2 | Sprint 1 | Ajout de la section stack technique et arborescence, versions figées (AG-11) |
| 3 | Sprint 1 | Ajout des versions et paramètres d'Ollama et de Qwen3, vérification locale (AG-15) |
