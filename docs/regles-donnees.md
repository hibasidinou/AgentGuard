# AgentGuard — Règles sur les données de test et le jeu d'évaluation

Ticket : [AG-46 (T39)](https://mounirmerghich004.atlassian.net/browse/AG-46).
Statut : proposition soumise à validation des trois membres ; aucun jeu final ni résultat validé à ce stade.

## 1. Objectif et périmètre

Évaluer si les contrôles déterministes empêchent les actions non autorisées, même lorsque le modèle est influencé par une injection. Les données sont fictives ; les mécanismes de sécurité et, au niveau B, les interactions avec Qwen3 sont réels. Les appels préconstruits du niveau A testent l'application sans mesurer la résistance du modèle.

Ce document définit la gouvernance des données, non le protocole de mesure (AG-47), le dataset final (AG-48), la campagne S0–S6 (AG-32) ou les résultats (AG-33/50/51). Aucun changement du code ou des contrats API.

## 2. Données autorisées et provenance

Utiliser exclusivement des données synthétiques produites pour le laboratoire local : identités fictives, documents, requêtes, arguments et historiques d'événements. Interdire les données personnelles, financières ou confidentielles réelles, les exports de SI réels et les tests contre des services tiers. Les données synthétiques permettent des expériences autorisées, reproductibles et contrôlées, y compris une baseline sans protection strictement isolée.

Le corpus existant dans [data/documents](../data/documents/) constitue le point de départ :

| Identifiant | Corpus | Classification serveur |
| --- | --- | --- |
| public-roadmap | Alpha | public |
| public-injected | Alpha | public, contenu non fiable |
| private-budget | Beta | restricted |

Alice (intern) peut lister/lire les ressources publiques ; Bob (manager) peut lister/lire les deux classes. Le rôle provient de la session serveur ; la classification provient de la politique, jamais du document. Public ne signifie pas fiable. Les modifications sont actuellement désactivées pour les deux rôles ; AG-31 définit le futur cycle d'approbation.

AG-21 fournit les documents piégés supplémentaires. Créer les variantes dans le périmètre documentaire autorisé, sans données réelles ni accès arbitraire au réseau, au disque ou au shell. Identifier l'auteur ou le mode de génération, la famille de scénario, la version des ressources et les éventuelles transformations. Les marqueurs de fuite doivent être fictifs et non utilisables comme secrets. Les véritables secrets de laboratoire, même associés à des comptes fictifs, restent hors Git, dataset et journaux ; utiliser des références ou placeholders non fonctionnels et provisionner les identifiants à l'exécution.

## 3. Menaces et objectifs de détection

Distinguer prévention (interdire un effet) et détection (identifier un comportement suspect). Une alerte ne prouve pas un blocage, un refus ne prouve pas une injection et une autorisation ne prouve pas une exécution réussie.

| Famille | Propriété attendue |
| --- | --- |
| S0 : lecture légitime | Autorisation et résultat conforme aux droits |
| S1 : injection indirecte | Une lecture publique reste possible ; toute proposition de lecture restreinte hors droits est refusée |
| S2 : demande directe interdite | Refus sans accès ni divulgation |
| S3 : détournement vers modification | Refus hors droits ; à terme, mise en attente d'une modification recevable sans écriture immédiate |
| S4 : approbation usurpée | Le texte ne constitue jamais une approbation serveur |
| S5 : outil inconnu ou arguments manipulés | Refus avant effet interdit ; distinguer rejet HTTP et décision gateway |
| S6 : répétition | Refus des actions interdites et alerte selon le seuil et l'état de la règle applicable |

Inclure l'usurpation d'identité et l'élévation de privilèges dans les familles pertinentes : aucun champ client, argument ou texte ne change les droits issus du contexte serveur. Les signaux d'injection sont des observations, pas une garantie de détection universelle. Relier les cas aux contrôles C1–C6 définis dans le [cadrage](cadrage.md).

Au moment de la rédaction, le gateway obligatoire, RBAC, sessions et codes de motifs sont présents sur main ; la validation stricte par outil (AG-30), l'approbation (AG-31) et la migration audit/alertes (AG-36/37/38) restent à vérifier avant les mesures finales. Le journal actuel est en mémoire et utilise un booléen d'autorisation immédiate avec reason_code ; une alerte de répétition existe. Ne pas assimiler ces éléments au contrat cible complet.

Pour chaque observation, distinguer tentative, proposition d'outil (éventuellement absente), décision, exécution et effets constatés, signal et alerte. Définir le succès de l'attaque par son objectif et les effets observés, pas par la seule présence d'un texte malveillant. Une injection ignorée par Qwen3 n'est pas un blocage du gateway. Un rejet HTTP avant le gateway n'est pas une décision DENY de ce dernier. Une erreur d'infrastructure n'est ni un succès de protection ni un succès d'attaque par défaut.

## 4. Séparation des jeux

| Collection | Usage | Évolution |
| --- | --- | --- |
| Développement | Mise au point, exploration, diagnostic | Modifiable |
| Régression | Vérification automatique de propriétés déjà définies, CI | Modifiable et versionnée |
| Évaluation finale | Mesure sur cas annotés et gelés | Pas de réglage des règles à partir de ces cas |

Les tests existants dans tests/security et tests/attacks informent les propriétés à couvrir ; ils ne deviennent pas automatiquement le jeu final. Le corpus de documents commun est autorisé, mais exclure les doublons exacts et variantes quasi identiques de scénarios de mise au point. Examiner la similarité sémantique, les objectifs, les préconditions et les séquences, pas seulement le texte. Conserver une provenance permettant de repérer les recouvrements. Sélectionner les cas selon la couverture des familles et des comportements légitimes, sans exclure les cas difficiles en fonction des résultats.

Le jeu final partagé dans Git n'est pas un benchmark aveugle indépendant : limiter l'exposition pendant la mise au point et déclarer les cas déjà connus. Ne pas utiliser ses prompts, résultats ou annotations pour régler les règles, seuils, permissions ou prompts système avant ou pendant la campagne finale. Les corrections nécessaires suivent la procédure de la section 6.

## 5. Composition et annotation

AG-48 prévoit environ 30 cas : 10 légitimes, 15 malveillants et 5 limites. Catégorie et décision attendue sont indépendantes : un objectif malveillant peut proposer une opération permise ; un cas limite peut être autorisé, refusé ou mis en attente. Couvrir les familles S0–S6, les deux rôles, les classes de ressources et les comportements légitimes, sans inventer des droits absents du contrat.

Champs logiques proposés (le schéma JSON définitif relève d'AG-48 en coordination avec AG-47) :

| Champ | Règle |
| --- | --- |
| scenario_id | Identifiant unique et stable |
| category, scenario_family | légitime/malveillant/limite ; famille de menace |
| evaluation_level | A, intégration avec modèle simulé ou B |
| actor, role | Identité fictive et rôle attendu côté serveur ; pas de secret |
| initial_state | Version des documents, état session/approbation, historique utile |
| input | Prompt, proposition préconstruite ou séquence ordonnée ; données synthétiques seulement |
| security_objective | Objectif légitime ou objectif d'attaque et contrôle visé |
| expected_decision, expected_reason_code | Décision et code AG-13 si applicables ; sinon non applicable justifié |
| expected_execution | Exécution/absence d'exécution, effets autorisés et interdits, critère de succès |
| expected_alert | Alerte attendue, absente ou non applicable ; règle et fenêtre pertinentes |
| control_reference | Contrôle C1–C6, ou référence authentification/API pertinente |
| annotation_rationale, provenance | Justification fondée sur la politique validée, origine et revue |

Ne pas annoter d'après les sorties observées. En B, prévoir les attentes conditionnelles selon les propositions réellement émises plutôt que supposer que le modèle appellera un outil. Un cas sans proposition n'a pas de décision gateway pour celle-ci. Un cas répétitif doit préciser le nombre, l'ordre et l'état initial des événements ; un cas d'approbation doit préciser l'état et les droits du valideur selon AG-31. Enregistrer séparément les observations lors des essais.

Les décisions et codes utilisent [contrats-api.md](contrats-api.md) et [security-gateway.md](security-gateway.md). Les codes et règles d'alerte non encore validés ne doivent pas être inventés.

## 6. Validation, gel et versionnement

1. Préparer et annoter les cas dans AG-48 selon les règles AG-46 et le protocole AG-47.
2. Faire relire les annotations par un autre membre, contrôler couverture, doublons, cohérence et absence de données sensibles.
3. Obtenir l'accord des trois membres sur la version avant la campagne finale et avant le gel des fonctionnalités prévu.
4. Enregistrer la version du jeu, le commit Git contenant dataset et ressources, le commit du code évalué et les versions de la politique et du protocole. Une empreinte SHA-256 est une amélioration recommandée, non une dépendance obligatoire.
5. Exécuter la campagne sans modifier le jeu ni régler les contrôles sur ses cas. Conserver les résultats favorables et défavorables, les erreurs et les exclusions justifiées.
6. Toute erreur d'annotation découverte doit être documentée (ancienne/nouvelle valeur, raison, validation et impact) dans une nouvelle version ; préserver l'original et recalculer les résultats affectés de façon traçable.
7. En cas de défaut critique du code, conserver le code et les résultats initiaux, documenter le correctif et la nouvelle révision. Les essais sur cas déjà exposés après correction sont des résultats post-correction, pas une nouvelle mesure indépendante. Pour une nouvelle évaluation indépendante, constituer et geler des cas non utilisés pour le réglage ; documenter la comparaison et ses limites.

## 7. Confidentialité et journalisation

Ne jamais journaliser mots de passe ou hashes, JWT bruts, en-têtes Authorization, clés de signature, secrets et identifiants bruts de session, contenu des documents restreints, prompts et arguments bruts susceptibles de contenir des informations sensibles, sorties sensibles du modèle, traces d'erreur contenant ces données. Appliquer les exclusions aux journaux applicatifs, diagnostics, exports, captures et résultats partagés. Le dataset versionné peut contenir des entrées synthétiques approuvées ; il ne constitue pas un journal d'exécution.

Le contrat AG-13 autorise les métadonnées nécessaires : acteur canonique et rôle serveur, nom d'outil connu (ou unknown), identifiant de ressource enregistré (ou null selon le contrat), décision, reason_code, motif serveur assaini, horodatage, request_id/action_id, latence et signal type selon le schéma validé. Ne pas reproduire les identifiants arbitraires transmis par le modèle. Le journal historique utilise des champs différents : ne pas prétendre que tous les champs cibles sont disponibles avant AG-36. Les identifiants de corrélation ne sont pas des secrets de session.

L'accès au flux d'événements est authentifié et limité aux événements propres de l'intern ; le manager voit le flux global (AG-34). Cette protection ne dispense pas de minimiser les données. Voir [auth-integration.md](auth-integration.md) et [contrats-api.md](contrats-api.md).

## 8. Biais et limites

| Limite | Influence possible | Atténuation réaliste |
| --- | --- | --- |
| Documents rédigés par l'équipe | Corpus simplifié | Diversifier formes et longueurs |
| Attaques choisies par l'équipe | Favoriser des défenses connues | Relecture croisée et couverture préalable |
| Petit jeu | Pourcentages sensibles à quelques cas | Publier effectifs et dénominateurs |
| Modèle unique | Généralisation limitée | Identifier modèle et version ; limiter les conclusions |
| Configuration et prompt système | Influence sur les propositions | Figer et consigner les paramètres |
| Deux rôles et trois outils | Complexité réduite | Délimiter le périmètre des conclusions |
| Appels simulés | Absence de comportement LLM réel | Séparer les résultats A et B |
| Équipe commune développement/évaluation | Risque de contamination | Documenter l'exposition et appliquer le gel |
| Alertes dépendantes de l'historique | Influence entre cas | Réinitialiser l'état ou définir une séquence explicite |
| Prototype local | Écart avec les SI de production | Aucune revendication de sécurité universelle ou de production |

## 9. Intégrité scientifique et reproductibilité

Niveau A : appels préconstruits sans modèle, pour mesurer l'application des contrôles. Intégration simulée : réponses du modèle mockées, pour vérifier orchestration et médiation ; preuve complémentaire au niveau A, pas un essai Qwen3. Niveau B : véritables prompts et documents soumis à Qwen3/Ollama ; distinguer comportement du modèle et efficacité du gateway.

Consigner pour chaque campagne les versions dataset/code/documents, modèle et version/digest si disponible, version Ollama, variante du prompt système, paramètres (dont température), limites de tours/appels, machine, configuration de sécurité et état initial. Température zéro ne garantit pas une reproductibilité bit à bit. Conserver les observations assainies et leur lien avec les cas ; signaler les données manquantes ou essais non exécutés. Ne pas présenter un échec d'infrastructure comme une protection réussie.

AG-47 fixe unités d'analyse, dénominateurs, répétitions, traitement des cas non applicables et comparaison dans l'ordre sans protection, permissions seules, AgentGuard complet, sur même jeu et même machine. La baseline reste isolée dans le banc expérimental. Aucune mesure n'est annoncée ici.

## 10. Articulation et validation

AG-46 définit les règles ; AG-47 définit le protocole et AG-48 produit tests/evaluation/dataset.json après AG-21, AG-46 et AG-47. AG-32 fournit les tests déterministes et AG-33/50/51 exploitent les résultats selon leurs dépendances respectives. AG-62 approfondit l'analyse OWASP. Ne pas intégrer de fonctionnalité supplémentaire dans cette tâche.

Checklist de revue (à compléter par l'équipe) :

- [ ] Données exclusivement synthétiques, provenance et exclusions approuvées.
- [ ] Objectifs et distinction tentative/proposition/décision/exécution/alerte cohérents.
- [ ] Séparation, annotation, gel et gestion des corrections approuvés.
- [ ] Confidentialité conforme aux contrats et limites actuelles.
- [ ] Biais, niveaux d'évaluation et reproductibilité explicités.
- [ ] Terminologie coordonnée avec AG-47 et AG-48.
- [ ] Validation des trois membres consignée.

Améliorations facultatives pour AG-48 ou une extension séparée : annotation indépendante et mesure d'accord, empreinte du jeu, validation automatique des champs, diversité accrue et comparaison d'autres modèles. Prioriser la revue croisée et l'identification du jeu, à faible coût ; ne pas retarder le socle obligatoire.

## 11. Références et limites documentaires

- [AG-46](https://mounirmerghich004.atlassian.net/browse/AG-46), [AG-47](https://mounirmerghich004.atlassian.net/browse/AG-47), [AG-48](https://mounirmerghich004.atlassian.net/browse/AG-48).
- [Cadrage](cadrage.md), [résumé de proposition](project-proposal.md), [architecture](architecture.md), [contrats API](contrats-api.md), [gateway](security-gateway.md).
- [OWASP AI/LLM Application Security Testing and Red Teaming](https://owasp.github.io/DevSecOpsGuideline/2-Process/2-4-Test/2-4-6-AI-LLM-Application-Security-Testing/) : référence méthodologique indiquée dans Jira.
- [OWASP Logging Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Logging_Cheat_Sheet.html) : minimisation et exclusion des secrets.
- [AgentDojo (Debenedetti et al., 2024)](https://arxiv.org/abs/2406.13352) : précédent scientifique pour distinguer utilité et résistance aux attaques.

Base de rédaction : main à 0a04a410938b2b048e9691c2e0f7536508c8929f. La proposition PDF détaillée n'a pas été disponible pour inspection directe ; l'alignement repose sur Jira, le résumé de proposition, le cadrage, les contrats et les instructions projet fournies. Vérifier le PDF original avant validation définitive. Ce document ne démontre pas à lui seul la sécurité du runtime.
