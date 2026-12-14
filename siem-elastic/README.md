# 🛡️ SIEM Elastic — collecte, détection et investigation d'intrusion

Projet réalisé dans le module **SIEM & détection d'intrusion** de mon Bachelor (IMIE Paris, décembre 2026).
J'ai déployé un **SIEM Elastic** (Elastic Cloud + Kibana), collecté les journaux d'un poste **Windows 11** et d'un serveur **Ubuntu**, écrit des **règles de détection** mappées sur **MITRE ATT&CK**, puis **enquêté sur une intrusion simulée** jusqu'à la rédaction d'une fiche d'incident.

> **Outils** : Elastic Cloud 9.5 · Kibana (Discover, Security, Fleet) · Elastic Agent · KQL · Windows Event Log · auth.log / syslog · MITRE ATT&CK

## 🧭 Le projet en 3 étapes

| Étape | Objectif | Résultat |
|---|---|---|
| [1. Collecte des journaux](#1--mettre-en-place-le-siem-et-collecter-les-journaux) | Déployer le SIEM et faire remonter les journaux Windows et Linux | 2 agents sains, recherche enregistrée sur les échecs d'authentification |
| [2. Règles de détection](#2--écrire-des-règles-de-détection) | Passer de la recherche manuelle à la **détection automatique** | 4 règles testées, dont une règle à seuil réglée contre les faux positifs |
| [3. Investigation d'intrusion](#3--enquêter-sur-une-intrusion) | Reconstituer une attaque **uniquement à partir des journaux** | Chronologie en 9 étapes, 6 techniques MITRE, 2 nouvelles règles, fiche d'incident |

## 🏗️ Architecture du lab

```
 ┌──────────────────────┐        ┌──────────────────────┐
 │  VM Windows 11       │        │  VM Ubuntu           │
 │  DESKTOP-QTFH2KE     │        │  siem-ubuntu         │
 │  Journal Sécurité,   │        │  auth.log, syslog,   │
 │  Système (4624,      │        │  sudo, SSH, UFW      │
 │  4625, 4720, 4732,   │        │                      │
 │  7045, 1102…)        │        │                      │
 │   [Elastic Agent]    │        │   [Elastic Agent]    │
 └──────────┬───────────┘        └──────────┬───────────┘
            │      HTTPS (agents gérés par Fleet)      │
            └────────────────┬──────────────────────────┘
                             ▼
              ┌──────────────────────────────────┐
              │  Elastic Cloud « siem-habirou »  │
              │  Elasticsearch + Kibana          │
              │  Discover · Security · Alertes   │
              └──────────────────────────────────┘
```

---

## 1 — Mettre en place le SIEM et collecter les journaux

- Repérage des traces **en local** avant le SIEM : `auth.log` sous Ubuntu (`grep -a "Failed password"`), Observateur d'événements sous Windows (filtre sur les ID **4625** et **4624**).
- Création du déploiement **Elastic Cloud** et installation de l'**Elastic Agent** sur les deux VM, enrôlées dans **Fleet**.
- Génération d'activité à analyser : échecs SSH sur plusieurs comptes (`admin`, `root`, `test`, `oracle`…), échecs `net use` sous Windows, blocage de paquets par le pare-feu **UFW**.
- Recherches dans **Discover** en KQL et création d'une **recherche enregistrée** « Echec d'authentification » :

```
event.category : "authentication" and event.outcome : "failure"
```

| Agents remontés dans Fleet | Recherche des échecs d'authentification |
|---|---|
| ![Fleet](captures/tp1-fleet-agents.png) | ![Discover](captures/tp1-recherche-echecs-auth.png) |

**Ce que j'en retiens** : il faut savoir lire les journaux bruts avant d'utiliser un SIEM. Par exemple, une recherche sur `event.code : 4625` remontait aussi des événements du journal Application sans rapport avec une connexion. Il fallait la préciser avec `winlog.channel : "Security"`.

---

## 2 — Écrire des règles de détection

Une recherche manuelle ne surveille rien tant qu'un analyste ne la lance pas. Une **règle de détection**, elle, tourne en continu (toutes les minutes, avec 5 minutes de récupération) et crée une alerte.

| Règle | Type | Requête KQL | Sévérité | MITRE |
|---|---|---|---|---|
| Échec de connexion Windows | Requête | `event.code : "4625"` | Low (21) | — |
| **Brute force** | **Seuil** — par `host.name`, ≥ 5 puis **≥ 8** | `event.category : "authentication" and event.outcome : "failure"` | Medium (47) | T1110 |
| Compte ajouté aux administrateurs (Windows) | Requête | `event.code : ("4720" or "4732")` | High (73) | T1136 |
| Compte créé (Linux) | Requête | `message : "new user"` | High (73) | T1136 |

Chaque règle a été **testée par une attaque simulée** : `net use` avec un mauvais mot de passe, échecs `ssh`, `net user … /add`, `net localgroup Administrateurs … /add`, `useradd`. J'ai ensuite **supprimé les comptes de test**.

| Règle à seuil « Brute force » | Alertes générées sur les 2 machines |
|---|---|
| ![Règle à seuil](captures/tp2-regle-seuil-brute-force.png) | ![Alertes brute force](captures/tp2-alertes-brute-force.png) |

![Alertes High avec technique MITRE T1136](captures/tp2-alertes-compte-admin-mitre.png)

### Réglage d'un faux positif

- **Problème** : Windows journalise chaque échec **deux fois**. Un utilisateur qui se trompe 3 fois de mot de passe produit donc 6 documents et déclenche la règle (seuil de 5).
- **Réglage** : seuil passé à **8 documents** (environ 4 vraies tentatives). Trois fautes de frappe ne sonnent plus, mais un brute force de 5 tentatives (10 documents) est toujours détecté. J'ai **vérifié** le réglage en rejouant l'attaque.
- Pourquoi regrouper par **machine** plutôt que par compte : regrouper par compte ferait rater le *password spraying*, quand un attaquant essaie un mot de passe sur beaucoup de comptes d'une même machine.

➡️ Fiche complète de la règle : [`regles/brute-force.md`](regles/brute-force.md)

---

## 3 — Enquêter sur une intrusion

Une attaque complète a été rejouée sur les deux machines. Je l'ai ensuite **reconstituée uniquement à partir des journaux du SIEM**, dans Discover.

| # | Heure | Machine | Action de l'attaquant | Preuve | MITRE |
|---|---|---|---|---|---|
| 1 | 12:26:17 | siem-ubuntu | 4 échecs SSH sur `etudiant` | `Failed password` | T1110 |
| 2 | 12:27:07 | siem-ubuntu | Connexion SSH réussie | `Accepted password` | T1110 |
| 3 | 12:28:48 | siem-ubuntu | `sudo useradd maintenance` | `useradd` | T1136.001 |
| 4 | 12:29:28 | siem-ubuntu | `usermod -aG sudo maintenance` | `usermod` | T1098 |
| 5 | 12:29:41 | siem-ubuntu | Tâche planifiée `/etc/cron.d/maj-systeme` | `cron.d` | T1053.003 |
| 6 | 12:36:28 | DESKTOP-QTFH2KE | Création du compte `svc_update` | Événement **4720** | T1136.001 |
| 7 | 12:37:13 | DESKTOP-QTFH2KE | Ajout au groupe Administrateurs | Événement **4732** | T1098 |
| 8 | 12:38:38 | DESKTOP-QTFH2KE | Installation du service `MajService` | Événement **7045** | T1543.003 |
| 9 | 12:43:49 | DESKTOP-QTFH2KE | **Effacement du journal Sécurité** | Événement **1102** | T1070.001 |

![Événement 1102 : journal effacé par etudiant](captures/tp3-evenement-1102.png)

**Point clé** : l'attaquant a effacé le journal Sécurité de Windows, mais le **SIEM avait déjà reçu** les événements 4720, 4732 et 7045. C'est tout l'intérêt de **centraliser les journaux** hors de la machine compromise.

### Deux nouvelles règles pour les étapes non détectées

Les étapes 8 et 9 n'étaient couvertes par aucune règle. J'en ai donc écrit deux, puis je les ai testées :

| Règle | Requête | Sévérité | MITRE |
|---|---|---|---|
| Journal de sécurité effacé | `event.code : "1102"` | **Critical (99)** | T1070.001 |
| Nouveau service Windows installé | `event.code : "7045"` | Medium (47) | T1543.003 |

![Alertes Critical sur l'effacement du journal](captures/tp3-alertes-critical.png)

➡️ Fiche d'incident complète (chronologie, IoC, périmètre, réponse) : [`rapport-incident.md`](rapport-incident.md)

---

## 🧠 Compétences démontrées

- Déploiement d'un **SIEM** et d'agents de collecte (**Elastic Agent / Fleet**)
- Lecture des journaux **Windows** (4624, 4625, 4720, 4732, 7045, 1102) et **Linux** (auth.log, sudo, SSH)
- Requêtes **KQL** dans Discover et recherches enregistrées
- Création de **règles de détection** (requête et seuil), choix de la sévérité, mapping **MITRE ATT&CK**
- **Réduction des faux positifs** par réglage de seuil, avec test de non-régression
- **Investigation d'incident** : chronologie, IoC, qualification, plan de réponse (contenir, éradiquer, récupérer)

## 🚀 Pistes d'amélioration

- Détecter la **persistance cron** : surveiller les écritures dans `/etc/cron.d/` (auditd ou FIM).
- Créer une **règle de corrélation** (EQL) qui détecte un **brute force suivi d'une connexion réussie** sur le même compte, plus grave qu'un brute force seul.
- Élargir la fenêtre de récupération des règles critiques pour ne pas rater des événements arrivés en retard.

---
*Auteur : [Habirou BANI](https://github.com/habirou-bani) · Étudiant Bac+3 Administrateur systèmes, réseaux et cybersécurité — IMIE Paris*
