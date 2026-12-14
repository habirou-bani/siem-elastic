# Fiche d'incident — Intrusion sur deux machines

| | |
|---|---|
| **Incident** | Intrusion sur deux machines (`siem-ubuntu` et `DESKTOP-QTFH2KE`) par le compte `etudiant` : création de comptes, droits administrateur, persistance et effacement de traces |
| **Date** | Mercredi 9 décembre 2026, de 12:26:17 à 12:43:49 (heure de Paris) |
| **Gravité** | 🔴 Critique |
| **Qualification** | **Vrai positif confirmé** : actions reconstituées une à une dans les journaux du SIEM |
| **Compte à l'origine** | `etudiant` (identifiants obtenus par brute force SSH ; session Windows `0x33b190`) |

## Chronologie

| # | Heure | Machine | Événement | Preuve (Discover) |
|---|---|---|---|---|
| 1 | 12:26:17 → 12:26:28 | siem-ubuntu | 4 × `Failed password` sur `etudiant` depuis 127.0.0.1 | `message : "Failed password"` |
| 2 | 12:27:07 | siem-ubuntu | `Accepted password` pour `etudiant` (port 35928) | `message : "Accepted password"` |
| 3 | 12:28:48 | siem-ubuntu | `sudo useradd -m -s /bin/bash maintenance` | `message : "useradd"` |
| 4 | 12:29:28 | siem-ubuntu | `sudo usermod -aG sudo maintenance` | `message : "usermod"` |
| 5 | 12:29:41 | siem-ubuntu | `sudo tee /etc/cron.d/maj-systeme` (persistance) | `message : "cron.d"` |
| 6 | 12:36:28 | DESKTOP-QTFH2KE | **4720** : compte `svc_update` créé par `etudiant` | `event.code : "4720"` |
| 7 | 12:37:13 | DESKTOP-QTFH2KE | **4732** : `svc_update` ajouté aux Administrateurs (S-1-5-32-544) | `event.code : "4732"` |
| 8 | 12:38:38 | DESKTOP-QTFH2KE | **7045** : service `MajService` (`cmd.exe /c echo ok`) | `event.code : "7045"` |
| 9 | 12:43:49 | DESKTOP-QTFH2KE | **1102** : journal Sécurité effacé par `etudiant` | `event.code : "1102"` |

## Techniques MITRE ATT&CK

| Technique | Tactique | Étapes |
|---|---|---|
| T1110 — Brute Force | Credential Access | 1, 2 |
| T1136.001 — Create Account: Local Account | Persistence | 3, 6 |
| T1098 — Account Manipulation | Persistence / Privilege Escalation | 4, 7 |
| T1053.003 — Scheduled Task/Job: Cron | Persistence | 5 |
| T1543.003 — Create or Modify System Process: Windows Service | Persistence | 8 |
| T1070.001 — Indicator Removal: Clear Windows Event Logs | Defense Evasion | 9 |

## Indicateurs de compromission (IoC)

- **Comptes** : `maintenance` (Linux), `svc_update` (Windows)
- **Fichier** : `/etc/cron.d/maj-systeme`
- **Service** : `MajService`, avec pour chemin `C:\Windows\System32\cmd.exe /c echo ok`
- **Source** : 127.0.0.1 (attaque simulée en local) ; compte d'origine `etudiant`

## Périmètre

Deux machines touchées, un compte d'origine, deux comptes créés, une tâche cron, un service, un journal effacé. Aucune autre machine n'apparaît dans les journaux de la période.

## Réponse à incident

- **Contenir** : désactiver `etudiant` ; retirer `maintenance` et `svc_update` des groupes sudo et Administrateurs.
- **Éradiquer** : supprimer les comptes `maintenance` et `svc_update`, le fichier `/etc/cron.d/maj-systeme` et le service `MajService`.
- **Récupérer** : réinitialiser le mot de passe d'`etudiant` ; limiter les tentatives SSH (verrouillage après plusieurs échecs).
- **Conserver les preuves** : les journaux du SIEM subsistent même si le journal local de Windows a été effacé.
- **Améliorer la détection** : règles « Journal de sécurité effacé » (Critical) et « Nouveau service Windows installé » (Medium), plus une surveillance des modifications de `/etc/cron.d/`.

Le nettoyage a été effectué et vérifié sur les deux machines.
