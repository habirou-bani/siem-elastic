# Fiche de règle — Brute force

| Champ | Valeur |
|---|---|
| **Nom** | TP2 - Brute force (version réglée : TP2 - Brute force (regle)) |
| **Ce qu'elle détecte** | Un grand nombre d'échecs d'authentification sur une même machine en quelques minutes, signe d'une attaque par force brute. |
| **Type** | Seuil (*Threshold*) |
| **Requête KQL** | `event.category : "authentication" and event.outcome : "failure"` |
| **Regroupement / seuil** | Par `host.name`, **≥ 8 documents** (au départ ≥ 5) |
| **Planification** | Toutes les 1 minute, 5 minutes de récupération supplémentaire |
| **Sévérité** | Medium (score 47) : attaque probable, mais pas encore réussie. Elle deviendrait **High** si elle était suivie d'une connexion réussie sur le même compte. |
| **MITRE ATT&CK** | Credential Access — Brute Force (**T1110**) |

## Faux positif identifié et réglage

- **Faux positif** : un utilisateur qui oublie son mot de passe et se trompe 3 fois. Sous Windows, chaque échec est journalisé deux fois : 3 erreurs donnent 6 documents, ce qui dépassait le seuil de 5.
- **Réglage** : seuil passé de 5 à **8 documents** (environ 4 vraies tentatives). Trois fautes de frappe ne déclenchent plus d'alerte, alors qu'un brute force de 5 tentatives (10 documents) reste détecté. J'ai vérifié le réglage en rejouant l'attaque sous Windows et sous Ubuntu.

## Que fait l'analyste quand l'alerte sonne ?

1. Ouvrir l'alerte et lire `host.name`, `user.name` et `source.ip`.
2. Regarder si la source est **interne ou externe**, et si **un seul compte** ou **plusieurs comptes** sont visés.
3. Chercher dans Discover une **connexion réussie** juste après pour le même compte : événement `4624` sous Windows, `Accepted password` sous Linux.
4. **Si oui** : considérer le compte comme compromis. Le désactiver, réinitialiser son mot de passe et escalader l'incident.
5. **Sinon** : bloquer ou surveiller l'adresse source et consigner l'incident.
