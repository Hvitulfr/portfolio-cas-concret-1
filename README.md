# Rapport d'Investigation SOC & Durcissement Système (Srv-Prod-01) > Scénario d'entraînement généré par IA, résolu par moi dans un environnement de lab

**Date de l'audit :** 2026-11-20 17:16  
**Analyste :** Anthony       
**Environnement :** Kali Linux / Serveur Linux Debian (`Srv-Prod-01`)  
**Statut :** Intrusion contenue, écouteurs clandestins neutralises et système durci.

## 1. Synthèse de l'Incident
L'analyse des journaux HTTP a mis en évidence une injection SQL (`UNION_SELECT`) aboutie (HTTP 200) depuis l'adresse IP `192.0.2.0/24`, suivie de l'exposition de services locaux sur les ports TCP `13022` et `13080` et de la compromission du compte `svc_deploy`.

## 2. Démarche d'Investigation & Remédiation
- Analyse des journaux d’accès et identification des activités malveillantes (`401`, `403`, `404`, `200`).
- Forensique sur capture mémoire, extraction de chaines, décodage multi-couches et audit des sockets réseau.
- Enumeration web, inspection du code client et requêtage HTTP `POST` authentifie.
- Vérification d’intégrité `SHA-256`, cassage de hash `MD5` et requêtage relationnel `SQLite`.
- Arrêt des processus actifs, application des permissions restrictives et vérification automatisée.

## 3. Indicateurs de Compromission (IoC)
| Catégorie | Valeur | Mesure |
| :--- | :--- | :--- |
| Adresse IP source (SQLi) | `185.199.108.42` | Blocage au niveau pare-feu / WAF |
| Ports locaux clandestins | `13022/tcp`, `13080/tcp` | Arrêt des processus |
| Compte compromis | `svc_deploy` | Rotation des accès et révocation (`API-PROD-9941`) |
# portfolio-cas-concret-1
