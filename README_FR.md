# NetPulse Master — Plateforme Full-Stack & Infrastructure Zéro-Dépendance

**NetPulse Master** est un projet portfolio complet, exécutable et **sans aucune dépendance externe**, conçu exclusivement avec la **bibliothèque standard Python 3** et **HTML5 / CSS3 / JavaScript ES6+ natif**. Il réunit un tableau de bord de supervision réseau/système, une sonde réseau temps réel, un simulateur d'entretien en ligne de commande et un **pack de référence entreprise** (**Java 17 / Spring Boot 3**, **Administration & Durcissement Linux**, **Cisco CCNP ENCOR 350-401**).

> **Contrainte Zéro-Dépendance :** Aucun `pip install`, `npm install`, `mvn` ou `docker pull` n'est nécessaire pour exécuter la plateforme.

---

## Architecture Technique

```mermaid
flowchart LR
    UI["Interface Web ES6+ Dark Mode\n(web/index.html, style.css, app.js)"]
    API["Serveur HTTP Multi-Thread Python\n(server.py : ThreadingHTTPServer)"]
    Auth["Authentification HMAC-SHA256\n(hmac + hashlib + base64)"]
    DB[("Base SQLite 3\nnetpulse.db\nusers / devices / alerts")]
    Probe["Moteur de Sonde Réseau & OS\n(net_probe.py : socket, urllib, ctypes)"]
    Ref["Pack de Référence Entreprise\n(Java 17 / Linux / Cisco CCNP)"]
    CLI["Simulateur CLI d'Entretien\n(drill_cli.py : 24 Scénarios)"]

    UI -- "HTTP/JSON (Fetch API + Bearer Token)" --> API
    API --> Auth
    API -- "Requêtes SQL paramétrées" --> DB
    API -- "Tests TCP / HTTP / OS Local" --> Probe
    API -- "Lecture sécurisée (realpath)" --> Ref
    CLI -. "Auto-test & Entraînement" .- Ref
```

---

## Démarrage Rapide

### 1. Lancer le tableau de bord et l'API REST
```bash
python3 run_app.py
```
*(Sous Windows, si la commande est `python`, exécutez `python run_app.py`.)*

Ouvrez ensuite **http://127.0.0.1:8080** dans votre navigateur.
- **Compte Admin de démonstration :** `admin` / `NetPulse2026!` (bouton **Fill Demo Admin** intégré dans la fenêtre de connexion)
- **Compte Lecteur :** `viewer` / `Viewer2026!`

### 2. Lancer le simulateur d'examen & dépannage CLI
```bash
python3 drill_cli.py
python3 drill_cli.py --track cisco --count 8
python3 drill_cli.py --self-test
```

### 3. Exécuter les sondes réseau et système en ligne de commande
```bash
python3 net_probe.py --mode local
python3 net_probe.py --mode tcp --host 127.0.0.1 --port 8080
python3 net_probe.py --mode http --host 127.0.0.1 --port 8080 --path /api/health
```

---

## Points Forts pour les Recruteurs (Profil Ingénieur Systèmes, Réseaux & Full-Stack)

1. **Maîtrise des fondamentaux sans "boîte noire" :**
   - Implémentation directe d'un serveur HTTP multi-thread (`ThreadingHTTPServer`), d'une persistance SQLite thread-safe et d'une authentification stateless HMAC-SHA256 (`PBKDF2` + `hmac.compare_digest` contre les attaques temporelles).
2. **Sonde réseau L4/L7 & Télémétrie OS multiplateforme :**
   - Mesure réelle du handshake TCP (`socket.create_connection`), vérification applicative HTTP (`urllib.request`) et lecture des métriques système locales (`/proc/meminfo` sous Linux, `Win32 GlobalMemoryStatusEx` sous Windows via `ctypes`, `shutil.disk_usage`).
3. **Pack Entreprise complet inspectable dans le navigateur :**
   - **Java 17 / Spring Boot 3 :** Entité JPA validée (`@Entity`, Jakarta Validation), `JpaRepository`, configuration `SecurityFilterChain` stateless JWT, contrôleur REST (`ResponseEntity`).
   - **Administration Linux :** Reverse proxy Nginx (TLS 1.2/1.3, rate limiting, gzip), unité `systemd` durcie (`ProtectSystem=strict`, `NoNewPrivileges=true`), script Bash de durcissement (SSH, UFW, Fail2ban, `sysctl`).
   - **Cisco CCNP ENCOR (350-401) :** Topologie Campus/WAN, OSPF multi-aire, eBGP double opérateur (`LOCAL_PREF`), NAT/PAT, ACL étendues, LACP EtherChannel, Rapid PVST+, HSRP v2 avec `track`, et automatisation RESTCONF/YANG.

---

## API REST Exposée

| Méthode | Route | Auth | Rôle |
| :--- | :--- | :--- | :--- |
| `GET` | `/api/health` | Public | État du serveur, version Python, statut SQLite |
| `POST` | `/api/login` | Public | Vérifie le mot de passe PBKDF2 et génère un jeton Bearer HMAC-SHA256 |
| `GET` | `/api/devices` | Public | Liste et filtre les équipements (`?type=`, `?status=`, `?q=`) |
| `POST` | `/api/devices` | Bearer | Valide les entrées et ajoute un équipement en base |
| `POST` | `/api/devices/<id>/probe` | Bearer | Exécute `net_probe.py`, met à jour la latence et génère une alerte si hors ligne |
| `DELETE` | `/api/devices/<id>` | Bearer | Supprime un équipement (suppression en cascade des alertes liées) |
| `GET` | `/api/alerts` | Public | Liste les dernières alertes réseau/système |
| `POST` | `/api/alerts/<id>/ack` | Bearer | Acquitte une alerte |
| `GET` | `/api/reference-files` | Public | Sert les fichiers de `reference-pack/` pour l'inspecteur Web |
| `GET` | `/api/system-metrics` | Public | Retourne CPU, RAM et disque de la machine hôte |

---

## Lexique Technique (Anglais ↔ Français)

| Anglais (EN) | Français (FR) |
| :--- | :--- |
| Reverse Proxy / Load Balancing | Proxy inverse / Répartition de charge |
| Stateless Token Auth (JWT) | Authentification sans état par jeton |
| Parameterized SQL Queries | Requêtes SQL paramétrées (prévention SQLi) |
| Path Traversal Prevention | Protection contre la traversée de répertoires |
| Socket Timeout / RTT Latency | Délai d'expiration socket / Latence aller-retour |
| High Availability & Failover | Haute disponibilité et basculement |
| Network Hardening | Durcissement réseau et système |
| Area Border Router (ABR) | Routeur de bordure de zone OSPF |
| Port Address Translation (PAT) | Translation d'adresses avec surcharge de ports |
| Least Privilege Principle | Principe du moindre privilège |
