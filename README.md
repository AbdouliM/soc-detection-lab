# SOC de laboratoire — Détection d'intrusions réseau et hôte

Projet académique du module **Cybersécurité** — ENICarthage, 3 INFO, 2026/2027

Mise en place d'un centre d'opérations de sécurité (SOC) : **Suricata** et **Zeek** pour la détection réseau, **Wazuh** pour la détection hôte, **Splunk** comme SIEM et **Grafana** pour les tableaux de bord. Les attaques sont simulées depuis **Kali Linux**.

📄 [Rapport complet](docs/rapport.pdf)

## Architecture

![Architecture](docs/architecture.png)

| Machine | Adresse(s) | Rôle |
|---|---|---|
| Kali Linux | 192.168.10.10 | Attaquant |
| Serveur cible | 192.168.10.20 / 192.168.20.20 | Hôte supervisé (Apache, OpenSSH, agent Wazuh) |
| Sonde NIDS | capture / 192.168.20.11 | Suricata, Zeek, Splunk Universal Forwarder |
| SOC central | 192.168.20.10 | Wazuh Manager, Splunk, Grafana |

## Contenu

```
nids/suricata/   suricata.yaml, règles personnalisées (local.rules)
nids/zeek/       local.zeek, script lab-detect.zeek (détection des outils d'attaque)
hids/wazuh/      ossec.conf de l'agent, règles locales (local_rules.xml)
splunk/          inputs.conf, outputs.conf, props.conf, savedsearches.conf
grafana/         3 tableaux de bord (JSON)
docs/            rapport et captures
```

## Scénarios d'attaque

| Scénario | Outil | Détection | ATT&CK |
|---|---|---|---|
| Reconnaissance | Nmap | Suricata, Zeek | T1046 |
| Force brute SSH | Hydra | Wazuh, Zeek | T1110 |
| Attaque web | Nikto, sqlmap | Suricata, Zeek, Wazuh | T1190 |
| Post-compromission | compte, fichier | Wazuh | T1136 |
| Déni de service | hping3 | Suricata, Zeek | T1498 |

Une règle de corrélation Splunk relie une même IP source aux alertes réseau (Suricata) et hôte (Wazuh).

## Tableaux de bord Grafana

| Vue d'ensemble | NIDS | HIDS |
|---|---|---|
| ![](docs/figures/grafana-vue-ensemble.png) | ![](docs/figures/grafana-vue-nids.png) | ![](docs/figures/grafana-vue-hids.png) |

> Les attaques ont été réalisées uniquement dans un laboratoire virtuel isolé.
