# =====================================================================
#  local.zeek — Configuration Zeek de la sonde (ubuntu-detection)
#  Emplacement : /opt/zeek/share/zeek/site/local.zeek
#  Appliquer : sudo /opt/zeek/bin/zeekctl deploy
# =====================================================================

# Politique par défaut fournie par Zeek
@load misc/loaded-scripts
@load tuning/defaults
@load misc/capture-loss          # notice CaptureLoss::Too_Little_Traffic
@load misc/stats
@load frameworks/software/vulnerable
@load frameworks/software/version-changes
@load protocols/ssh/software
@load protocols/http/software

# Sortie de TOUS les journaux au format JSON (une ligne = un objet),
# indispensable pour l'extraction automatique des champs dans Splunk.
@load policy/tuning/json-logs.zeek

# Personnalisation du projet : bannières d'outils d'attaque automatisés
@load ./lab-detect.zeek
