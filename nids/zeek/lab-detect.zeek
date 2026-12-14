# =====================================================================
#  lab-detect.zeek — Script de notification personnalisé
#  Emplacement : /opt/zeek/share/zeek/site/lab-detect.zeek
#
#  Objectif : lever une notice (notice.log) quand la version annoncée par
#  un client SSH est typique d'un outil automatisé. Hydra, par exemple,
#  s'annonce « SSH-2.0-libssh_0.11.3 », alors qu'un vrai client OpenSSH
#  s'annonce « SSH-2.0-OpenSSH_9.x ».
#
#  Exemple de notice produite :
#  {"note":"LabDetect::SSH_Attack_Tool_Client",
#   "msg":"SSH client banner typical of automated tools: SSH-2.0-libssh_0.11.3",
#   "src":"192.168.10.10"}
#
#  Ce que Zeek apporte de plus que Suricata : la notice est rattachée à la
#  connexion (uid), ce qui permet de retrouver dans conn.log et ssh.log
#  tout ce que l'attaquant a fait pendant la session.
# =====================================================================

module LabDetect;

export {
    redef enum Notice::Type += {
        ## Un client SSH caractéristique d'un outil automatisé a été observé.
        SSH_Attack_Tool_Client,
    };

    ## Bannières de clients SSH utilisées par les outils de force brute.
    const tool_ssh_clients = /libssh|paramiko|hydra|medusa|ncrack/ &redef;
}

event ssh_client_version(c: connection, version: string)
    {
    if ( tool_ssh_clients in to_lower(version) )
        NOTICE([$note=SSH_Attack_Tool_Client,
                $msg=fmt("SSH client banner typical of automated tools: %s", version),
                $conn=c,
                $identifier=cat(c$id$orig_h, version),
                # Une seule notice toutes les 10 min par couple (source, bannière)
                $suppress_for=10min]);
    }
