rule ransomnote_nitrogen
{
  meta:
    description = "Detects Nitrogen ransomware ransom note (READ_ME_.TXT, readme.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/nitrogen"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Nitrogen"

  strings:
    $s1 = "Nitrogen welcome you!" nocase
    $s2 = "nitrogenczslprh3xyw6lh5xyjvmsz7ciljoqxxknd7uymkfetfhgvqd" nocase
    $s3 = "xqsdbtrtmufdyiqnkrkvosec4gqappf2egcptzqppjtqdevsoadakyqd" nocase
    $s4 = "Detailed penetration overview with main kill chain and security recommendations" nocase

  condition:
    2 of ($s*)
}
