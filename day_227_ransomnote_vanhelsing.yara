rule ransomnote_vanhelsing
{
  meta:
    description = "Detects Van Helsing ransomware ransom note (README.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/vanhelsing"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Van Helsing"

  strings:
    $s1 = "No news is a good news !" nocase
    $s2 = /vanhel[a-z0-9]{50}\.onion/ nocase
    $s3 = "making your self geek" nocase
    $s4 = "TICKET ID" nocase
    $s5 = "#OUR TOR BLOG" nocase

  condition:
    3 of ($s*)
}
