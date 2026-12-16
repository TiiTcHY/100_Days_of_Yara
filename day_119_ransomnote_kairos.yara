rule ransomnote_kairos
{
  meta:
    description = "Detects Kairos ransomware ransom note (README_47.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/kairos"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Kairos"

  strings:
    $s1 = "nerqnacjmdy3obvevyol7qhazkwkv57dwqvye5v46k5bcujtfa6sduad" nocase
    $s3 = "Your security was breached, allowing us to control your network for WEEKS" nocase
    $s4 = "MAKING a DEAL with us ELIMINATES RISK of PUBLIC DATA DISCLOSURE" nocase

  condition:
    $s1 or 2 of them
}
