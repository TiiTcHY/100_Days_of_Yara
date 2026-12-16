rule ransomnote_evolution
{
  meta:
    description = "Detects Evolution ransomware ransom note (README.[rand].txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/evolution"
    confidence = "medium"
    author = "TiiTcHY"
    threat_actor = "Evolution"

  strings:
    $s1 = "Your network has been accessed and has been placed in a restricted state." nocase
    $s2 = "ui2uleaiisccbtcooyi34cy5u3plpd5wraiza6wtibolshuf7tnzziid.onion" nocase
    $s3 = "operational control over certain resources has been established" nocase
    $s4 = "until communication is initiated through the designated process" nocase

  condition:
    2 of ($s*)
}
