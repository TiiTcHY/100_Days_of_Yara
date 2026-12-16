rule ransomnote_industrialspy
{
  meta:
    description = "Detects Industrial Spy ransomware ransom note (README.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/industrialspy"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Industrial Spy"

  strings:
    $s1 = "spyarea23ttlty6qav3ecmbclpqym3p32lksanoypvrqm6j5onstsjad" nocase
    $s2 = "\"INDUSTRIAL SPY\" Administration" nocase
    $s3 = "offered for sale in our market" nocase
    $s4 = "\"Client area\" of our market in the \"Notifications\" page" nocase

  condition:
    2 of them
}
