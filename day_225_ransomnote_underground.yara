rule ransomnote_underground
{
  meta:
    description = "Detects Underground ransomware ransom note (!!readme!!!.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/underground"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Underground"

  strings:
    $s1 = "The Underground team welcomes you!" nocase
    $s2 = "Best regards, Underground team" nocase
    $s3 = "undgrddapc4reaunnrdrmnagvdelqfvmgycuvilgwb5uxm25sxawaoqd" nocase
    $s4 = "has been tested by us for vulnerabilities" nocase
    $s5 = "Each file additionally has a unique cipher" nocase

  condition:
    2 of ($s*)
}
