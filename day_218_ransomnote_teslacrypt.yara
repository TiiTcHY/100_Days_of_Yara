rule ransomnote_teslacrypt
{
  meta:
    description = "Detects TeslaCrypt ransomware ransom note (teslacrypt.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/teslacrypt"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "TeslaCrypt"

  strings:
    $s1 = "NOT YOUR LANGUAGE? USE https://translate.google.com" nocase
    $s2 = "Specially for your PC was generated personal RSA4096 KEY" nocase
    $s3 = "xlowfznrg4wf7dli.onion" nocase
    $s4 = "kraskula.com" nocase
    $s5 = "wait for a miracle and get your price doubled" nocase

  condition:
    3 of ($s*)
}
