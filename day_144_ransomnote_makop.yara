rule ransomnote_makop
{
  meta:
    description = "Detects Makop ransomware ransom note (+README-WARNING+.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/makop"
    confidence = "medium"
    author = "TiiTcHY"
    threat_actor = "Makop"

  strings:
    $s1 = "Do not send hello without your personal ID provided below" nocase
    $s2 = "We have exfiltrated tons of your private data to our servers including data of your clients" nocase

  condition:
    any of ($s1, $s2)
}
