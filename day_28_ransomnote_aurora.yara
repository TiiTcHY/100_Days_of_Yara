rule ransomnote_aurora
{
  meta:
    description = "Detects Aurora ransomware ransom note (!!!README!!!DO_NOT_DELETE.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/aurora"
    confidence = "medium"
    author = "TiiTcHY"
    threat_actor = "Aurora"

  strings:
    $s1 = "We have downloaded confidential information files. Your files are encrypted. Contact us via tor browser" nocase
    $s2 = "ijexszhscln27nl263lmcd7tx3jttkhm4wjhd4e3y6r4csdbfyeprvid" nocase

  condition:
    $s1 or $s2
}
