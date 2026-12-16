rule ransomnote_osiris_project
{
  meta:
    description = "Detects Osiris ransomware ransom note (Osiris-MESSAGE.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/osiris_project"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Osiris"

  strings:
    $s1 = "Welcome to Osiris" nocase
    $s2 = "osirisbm3357xrccnid23nlyuqwzbgqheaei6dxvyi34tbkqr3bmvfid" nocase
    $s3 = "ausare.net" nocase
    $s4 = "Dear executives of the" nocase

  condition:
    2 of ($s*)
}
