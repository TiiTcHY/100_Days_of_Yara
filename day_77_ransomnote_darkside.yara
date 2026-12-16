rule ransomnote_darkside
{
  meta:
    description = "Detects DarkSide ransomware ransom note (darkside.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/darkside"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "DarkSide"

  strings:
    $s1 = "[ Welcome to DarkSide ]" nocase
    $s2 = "dark24zz36xm4y2phwe7yvnkkkkhxionhfrwp67awpb3r3bdcneivoqd" nocase

  condition:
    any of them
}
