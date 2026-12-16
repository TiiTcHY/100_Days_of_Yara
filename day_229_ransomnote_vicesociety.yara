rule ransomnote_vicesociety
{
  meta:
    description = "Detects Vice Society ransomware ransom note (vicesociety.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/vicesociety"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Vice Society"

  strings:
    $s1 = "ENCRYPTED BY VICE SOCIETY" nocase
    $s2 = "v-society.official@onionmail" nocase
    $s3 = "CoryFrempton@onionmail" nocase
    $s4 = "DanyTron@onionmail" nocase
    $s5 = "4hzyuotli6maqa4u" nocase
    $s6 = "This file should be not valuable!" nocase

  condition:
    2 of ($s*)
}
