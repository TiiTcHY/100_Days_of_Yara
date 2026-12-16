rule ransomnote_gwisinlocker
{
  meta:
    description = "Detects GWISIN ransomware ransom note (gwisinlocker.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/gwisinlocker"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "GWISIN"

  strings:
    $s1 = "You have been visited by GWISIN" nocase
    $s2 = "gwisin4yznpdtzq424i3la6oqy5evublod4zbhddzuxcnr34kgfokwad" nocase
    $s3 = "Setup end-to-end message encryption password" nocase
    $s4 = "NPA, KISA or SMPA" nocase
    $s5 = "create a DNS TXT record @" nocase

  condition:
    2 of them
}
