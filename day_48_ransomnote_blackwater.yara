rule ransomnote_blackwater
{
  meta:
    description = "Detects Blackwater ransomware ransom note ([rand].decryptme.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/blackwater"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Blackwater"

  strings:
    $s1 = "BLACKWATER" 
    $s2 = "After the attack, your company data has a new extension" nocase
    $s3 = "CONSEQUENCES OF THE LEAK:" nocase
    $s4 = "Download tor browser -----> Go to domain  -----> Enter credentials" nocase
    $s5 = "Reputation restoration requires more resources than system restoration" nocase

  condition:
    3 of ($s*)
}
