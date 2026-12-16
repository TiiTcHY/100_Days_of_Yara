rule ransomnote_cactus
{
  meta:
    description = "Detects Cactus ransomware ransom note (cAcTuS.readme.txt and variants)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/cactus"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Cactus"

  strings:
    $s1 = "were accessed and encrypted by Cactus." nocase
    $s2 = "compromised and encrypted by Cactus." nocase
    $s3 = "7367B422CD7498D5F2AAF33F58F67A332F8520CF0279A5FBB4611E0121AE421AE1D49ACEABB2" nocase
    $s4 = "cactus787835@proton.me" nocase
    $s5 = "cactus@mexicomail.com" nocase
    $s6 = "Cactus_Support" nocase
    $s7 = "cactusbloguuodvqjmnzlwetjlpj6aggc6iocwhuupb47laukux7ckid.onion" nocase
    $s8 = "Do not interrupt the encryption process" nocase

  condition:
    any of ($s1, $s2, $s3, $s4, $s5, $s6, $s7) or $s8
}
