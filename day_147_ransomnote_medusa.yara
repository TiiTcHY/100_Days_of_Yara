rule ransomnote_medusa
{
  meta:
    description = "Detects Medusa ransomware ransom note (!!!READ_ME_MEDUSA!!!.txt, !!!READ_ME_MEDUSA!!!_2.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/medusa"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Medusa"

  strings:
    $s1 = "MEDUSA DECRYPTOR" nocase
    $s2 = "We have PENETRATE your network and COPIED data." nocase
    $s3 = "Company identification hash:" nocase
    $s4 = "medusaxko7jxtrojdkxo66j7ck4q5tgktf7uqsqyfry4ebnxlcbkccyd" nocase
    $s5 = "Your company live chat address" nocase

  condition:
    2 of ($s*)
}
