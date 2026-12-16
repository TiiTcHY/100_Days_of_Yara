rule ransomnote_qilin
{
  meta:
    description = "Detects Qilin (Agenda) ransomware ransom note (README-RECOVER-<ext>.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/qilin"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Qilin"

  strings:
    $s1 = "-- Compromising and sensitive data" nocase
    $s2 = "-- Credentials" nocase
    $s3 = "Encrypted files have new extension." nocase
    $s4 = "our decrypt software won't able to recover data" nocase
    $s5 = "The police or authorities will not be able to help you get the cipher key" nocase
    $s7 = "3) Enter credentials" nocase
    $s8 = "1) If you modify files" nocase
    $s6 = "Complete datagrams/schemas/drawings for manufacturing in solidworks format" nocase

  condition:
    $s7 and 5 of them
}
