rule ransomnote_anubis
{
  meta:
    description = "Detects Anubis ransomware ransom note (DATA_BREACH_[victim].txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/anubis"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Anubis"

  strings:
    $s1 = "This is the ANUBIS hacker team." nocase
    $s2 = "6g3aoky5hft4mvzcqt2bugo4r465woaorjhd7em2k2v24sr2exaro5id" nocase
    $s3 = "we have been on your network for a long time and have been studying your company's business" nocase
    $s4 = "And enter your unique ID:" nocase

  condition:
    2 of ($s*)
}
