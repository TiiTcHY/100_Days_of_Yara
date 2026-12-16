rule ransomnote_vect
{
  meta:
    description = "Detects Vect ransomware ransom note (!!!_READ_ME_!!!.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/vect"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Vect"

  strings:
    $s1 = "vectordntlcrlmfkcm4alni734tbcrnd5lk44v6sp4lqal6noqrgnbyd" nocase
    $s2 = "encrypted with ChaCha20 which is an unbreakable encryption algorithm" nocase
    $s3 = "Receive a sample decryption of up to 4 small files" nocase
    $s4 = "Backup contact (Qtox)" nocase
    $s5 = "Files encrypted:" nocase
    $s6 = "Do not reinstall system" nocase

  condition:
    3 of ($s*)
}
