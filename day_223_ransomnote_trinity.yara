rule ransomnote_trinity
{
  meta:
    description = "Detects Trinity Locker ransomware ransom note (README.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/trinity"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Trinity"

  strings:
    $s1 = "TRINITY LOCKER" nocase
    $s2 = "helpdesk101@onionmail.com" nocase
    $s3 = "txtggyng5euqkyzl2knbejwpm4rlq575jn2egqldu27osbqytrj6ruyd" nocase
    $s4 = "Guarantee key:To prove that the decryption key exists" nocase
    $s5 = "encrypted all your databases and personal information" nocase

  condition:
    2 of ($s*)
}
