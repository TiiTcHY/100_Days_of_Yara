rule ransomnote_redalert
{
  meta:
    description = "Detects RedAlert (N13V) ransomware ransom note (redalert.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/redalert"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "RedAlert"

  strings:
    $s1 = "REDALERT UNIQUE IDENTIFIER START" nocase
    $s2 = "Your network was penterated" nocase
    $s3 = "gwvueqclwkz3h7u75cks2wmrwymg3qemfyoyqs7vexkx7lhlteagmsyd.onion" nocase
    $s4 = "Encryption is reverssible process" nocase

  condition:
    2 of them
}
