rule ransomnote_esxiargs
{
  meta:
    description = "Detects ESXiArgs ransomware ransom note (How to Restore Your Files.html)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/esxiargs"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "ESXiArgs"

  strings:
    $s1 = "We hacked your company successfully" nocase
    $s2 = "All files have been stolen and encrypted by us" nocase
    $s3 = "Don't trust who can decrypt, they are liars" nocase
    $s4 = "SSH is turned on" nocase
    $s5 = "Firewall is disabled" nocase
    $s6 = "encryption key will be available on" nocase

  condition:
    3 of ($s*)
}
