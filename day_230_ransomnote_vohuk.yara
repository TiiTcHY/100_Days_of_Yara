rule ransomnote_vohuk
{
  meta:
    description = "Detects Vohuk ransomware ransom note (R3ADM3.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/vohuk"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Vohuk"

  strings:
    $s1 = "Vohuk Ransomware" nocase
    $s2 = "DecFile@tutanota.com" nocase
    $s3 = "Decfile@cyberfear.com" nocase
    $s4 = "Write this Unique-ID in the title of your message" nocase
    $s5 = "your email address may not be available for very long" nocase

  condition:
    2 of ($s*)
}
