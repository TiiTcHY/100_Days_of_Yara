rule ransomnote_ryuk
{
  meta:
    description = "Detects Ryuk ransomware ransom note (ryuk.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/ryuk"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Ryuk"

  strings:
    $s1 = "WayneEvenson@protonmail.com" nocase
    $s2 = "WayneEvenson@tutanota.com" nocase
    $s3 = "No system is safe" nocase
    $s4 = "Shadow copies also removed, so F8 or any other methods may damage encrypted data" nocase
    $s5 = "We exclusively have decryption software for your situation" nocase
    $s6 = "14hVKm7Ft2rxDBFTNkkRC3kGstMGp2A4hk"

  condition:
    3 of ($s*)
}
