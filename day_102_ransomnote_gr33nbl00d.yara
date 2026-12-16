rule ransomnote_gr33nbl00d
{
  meta:
    description = "Detects Gr33nBl00d ransomware ransom note (DECRYPT_INSTRUCTIONS.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/gr33nbl00d"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Gr33nBl00d"

  strings:
    $s1 = "TH3 GR33N BL00D GR0UP" nocase
    $s2 = "THE-GREEN-BLOOD-GROUP" nocase
    $s3 = "thegreenblood@proton.me" nocase
    $s4 = "thegreenblood@onionmail.org" nocase
    $s5 = "F97A512AA18917444315510B107AB8B46166CAC4E79DB76B849FFE48A67A4B621AB7CC9A1EFB" nocase

  condition:
    2 of ($s*)
}
