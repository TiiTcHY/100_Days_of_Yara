rule ransomnote_devman
{
  meta:
    description = "Detects devman ransomware ransom note (!!!_READ_ME_!!!.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/devman"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "devman"

  strings:
    $s1 = "We are the devman collective" nocase
    $s2 = "tygjm32hxyqienrgwxveiaw3azbjmfaln2znn2hldz2oe6v453ngwlyd.onion" nocase
    $s3 = "Backup contact (Qtox)" nocase
    $s4 = "Receive a sample decryption of up to 4 files" nocase

  condition:
    2 of ($s*)
}
