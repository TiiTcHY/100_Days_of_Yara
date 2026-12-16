rule ransomnote_dharma
{
  meta:
    description = "Detects Dharma ransomware ransom note (dharma.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/dharma"
    confidence = "medium"
    author = "TiiTcHY"
    threat_actor = "Dharma"

  strings:
    $s1 = "All your files have been encrypted due to a security problem with your PC" nocase
    $s2 = "Write this ID in the title of your message" nocase
    $s3 = "moremo123123@cock.li" nocase
    $s4 = "In case of no answer in 24 hours write us to theese e-mails" nocase
    $s5 = "Free decryption as guarantee" nocase

  condition:
    3 of ($s*)
}
