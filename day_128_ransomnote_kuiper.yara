rule ransomnote_kuiper
{
  meta:
    description = "Detects Kuiper ransomware ransom note (README_TO_DECRYPT.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/kuiper"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Kuiper"

  strings:
    $s1 = "kuipersupport@onionmail.org" nocase
    $s2 = "We prefer Monero (XMR) - FIXED PRICE" nocase
    $s3 = "We accept Bitcoin (BTC) - 20% extra of total payment!" nocase
    $s4 = "Your network has been compromised! All your important data has been encrypted!" nocase
    $s5 = "Send to us any encrypted file of your choice and your personal key" nocase

  condition:
    3 of ($s*)
}
