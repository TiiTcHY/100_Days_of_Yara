rule ransomnote_bitpaymer
{
  meta:
    description = "Detects BitPaymer ransomware ransom note (bitpaymer_v1.txt, bitpaymer_v2.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/bitpaymer"
    confidence = "medium"
    author = "TiiTcHY"
    threat_actor = "BitPaymer"

  strings:
    $a1 = "YOUR COMPANY HAS BEEN SUCCESSFULLY PENETRATED!" nocase
    $a2 = "We accept only bitcoins to share the decryption software for your network" nocase
    $a3 = "using tor2web service" nocase
    $a4 = "This link is valid for 72 hours only" nocase
    $b1 = "Your network was hacked and encrypted." nocase
    $b2 = "No free decryption software is available on the web." nocase
    $b3 = "Please, use your company name as the email subject." nocase
    $b4 = "to get the ransom amount." nocase
    $b5 = /\nTAIL:/
    $b6 = /\nKEY:/

  condition:
    2 of ($a*) or 4 of ($b*)
}
