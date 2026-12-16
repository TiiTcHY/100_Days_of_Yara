rule ransomnote_grief
{
  meta:
    description = "Detects Grief ransomware ransom note (grief.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/grief"
    confidence = "low"
    author = "TiiTcHY"
    threat_actor = "Grief"

  strings:
    $s1 = "payorgz3j6hs2gj66nk6omfw65atgmqwzxqbbxnqi3bv2mlwgcirunad.onion" nocase
    $s2 = "you are fucked." nocase
    $s3 = "P0G_" nocase
    $s4 = "DO NOT TOUCH ANYTHING!" nocase
    $s5 = "/context/" nocase

  condition:
    $s1 or 4 of them
}
