rule ransomnote_ako
{
  meta:
    description = "Detects Ako ransomware ransom note (ako-readme.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/ako"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Ako"

  strings:
    $s1 = "--- We apologize! ---" nocase
    $s2 = "kwvhrdibgmmpkhkidrby4mccwqpds5za6uo2thcw5gz75qncv7rbhyad" nocase
    $s3 = "!! DO NOT REMOVE YOUR ID.KEY FILE !!" nocase
    $s4 = "!! DO NOT CHANGE YOUR ID !!" nocase
    $s5 = "Your network have been locked." nocase

  condition:
    3 of ($s*)
}
