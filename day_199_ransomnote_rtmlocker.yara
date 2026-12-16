rule ransomnote_rtmlocker
{
  meta:
    description = "Detects RTMLocker ransomware ransom note (How To Restore Your Files.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/rtmlocker"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "RTMLocker"

  strings:
    $s1 = "Your network is infected by the RTM Locker command" nocase
    $s2 = "3wugtklp46ufx7dnr6j5cd6ate7wnvnivsyvwuni7hqcqt7hm5r72nid.onion" nocase
    $s3 = "buy our dedicated software" nocase
    $s4 = "For authorization you need to enter your ID" nocase

  condition:
    3 of ($s*)
}
