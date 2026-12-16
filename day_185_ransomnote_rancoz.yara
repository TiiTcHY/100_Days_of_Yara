rule ransomnote_rancoz
{
  meta:
    description = "Detects Rancoz ransomware ransom note (HOW_TO_RECOVERY_FILES.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/rancoz"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Rancoz"

  strings:
    $s1 = "rec_rans@aol.com" nocase
    $s2 = "Life is too short to be sad. Be not sad, money, it is only paper." nocase
    $s3 = "Hello! Your company has been hacked!" nocase
    $s4 = "we will attack your company repeatedly again" nocase
    $s5 = "ze677xuzard4lx4iul2yzf5ks4gqqzoulgj5u4n5n4bbbsxjbfr7eayd.onion" nocase

  condition:
    3 of them
}
