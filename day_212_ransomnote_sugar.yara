rule ransomnote_sugar
{
  meta:
    description = "Detects Sugar ransomware ransom note (sugar.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/sugar"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Sugar"

  strings:
    $s1 = "[+] Whats Happen? [+]" nocase
    $s2 = "all files on your system has extension .encoded01" nocase
    $s3 = "SUPPORT (TOR_BROWSER)" nocase
    $s4 = "decrypt 1-5 files for free" nocase
    $s5 = "Its just a business. We absolutely do not care" nocase

  condition:
    3 of ($s*)
}
