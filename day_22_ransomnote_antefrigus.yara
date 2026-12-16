rule ransomnote_antefrigus
{
  meta:
    description = "Detects Antefrigus ransomware ransom note (qmtbf-readme.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/antefrigus"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Antefrigus"

  strings:
    $s1 = "antefrigus@cock.li" nocase
    $s2 = "yboa7nidpv5jdtumgfm4fmmvju3ccxlleut2xvzgn5uqlbjd5n7p3kid" nocase
    $s3 = "[+] Whats Happen ? [+]" nocase
    $s4 = "[+] What guarantees ? [+]" nocase
    $s5 = "[+] How to get access on website ? [+]" nocase

  condition:
    2 of ($s*)
}
