rule ransomnote_ransomexx
{
  meta:
    description = "Detects RansomEXX ransomware ransom note (!_WHATS_HAPPENED_!.txt, !_WHY_FILES_ARE_ENCRYPTED_!.txt, notext.txt, ransomexx1.txt, ransomexx2.txt)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/ransomexx"
    confidence = "medium"
    author = "TiiTcHY"
    threat_actor = "RansomEXX"

  strings:
    $s1 = "cyberarkrules@gmail.com" nocase
    $s2 = "Your personal link with full information regarding this accident" nocase
    $s3 = "To get details about this accident download TOR browser" nocase
    $s4 = "Access your personalized link to communicate with us about resolving this issue" nocase
    $s5 = "Please don’t try to modify or rename any of encrypted files, because it can result in serious data loss and decryption failure" nocase
    $s6 = "Don't modify or rename them because it may cause decryption failure" nocase
    $s7 = "Infrastructure rebuild will cost you MUCH more" nocase
    $s8 = "rnsm777cdsjrsdlbs4v5qoeppu3px6sb2igmh53jzrx7ipcrbjz5b2ad.onion" nocase
    $s9 = "jbdg4buq6jd7ed3rd6cynqtq5abttuekjnxqrqyvk4xam5i7ld33jvqd.onion" nocase

  condition:
    any of them
}
