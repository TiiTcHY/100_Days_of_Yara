rule ransomnote_quantumlocker
{
  meta:
    description = "Detects Quantum Locker ransomware ransom note (HTML)"
    reference = "https://github.com/ThreatLabz/ransomware_notes/tree/main/quantumlocker"
    confidence = "high"
    author = "TiiTcHY"
    threat_actor = "Quantum Locker"

  strings:
    $s1 = "decryption with Key, provided by the Quantum Locker" nocase
    $s2 = "Quantum team doesn't aim to damage your company" nocase
    $s3 = "<title>Quantum</title>" nocase
    $s4 = "Password field should be blank for the first login" nocase
    $s5 = "wxxp3rny7w3j6gkel56iomdw2ztfzqxlsdw3fyezrnohgh767bau6dqd.onion" nocase
    $s6 = "information about your network vulnerabilities and penetration points" nocase

  condition:
    3 of them
}
